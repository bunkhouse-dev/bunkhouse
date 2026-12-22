package dirsync_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/dirsync"
	"bunkhouse.io/internal/dirsync/fakedir"
	"bunkhouse.io/internal/dirsync/idp"
	"bunkhouse.io/internal/policy/check"
	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/policy/source/memsource"
	"bunkhouse.io/internal/policy/usernames"
)

var day = time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)

// tree is the first-login example as an organisation with an identity
// provider: Tim has an idp_id and an email, sync.yaml mirrors ml-* and
// engineering-x, and usernames.go is the starter rule.
func tree(t *testing.T, syncYAML string) *memsource.Mem {
	t.Helper()
	d, err := dirsource.Open("../policy/testdata/first-login")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	m, err := memsource.Copy(d, load.MaxFileSize)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := m.Read("people/people.yaml")
	m.WriteString("people/people.yaml", strings.Replace(string(data), "    status:", "    email: \"ana@example.com\"\n    idp_id: \"u-tim\"\n    status:", 1))
	if syncYAML == "" {
		syncYAML = "schema: 1\nprovider: google\ndomain: example.com\ngroups:\n  include: [\"ml-*\"]\nmax_removals_per_run: 2\n"
	}
	m.WriteString("sync.yaml", syncYAML)
	m.Write("usernames.go", usernames.Starter)
	return m
}

// store is a Store in memory: Accept applies the change.
type store struct {
	m        *memsource.Mem
	accepted []*edit.Change
	behind   int    // Accept returns ErrBehind this many times first
	head     string // what Head returns
}

func (s *store) Head(context.Context) (string, error) { return s.head, nil }

func (s *store) State(context.Context) (source.Source, func(), error) {
	return s.m.Clone(), func() {}, nil
}

func (s *store) Accept(_ context.Context, c *edit.Change) (string, error) {
	if s.behind > 0 {
		s.behind--
		return "", dirsync.ErrBehind
	}
	for path, data := range c.Files {
		s.m.Write(path, data)
	}
	s.accepted = append(s.accepted, c)
	return "commit-" + string(rune('0'+len(s.accepted))), nil
}

func (s *store) file(t *testing.T, path string) string {
	data, _ := s.m.Read(path)
	return string(data)
}

// passes checks the store's state passes bunkhouse check.
func (s *store) passes(t *testing.T) {
	t.Helper()
	p, findings := load.Load(s.m)
	findings = append(findings, check.All(p, day)...)
	if load.Blocked(findings) {
		t.Fatalf("the state fails its checks: %v", findings)
	}
}

type run struct {
	dir   *fakedir.Dir
	store *store
	out   bytes.Buffer
	waits []string
}

func newRun(t *testing.T, syncYAML string) *run {
	r := &run{dir: fakedir.New(), store: &store{m: tree(t, syncYAML)}}
	r.dir.User(idp.User{ID: "u-tim", Email: "ana@example.com", Name: "Tim", GivenName: "Ana", FamilyName: "Okafor"})
	return r
}

func (r *run) sync(t *testing.T, o dirsync.Options) int {
	t.Helper()
	r.out.Reset()
	o.Now = func() time.Time { return day }
	if o.Wait == nil {
		o.Wait = func(_ context.Context, accepted string) error {
			r.waits = append(r.waits, accepted)
			return nil
		}
	}
	code := dirsync.Run(context.Background(), &r.out, r.dir, r.store, dirsync.InProcess{}, o)
	t.Log(r.out.String())
	return code
}

func TestFirstRun(t *testing.T) {
	r := newRun(t, "")
	r.dir.User(idp.User{ID: "u-sarah", Email: "sarah.chen@example.com", Name: "Sarah Chen", GivenName: "Sarah", FamilyName: "Chen"})
	r.dir.User(idp.User{ID: "u-sam", Email: "sam.chen@example.com", Name: "Sam Chen", GivenName: "Sam", FamilyName: "Chen"})
	r.dir.User(idp.User{ID: "u-gone", Email: "gone@example.com", Name: "Gone", GivenName: "G", FamilyName: "One", Suspended: true})
	r.dir.Group(idp.Group{ID: "g-ml", Name: "ML-Research", Email: "ml-research@example.com"}, "u-sarah", "u-sam", "u-gone", "u-nobody")
	r.dir.Group(idp.Group{ID: "g-sec", Name: "ml-secops"}, "u-tim")
	r.dir.Group(idp.Group{ID: "g-other", Name: "finance", Email: "finance@example.com"}, "u-tim")
	if code := r.sync(t, dirsync.Options{}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if len(r.store.accepted) != 1 || len(r.waits) != 0 {
		t.Fatalf("accepted %d changes and waited %d times; want phase two only", len(r.store.accepted), len(r.waits))
	}
	r.store.passes(t)
	people := r.store.file(t, "people/people.yaml")
	for _, want := range []string{"  schen:\n    uid: 10001\n", "  sachen:\n    uid: 10002\n", "idp_id: \"u-sam\""} {
		if !strings.Contains(people, want) {
			t.Errorf("people.yaml lacks %q:\n%s", want, people)
		}
	}
	if strings.Contains(people, "u-gone") {
		t.Error("a suspended person was added")
	}
	groups := r.store.file(t, "people/idp-groups.yaml")
	want := `schema: 1
groups:
  ml-research:
    gid: 40101
    idp_id: "g-ml"
    idp_email: "ml-research@example.com"
    status: "active"
    members:
      - "user:sachen"
      - "user:schen"
  ml-secops:
    gid: 40102
    idp_id: "g-sec"
    status: "active"
    members:
      - "user:tim"
`
	if groups != want {
		t.Errorf("idp-groups.yaml:\n%s\nwant:\n%s", groups, want)
	}
	retired := r.store.file(t, "retired-ids")
	if !strings.HasSuffix(retired, "uid 10001 schen 2026-12-18\nsubid 1879113728 schen 2026-12-18\nuid 10002 sachen 2026-12-18\nsubid 1879179264 sachen 2026-12-18\ngid 40101 ml-research 2026-12-18\ngid 40102 ml-secops 2026-12-18\n") {
		t.Errorf("retired-ids:\n%s", retired)
	}

	// A second run with nothing new changes nothing.
	if code := r.sync(t, dirsync.Options{}); code != 0 || len(r.store.accepted) != 1 {
		t.Fatalf("second run: exit %d, %d changes", code, len(r.store.accepted))
	}
}

// joined returns a run after a first sync with Sarah and Sam in ml-research.
func joined(t *testing.T) *run {
	r := newRun(t, "")
	r.dir.User(idp.User{ID: "u-sarah", Email: "sarah@example.com", Name: "Sarah Chen", GivenName: "Sarah", FamilyName: "Chen"})
	r.dir.User(idp.User{ID: "u-sam", Email: "sam@example.com", Name: "Sam Lee", GivenName: "Sam", FamilyName: "Lee"})
	r.dir.Group(idp.Group{ID: "g-ml", Name: "ml-research", Email: "ml-research@example.com"}, "u-sarah", "u-sam")
	if code := r.sync(t, dirsync.Options{}); code != 0 {
		t.Fatalf("first run: exit %d", code)
	}
	r.store.accepted, r.waits = nil, nil
	return r
}

func TestRemovalsFirst(t *testing.T) {
	r := joined(t)
	r.dir.Suspend("u-sarah", true)
	r.dir.Delete("u-sam")
	r.dir.User(idp.User{ID: "u-new", Email: "new@example.com", Name: "New Person", GivenName: "New", FamilyName: "Person"})
	if code := r.sync(t, dirsync.Options{}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if len(r.store.accepted) != 2 || len(r.waits) != 1 || r.waits[0] != "commit-1" {
		t.Fatalf("accepted %d, waited for %v; want removals, a wait for them, then additions", len(r.store.accepted), r.waits)
	}
	one := r.store.accepted[0]
	if _, ok := one.Files["retired-ids"]; ok || !strings.Contains(string(one.Files["people/people.yaml"]), "removed_at: \"2026-12-18T09:00:00Z\"") {
		t.Errorf("phase one:\n%s", one.Files["people/people.yaml"])
	}
	if strings.Contains(string(one.Files["people/people.yaml"]), "u-new") {
		t.Error("phase one holds an addition")
	}
	// Sam was deleted, so he left the group; Sarah is suspended and still
	// a member at the identity provider.
	if g := string(one.Files["people/idp-groups.yaml"]); strings.Contains(g, "user:slee") || !strings.Contains(g, "user:schen") {
		t.Errorf("phase one groups:\n%s", g)
	}
	if !strings.Contains(string(r.store.accepted[1].Files["people/people.yaml"]), "  nperson:") {
		t.Error("phase two did not add the new person")
	}
	r.store.passes(t)
	if !strings.Contains(r.out.String(), "remove schen: suspended") || !strings.Contains(r.out.String(), "remove slee: deleted") {
		t.Errorf("output:\n%s", r.out.String())
	}
}

func TestComesBack(t *testing.T) {
	r := joined(t)
	r.store.m.WriteString("people/admin-keys/schen.pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd\n")
	r.dir.Suspend("u-sarah", true)
	if code := r.sync(t, dirsync.Options{}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	r.dir.Suspend("u-sarah", false)
	if code := r.sync(t, dirsync.Options{}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	people := r.store.file(t, "people/people.yaml")
	if strings.Contains(people, "removed") {
		t.Errorf("Sarah is still removed:\n%s", people)
	}
	if !strings.Contains(r.out.String(), "schen-admin stays held") {
		t.Errorf("no reinstatement note:\n%s", r.out.String())
	}
}

func TestCap(t *testing.T) {
	r := joined(t)
	r.dir.Suspend("u-sarah", true)
	r.dir.Suspend("u-sam", true)
	r.dir.Suspend("u-tim", true)
	r.dir.User(idp.User{ID: "u-new", Email: "new@example.com", Name: "New", GivenName: "New", FamilyName: "Person"})
	if code := r.sync(t, dirsync.Options{}); code != 1 || len(r.store.accepted) != 0 {
		t.Fatalf("over the cap: exit %d, %d changes; want a failure and nothing", code, len(r.store.accepted))
	}
	if !strings.Contains(r.out.String(), "schen, slee, tim") && !strings.Contains(r.out.String(), "tim") {
		t.Errorf("the names are not given:\n%s", r.out.String())
	}
	// Confirming a different set changes nothing.
	if code := r.sync(t, dirsync.Options{Confirmed: true, Confirm: []string{"schen", "slee"}}); code != 1 || len(r.store.accepted) != 0 {
		t.Fatalf("wrong set: exit %d, %d changes", code, len(r.store.accepted))
	}
	if code := r.sync(t, dirsync.Options{Confirmed: true, Confirm: []string{"tim", "slee", "schen"}}); code != 0 || len(r.store.accepted) != 2 {
		t.Fatalf("exact set: exit %d, %d changes", code, len(r.store.accepted))
	}
	r.store.passes(t)
}

// A group that is gone takes every member out at once, so its members
// count against the cap as removals do: a group renamed at the identity
// provider does not empty itself on every host in one run.
func TestCapGroup(t *testing.T) {
	r := joined(t)
	r.dir.User(idp.User{ID: "u-kim", Email: "kim@example.com", Name: "Kim Park", GivenName: "Kim", FamilyName: "Park"})
	r.dir.Group(idp.Group{ID: "g-ml", Name: "ml-research", Email: "ml-research@example.com"}, "u-sarah", "u-sam", "u-kim")
	if code := r.sync(t, dirsync.Options{}); code != 0 {
		t.Fatalf("adding kim: exit %d", code)
	}
	r.store.accepted = nil
	r.dir.DeleteGroup("g-ml")
	if code := r.sync(t, dirsync.Options{}); code != 1 || len(r.store.accepted) != 0 {
		t.Fatalf("over the cap: exit %d, %d changes; want a failure and nothing", code, len(r.store.accepted))
	}
	if !strings.Contains(r.out.String(), "take out of a group 3 people") || !strings.Contains(r.out.String(), "--confirm-removals kpark,schen,slee") {
		t.Errorf("the names are not given:\n%s", r.out.String())
	}
	if code := r.sync(t, dirsync.Options{Confirmed: true, Confirm: []string{"schen", "slee", "kpark"}}); code != 0 || len(r.store.accepted) != 1 {
		t.Fatalf("exact set: exit %d, %d changes", code, len(r.store.accepted))
	}
	r.store.passes(t)
}

func TestSkips(t *testing.T) {
	r := joined(t)
	r.dir.User(idp.User{ID: "u-colon", Email: "colon@example.com", Name: "Bad: Name", GivenName: "Bad", FamilyName: "Name"})
	r.dir.User(idp.User{ID: "u-ok", Email: "ok@example.com", Name: "Ok Person", GivenName: "Ok", FamilyName: "Person"})
	r.dir.User(idp.User{ID: "bad id!", Email: "bad@example.com", Name: "Bad Id", GivenName: "Bad", FamilyName: "Id"})
	r.dir.User(idp.User{ID: "u-bom", Email: "bom@example.com", Name: "Bom\ufeffName", GivenName: "Bom", FamilyName: "Name"})
	r.dir.User(idp.User{ID: "u-con", Email: "con@example.com", Name: "Cat On", GivenName: "C", FamilyName: "On"})
	r.dir.Group(idp.Group{ID: "g-dot", Name: "ml.dots"}, "u-ok")
	r.dir.Group(idp.Group{ID: "g-taken", Name: "ml-engineering"}, "u-ok")
	r.store.m.WriteString("retired-ids", r.store.file(t, "retired-ids")+"gid 40150 ml-engineering 2026-12-17\n")
	if code := r.sync(t, dirsync.Options{}); code != 1 {
		t.Fatalf("exit %d; want 1 for a skipped entry", code)
	}
	r.store.passes(t)
	people := r.store.file(t, "people/people.yaml")
	if !strings.Contains(people, "operson") || strings.Contains(people, "Bad") || strings.Contains(people, "Bom") || strings.Contains(people, "  con:") || !strings.Contains(people, "Cat On") {
		t.Errorf("people:\n%s", people)
	}
	for _, want := range []string{"skipped the person colon@example.com", "skipped the person bom@example.com: the display name holds a byte order mark", "skipped the person with id \"bad id!\"", "skipped the group ml-engineering: the name is taken"} {
		if !strings.Contains(r.out.String(), want) {
			t.Errorf("output lacks %q", want)
		}
	}
	if strings.Contains(r.out.String(), "ml.dots") {
		t.Error("a group whose name does not match include was looked at")
	}
}

// A failing username function skips that person only.
func TestUsernameFunctionFails(t *testing.T) {
	r := joined(t)
	r.store.m.WriteString("usernames.go", `package usernames

func Username(email, givenName, familyName string, attempt int) string {
	if familyName == "Loop" {
		for {
		}
	}
	if familyName == "Panic" {
		panic("no")
	}
	return "x" + familyName[:0] + "taken"
}
`)
	r.store.m.WriteString("retired-ids", r.store.file(t, "retired-ids")+"uid 10050 xtaken 2026-12-17\n")
	r.dir.User(idp.User{ID: "u-p", Email: "p@example.com", Name: "P", FamilyName: "Panic"})
	r.dir.User(idp.User{ID: "u-t", Email: "t@example.com", Name: "T", FamilyName: "Taken"})
	r.dir.Group(idp.Group{ID: "g-2", Name: "ml-two"}, "u-p", "u-t", "u-sarah")
	if code := r.sync(t, dirsync.Options{}); code != 1 {
		t.Fatalf("exit %d", code)
	}
	out := r.out.String()
	if !strings.Contains(out, "panic: \"no\"") || !strings.Contains(out, "no attempt from 0 to 99") {
		t.Errorf("output:\n%s", out)
	}
	// The group is still added, with the one member who is a person.
	if g := r.store.file(t, "people/idp-groups.yaml"); !strings.Contains(g, "ml-two") || !strings.Contains(g, "      - \"user:schen\"\n  ") && !strings.HasSuffix(g, "      - \"user:schen\"\n") {
		t.Errorf("groups:\n%s", g)
	}
}

// C1's example: a group takes over the address of a group deleted earlier.
// The old group is removed, its name stays bound, and the new group is
// skipped until it has an address that gives a free name.
func TestAddressMovesToNewGroup(t *testing.T) {
	r := joined(t)
	r.dir.DeleteGroup("g-ml")
	if code := r.sync(t, dirsync.Options{}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if g := r.store.file(t, "people/idp-groups.yaml"); !strings.Contains(g, "status: \"removed\"\n    members: []") {
		t.Fatalf("the group is not removed:\n%s", g)
	}
	r.dir.Group(idp.Group{ID: "g-ml-2", Name: "ml-research", Email: "ml-research@example.com"}, "u-sarah")
	if code := r.sync(t, dirsync.Options{}); code != 1 {
		t.Fatalf("exit %d; want the new group skipped", code)
	}
	r.dir.Group(idp.Group{ID: "g-ml-2", Name: "ml-research2", Email: "ml-research2@example.com"}, "u-sarah")
	if code := r.sync(t, dirsync.Options{}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if g := r.store.file(t, "people/idp-groups.yaml"); !strings.Contains(g, "  ml-research2:\n    gid: 40102\n    idp_id: \"g-ml-2\"") {
		t.Errorf("groups:\n%s", g)
	}
	r.store.passes(t)
}

// A renamed group keeps its first name and follows its address; a group
// that stops matching include is gone, and comes back under its name.
func TestGroupRenamed(t *testing.T) {
	r := joined(t)
	r.dir.Group(idp.Group{ID: "g-ml", Name: "ml-science", Email: "ml-science@example.com"}, "u-sarah", "u-sam")
	if code := r.sync(t, dirsync.Options{}); code != 0 {
		t.Fatal(code)
	}
	g := r.store.file(t, "people/idp-groups.yaml")
	if !strings.Contains(g, "  ml-research:\n    gid: 40101\n    idp_id: \"g-ml\"\n    idp_email: \"ml-science@example.com\"\n    status: \"active\"") {
		t.Errorf("renamed:\n%s", g)
	}
	r.dir.Group(idp.Group{ID: "g-ml", Name: "science", Email: "science@example.com"}, "u-sarah")
	r.sync(t, dirsync.Options{})
	if g := r.store.file(t, "people/idp-groups.yaml"); !strings.Contains(g, "status: \"removed\"") {
		t.Errorf("out of include:\n%s", g)
	}
	r.dir.Group(idp.Group{ID: "g-ml", Name: "ml-again"}, "u-sarah")
	r.sync(t, dirsync.Options{})
	g = r.store.file(t, "people/idp-groups.yaml")
	if !strings.Contains(g, "  ml-research:\n    gid: 40101\n    idp_id: \"g-ml\"\n    status: \"active\"\n    members:\n      - \"user:schen\"\n") {
		t.Errorf("back:\n%s", g)
	}
	r.store.passes(t)
}

// Any error from the identity provider aborts the run with no change.
func TestIncompleteListing(t *testing.T) {
	for _, method := range []string{"Users", "Groups", "Members"} {
		t.Run(method, func(t *testing.T) {
			r := joined(t)
			r.dir.Delete("u-sarah")
			r.dir.Fail[method] = errors.New("page 3 could not be fetched")
			if code := r.sync(t, dirsync.Options{}); code != 1 || len(r.store.accepted) != 0 {
				t.Fatalf("exit %d, %d changes", code, len(r.store.accepted))
			}
			if !strings.Contains(r.out.String(), "nothing was changed") {
				t.Errorf("output:\n%s", r.out.String())
			}
		})
	}
}

// Without a way to wait for publication, a run that accepts removals stops
// before phase two.
func TestNoWait(t *testing.T) {
	r := joined(t)
	r.dir.Delete("u-sam")
	r.dir.User(idp.User{ID: "u-new", Email: "new@example.com", Name: "New", GivenName: "New", FamilyName: "Person"})
	r.out.Reset()
	code := dirsync.Run(context.Background(), &r.out, r.dir, r.store, dirsync.InProcess{}, dirsync.Options{Now: func() time.Time { return day }})
	if code != 0 || len(r.store.accepted) != 1 || !strings.Contains(r.out.String(), "Phase two waits") {
		t.Fatalf("exit %d, %d changes:\n%s", code, len(r.store.accepted), r.out.String())
	}
	// A failing wait stops phase two too, and the run fails.
	r = joined(t)
	r.dir.Delete("u-sam")
	r.dir.User(idp.User{ID: "u-new", Email: "new@example.com", Name: "New", GivenName: "New", FamilyName: "Person"})
	code = r.sync(t, dirsync.Options{Wait: func(context.Context, string) error { return errors.New("no build") }})
	if code != 1 || len(r.store.accepted) != 1 {
		t.Fatalf("failing wait: exit %d, %d changes", code, len(r.store.accepted))
	}
}

// A run that removes no one still waits for the accepted state before
// phase two: an earlier run's removals may be accepted and not yet
// published. If it is not seen published, no one is added.
func TestWaitForEarlierRemovals(t *testing.T) {
	r := joined(t)
	r.store.head = "commit-earlier"
	r.dir.User(idp.User{ID: "u-new", Email: "new@example.com", Name: "New", GivenName: "New", FamilyName: "Person"})
	before := len(r.store.accepted)
	code := r.sync(t, dirsync.Options{Wait: func(context.Context, string) error { return errors.New("the build failed") }})
	if code != 1 || len(r.store.accepted) != before || !strings.Contains(r.out.String(), "phase two did not run") {
		t.Fatalf("exit %d, %d changes:\n%s", code, len(r.store.accepted)-before, r.out.String())
	}
	r.waits = nil
	if code := r.sync(t, dirsync.Options{}); code != 0 || !slices.Equal(r.waits, []string{"commit-earlier"}) || len(r.store.accepted) != before+1 {
		t.Fatalf("exit %d, waits %v, %d changes", code, r.waits, len(r.store.accepted)-before)
	}
}

func TestDryRun(t *testing.T) {
	r := joined(t)
	r.dir.Delete("u-sam")
	r.dir.User(idp.User{ID: "u-new", Email: "new@example.com", Name: "New", GivenName: "New", FamilyName: "Person"})
	before := r.store.file(t, "people/people.yaml")
	if code := r.sync(t, dirsync.Options{DryRun: true}); code != 0 {
		t.Fatal(code)
	}
	if len(r.store.accepted) != 0 || r.store.file(t, "people/people.yaml") != before {
		t.Fatal("a dry run changed something")
	}
	out := r.out.String()
	if !strings.Contains(out, "remove slee: deleted") || !strings.Contains(out, "add nperson") || !strings.Contains(out, "Dry run") {
		t.Errorf("output:\n%s", out)
	}
}

// A change the accepted policy moved past is made again.
func TestBehind(t *testing.T) {
	r := joined(t)
	r.dir.User(idp.User{ID: "u-new", Email: "new@example.com", Name: "New", GivenName: "New", FamilyName: "Person"})
	r.store.behind = 1
	if code := r.sync(t, dirsync.Options{}); code != 0 || len(r.store.accepted) != 1 {
		t.Fatalf("exit %d, %d changes", code, len(r.store.accepted))
	}
}

func TestMicrosoftSyncYAML(t *testing.T) {
	r := newRun(t, "schema: 1\nprovider: microsoft\ntenant: \"0f3e5c1a-1234-4abc-9def-0123456789ab\"\ngroups:\n  include: [\"ml-*\"]\n")
	r.dir.Group(idp.Group{ID: "8f2e7c1a-0000-4000-8000-000000000001", Name: "ML-Ops"}, "u-tim")
	if code := r.sync(t, dirsync.Options{}); code != 0 {
		t.Fatal(code)
	}
	g := r.store.file(t, "people/idp-groups.yaml")
	if !strings.Contains(g, "  ml-ops:\n") || strings.Contains(g, "idp_email") {
		t.Errorf("groups:\n%s", g)
	}
}
