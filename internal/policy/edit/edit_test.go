package edit_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/policy/source/memsource"
)

var now = time.Date(2026, 12, 18, 9, 30, 0, 0, time.UTC)

// example is a copy of the first-login example: tim, the group
// engineering, the delegated tag dev and the host dev-1.
func example(t *testing.T) *memsource.Mem {
	t.Helper()
	d, err := dirsource.Open("../testdata/first-login")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	m, err := memsource.Copy(d, load.MaxFileSize)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func newKey(t *testing.T, comment string) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + " " + comment
}

// apply writes a change into the tree.
func apply(m *memsource.Mem, c *edit.Change) {
	for name, data := range c.Files {
		m.Write(name, data)
	}
}

func read(t *testing.T, m *memsource.Mem, name string) string {
	t.Helper()
	data, ok := m.Read(name)
	if !ok {
		t.Fatalf("no file %s", name)
	}
	return string(data)
}

func TestAddPerson(t *testing.T) {
	m := example(t)
	key := newKey(t, "sarah@laptop")
	c, err := edit.AddPerson(m, now, edit.NewPerson{Username: "sarah", Name: "Sarah Chen", Email: "sarah@example.org", Keys: []string{key, key}, Groups: []string{"ml-research"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := edit.Check(m, c, now); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(c.Paths(), " "); got != "groups.yaml people/keys/sarah.pub people/people.yaml retired-ids" {
		t.Errorf("files %s", got)
	}
	apply(m, c)
	if p := read(t, m, "people/people.yaml"); !strings.HasSuffix(p, "  sarah:\n    uid: 10001\n    subid_start: 1879113728\n    name: \"Sarah Chen\"\n    email: \"sarah@example.org\"\n    status: \"active\"\n") {
		t.Errorf("people.yaml:\n%s", p)
	}
	if r := read(t, m, "retired-ids"); !strings.HasSuffix(r, "dev-1 2026-12-17\nuid 10001 sarah 2026-12-18\nsubid 1879113728 sarah 2026-12-18\ngid 40101 ml-research 2026-12-18\n") {
		t.Errorf("retired-ids:\n%s", r)
	}
	if g := read(t, m, "groups.yaml"); !strings.HasSuffix(g, "members: [user:tim]\n  ml-research:\n    gid: 40101\n    members: [user:sarah]\n") {
		t.Errorf("groups.yaml:\n%s", g)
	}
	if k := read(t, m, "people/keys/sarah.pub"); k != key+"\n" {
		t.Errorf("keys:\n%s", k)
	}

	// The next person follows, and a name is never taken twice.
	c, err = edit.AddPerson(m, now, edit.NewPerson{Username: "priya", Name: "Priya", Keys: []string{newKey(t, "p")}})
	if err != nil || !strings.Contains(string(c.Files["retired-ids"]), "uid 10002 priya") || edit.Check(m, c, now) != nil {
		t.Errorf("priya: %v", err)
	}
	for name, n := range map[string]edit.NewPerson{
		"taken":           {Username: "sarah", Name: "S", Keys: []string{key}},
		"a group's name":  {Username: "engineering", Name: "E", Keys: []string{key}},
		"malformed":       {Username: "Sarah", Name: "S", Keys: []string{key}},
		"no key":          {Username: "lee", Name: "Lee"},
		"no name":         {Username: "lee", Keys: []string{key}},
		"an RSA key":      {Username: "lee", Name: "Lee", Keys: []string{"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 x"}},
		"a bad group":     {Username: "lee", Name: "Lee", Keys: []string{key}, Groups: []string{"db-admin"}},
		"ends in -admin":  {Username: "lee-admin", Name: "Lee", Keys: []string{key}},
		"a reserved name": {Username: "systemd", Name: "S", Keys: []string{key}},
		"a device name":   {Username: "con", Name: "C", Keys: []string{key}},
	} {
		c, err := edit.AddPerson(m, now, n)
		if err == nil {
			err = edit.Check(m, c, now)
		}
		if err == nil {
			t.Errorf("%s: added", name)
		}
	}
}

// A person joins a group that groups.yaml has: only its members line
// changes, a sorted list stays sorted, and another shape is left to people
// with a note.
func TestAddToExistingGroup(t *testing.T) {
	m := example(t)
	head := "schema: 1\n# Our groups.\ngroups:\n"
	m.WriteString("groups.yaml", head+
		"  engineering:   # everyone\n    gid: 40100\n    members: [user:tim, user:zed]  # sorted\n"+
		"  ops:\n    gid: 40101\n    members: [user:zed,user:tim]\n"+
		"  block:\n    gid: 40102\n    members:\n      - user:tim\n")
	m.WriteString("retired-ids", read(t, m, "retired-ids")+"gid 40101 ops 2026-12-17\ngid 40102 block 2026-12-17\nuid 10001 zed 2026-12-17\nsubid 1879113728 zed 2026-12-17\n")
	m.WriteString("people/people.yaml", read(t, m, "people/people.yaml")+"  zed:\n    uid: 10001\n    subid_start: 1879113728\n    name: \"Zed\"\n    status: \"active\"\n")
	c, err := edit.AddPerson(m, now, edit.NewPerson{Username: "sarah", Name: "Sarah", Keys: []string{newKey(t, "s")}, Groups: []string{"engineering", "ops", "block", "new"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := edit.Check(m, c, now); err != nil {
		t.Fatal(err)
	}
	want := head +
		"  engineering:   # everyone\n    gid: 40100\n    members: [user:sarah, user:tim, user:zed]  # sorted\n" +
		"  ops:\n    gid: 40101\n    members: [user:zed,user:tim,user:sarah]\n" +
		"  block:\n    gid: 40102\n    members:\n      - user:tim\n" +
		"  new:\n    gid: 40103\n    members: [user:sarah]\n"
	if g := string(c.Files["groups.yaml"]); g != want {
		t.Errorf("groups.yaml:\n%s\nwant:\n%s", g, want)
	}
	if !strings.Contains(strings.Join(c.Notes, "\n"), "The group block") {
		t.Errorf("notes %q", c.Notes)
	}
	if r := string(c.Files["retired-ids"]); strings.Count(r, "gid 4010") != 4 {
		t.Errorf("retired-ids:\n%s", r)
	}

	// Removing a person keeps them in their groups: the references still
	// resolve.
	apply(m, c)
	c, err = edit.SetStatus(m, now, "sarah", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := edit.Check(m, c, now); err != nil || c.Files["groups.yaml"] != nil {
		t.Errorf("remove: %v, files %v", err, c.Paths())
	}
}

// A mapping written {} is not appended to: the lines are given to paste.
func TestAddPersonPaste(t *testing.T) {
	m := example(t)
	m.WriteString("groups.yaml", "schema: 1\ngroups: {}\n")
	m.WriteString("machines/dev.yaml", "schema: 1\nkind: delegated\nlogin: [user:tim]\nsudo: [user:tim]\n")
	_, err := edit.AddPerson(m, now, edit.NewPerson{Username: "lee", Name: "Lee", Keys: []string{newKey(t, "l")}, Groups: []string{"ops"}})
	if !errors.Is(err, edit.ErrPaste) || !strings.Contains(err.Error(), "  ops:\n    gid: 40101\n    members: [user:lee]\n") {
		t.Errorf("err = %v", err)
	}
}

// A state that fails its checks is not changed.
func TestBrokenBase(t *testing.T) {
	m := example(t)
	m.WriteString("people/people.yaml", "schema: 1\npeople:\n  tim:\n    uid: 10000\n")
	if _, err := edit.AddPerson(m, now, edit.NewPerson{Username: "lee", Name: "Lee", Keys: []string{newKey(t, "l")}}); !errors.Is(err, edit.ErrBase) {
		t.Errorf("err = %v", err)
	}
}

func TestRemoveRestore(t *testing.T) {
	m := example(t)
	later := now.Add(1500 * time.Millisecond)
	c, err := edit.SetStatus(m, later, "tim", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := edit.Check(m, c, later); err != nil {
		t.Fatal(err)
	}
	apply(m, c)
	if p := read(t, m, "people/people.yaml"); !strings.HasSuffix(p, "    status: \"removed\"\n    removed_at: \"2026-12-18T09:30:01Z\"\n") {
		t.Errorf("people.yaml:\n%s", p)
	}
	if _, err := edit.SetStatus(m, now, "tim", false); err == nil {
		t.Error("removed twice")
	}
	if _, err := edit.SetStatus(m, now, "nobody", false); err == nil {
		t.Error("removed nobody")
	}
	c, err = edit.SetStatus(m, now, "tim", true)
	if err != nil {
		t.Fatal(err)
	}
	apply(m, c)
	if p := read(t, m, "people/people.yaml"); strings.Contains(p, "removed") {
		t.Errorf("people.yaml:\n%s", p)
	}
}

// What bunkhoused enroll prints, with the sentences around it.
const printed = `
This host's entry for machines/enrolled.yaml, under hosts:

  gpu-3:
    host_key: "ed25519:mC5uQ0c2b2p4d1Jx8kxuRiV/iJRKjvVm4bmwiIXj6Y4="
    age_recipient: age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj
    tags: [tag:dev]
    enrolled_at: 2026-12-18T09:00:00Z
    fetch_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd"

Waiting for an admin to add this entry.
`

func TestParseEntry(t *testing.T) {
	e, err := edit.ParseEntry(printed)
	if err != nil {
		t.Fatal(err)
	}
	if e.Name != "gpu-3" || e.AgeRecipient[:5] != "age1z" || len(e.Tags) != 1 || e.Tags[0] != "tag:dev" ||
		!e.EnrolledAt.Equal(time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)) || !strings.HasPrefix(e.FetchKey, "ssh-ed25519 ") {
		t.Errorf("entry %+v", e)
	}
	for name, text := range map[string]string{
		"nothing":     "hello\n",
		"two entries": printed + "  gpu-4:\n",
		"no tags":     strings.Replace(printed, "    tags: [tag:dev]\n", "", 1),
		"a bad time":  strings.Replace(printed, "09:00:00Z", "09:00:00+01:00", 1),
		"twice":       strings.Replace(printed, "    tags:", "    tags: [tag:dev]\n    tags:", 1),
		"a stray key": strings.Replace(printed, "    tags:", "    owner: me\n    tags:", 1),
	} {
		if _, err := edit.ParseEntry(text); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

func TestAddHost(t *testing.T) {
	m := example(t)
	e, err := edit.ParseEntry(printed)
	if err != nil {
		t.Fatal(err)
	}
	c, err := edit.AddHost(m, now, e)
	if err != nil {
		t.Fatal(err)
	}
	apply(m, c)
	got := read(t, m, "machines/enrolled.yaml")
	if !strings.HasSuffix(got, "enrolled_at: 2026-12-17T09:30:00Z\n"+e.Lines()) || !strings.HasSuffix(got, "    fetch_key: \""+e.FetchKey+"\"\n") {
		t.Errorf("enrolled.yaml:\n%s", got)
	}
	retire(t, m, e)
	if err := edit.Check(m, &edit.Change{}, now); err != nil {
		t.Error(err)
	}
	if _, err := edit.AddHost(m, now, e); !errors.Is(err, edit.ErrEnrolled) {
		t.Errorf("added twice: %v", err)
	}
	for name, change := range map[string]func(*edit.Entry){
		"no such tag": func(e *edit.Entry) { e.Tags = []string{"tag:gpu"} },
		"no tags":     func(e *edit.Entry) { e.Tags = nil },
		"dev-1's key": func(e *edit.Entry) { e.HostKey = "ed25519:E3jd1jkxuRiV/iJRKjvVm4bmwiIXj6Y+J33UcEyjn5E=" },
		"a retired key": func(e *edit.Entry) {
			e.AgeRecipient = "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq"
		},
	} {
		e2, _ := edit.ParseEntry(printed)
		e2.Name = "gpu-4"
		change(&e2)
		if _, err := edit.AddHost(example(t), now, e2); err == nil {
			t.Errorf("%s: added", name)
		}
	}
	// A missing tag points to the command that makes it, then to the file.
	e2, _ := edit.ParseEntry(printed)
	e2.Name, e2.Tags = "gpu-4", []string{"tag:gpu"}
	if _, err := edit.AddHost(example(t), now, e2); err == nil || !strings.Contains(err.Error(), "make the tag first, with its kind and who may log in: bunkhouse tag add gpu --delegated|--protected --login REF ..., or write the file by hand") {
		t.Errorf("no such tag: %v", err)
	}

	// A file that is not there is made; one written {} is not appended to.
	m = example(t)
	m.Remove("machines/enrolled.yaml")
	c, err = edit.AddHost(m, now, e)
	if err != nil || string(c.Files["machines/enrolled.yaml"]) != "schema: 1\nhosts:\n"+e.Lines() {
		t.Errorf("new file: %v %q", err, c.Files["machines/enrolled.yaml"])
	}
	m.WriteString("machines/enrolled.yaml", "schema: 1\nhosts: {}\n")
	if _, err := edit.AddHost(m, now, e); !errors.Is(err, edit.ErrPaste) {
		t.Errorf("hosts: {}: %v", err)
	}
}

// retire appends the retired-ids lines that bunkhouse sign appends for a
// new host.
func retire(t *testing.T, m *memsource.Mem, e edit.Entry) {
	t.Helper()
	m.WriteString("retired-ids", read(t, m, "retired-ids")+
		"host_key "+e.HostKey+" "+e.Name+" 2026-12-18\nage_recipient "+e.AgeRecipient+" "+e.Name+" 2026-12-18\n")
}

// otherFetchKey is another ssh-ed25519 key.
const otherFetchKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"

// A host enrolled again keeps its identity and may bring a new fetch key:
// its entry's fetch_key line changes and nothing else does.
func TestReenroll(t *testing.T) {
	m := example(t)
	before := read(t, m, "machines/enrolled.yaml")
	// dev-1 was enrolled without a fetch key; its own entry, with one.
	dev1 := strings.SplitN(before, "hosts:\n", 2)[1]
	e, err := edit.ParseEntry(dev1 + "    fetch_key: \"" + otherFetchKey + " bunkhouse dev-1\"\n")
	if err != nil {
		t.Fatal(err)
	}
	c, err := edit.AddHost(m, now, e)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(c.Files["machines/enrolled.yaml"]); got != before+"    fetch_key: \""+otherFetchKey+" bunkhouse dev-1\"\n" {
		t.Errorf("added the key:\n%s", got)
	}
	apply(m, c)
	if err := edit.Check(m, &edit.Change{}, now); err != nil {
		t.Error(err)
	}
	if _, err := edit.AddHost(m, now, e); !errors.Is(err, edit.ErrEnrolled) {
		t.Errorf("the same again: %v", err)
	}
	// Another gpu host may not take dev-1's key.
	g, _ := edit.ParseEntry(printed)
	g.FetchKey = otherFetchKey + " stolen"
	if _, err := edit.AddHost(m, now, g); err == nil || !strings.Contains(err.Error(), "dev-1 has this fetch_key") {
		t.Errorf("a key on another host: %v", err)
	}
	// A new key replaces the line.
	e.FetchKey = strings.Split(printed, "fetch_key: \"")[1][:80]
	c, err = edit.AddHost(m, now, e)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(c.Files["machines/enrolled.yaml"]); got != before+"    fetch_key: \""+e.FetchKey+"\"\n" {
		t.Errorf("replaced the key:\n%s", got)
	}
	// The same name with another identity is still refused.
	e.HostKey = "ed25519:mC5uQ0c2b2p4d1Jx8kxuRiV/iJRKjvVm4bmwiIXj6Y4="
	if _, err := edit.AddHost(m, now, e); err == nil || !strings.Contains(err.Error(), "enrolled already") {
		t.Errorf("another identity: %v", err)
	}
}

func TestRemoveHost(t *testing.T) {
	m := example(t)
	e, _ := edit.ParseEntry(printed)
	c, err := edit.AddHost(m, now, e)
	if err != nil {
		t.Fatal(err)
	}
	before := read(t, m, "machines/enrolled.yaml")
	apply(m, c)
	retire(t, m, e)
	// A comment after the entry, at the mapping's own depth, is kept.
	m.WriteString("machines/enrolled.yaml", read(t, m, "machines/enrolled.yaml")+"  # the next host goes in rack 2\n")
	c, err = edit.RemoveHost(m, now, "gpu-3")
	if err != nil {
		t.Fatal(err)
	}
	if got := string(c.Files["machines/enrolled.yaml"]); got != before+"  # the next host goes in rack 2\n" {
		t.Errorf("removed:\n%s", got)
	}
	apply(m, c)
	if _, err := edit.RemoveHost(m, now, "gpu-3"); err == nil {
		t.Error("removed twice")
	}
	c, err = edit.RemoveHost(m, now, "dev-1")
	if err != nil {
		t.Fatal(err)
	}
	if got := string(c.Files["machines/enrolled.yaml"]); !strings.Contains(got, "hosts: {}\n") || strings.Contains(got, "dev-1") {
		t.Errorf("the last host:\n%s", got)
	}
}

// Review cli H6: a host that was taken out does not come back under its own
// name with its old identity.
func TestReviewCliH6(t *testing.T) {
	m := example(t)
	c, err := edit.RemoveHost(m, now, "dev-1")
	if err != nil {
		t.Fatal(err)
	}
	apply(m, c)
	e := edit.Entry{
		Name:         "dev-1",
		HostKey:      "ed25519:E3jd1jkxuRiV/iJRKjvVm4bmwiIXj6Y+J33UcEyjn5E=",
		AgeRecipient: "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq",
		Tags:         []string{"tag:dev"},
		EnrolledAt:   now,
	}
	if _, err := edit.AddHost(m, now, e); err == nil || !strings.Contains(err.Error(), "retired") {
		t.Errorf("the old identity came back: %v", err)
	}
}

// Review cli M12: an entry with blank lines and comments between its keys
// is still one entry. Taking it out takes every line of it, and a new
// fetch_key replaces the one after the blank line rather than adding a
// second.
func TestReviewCliM12(t *testing.T) {
	const head = "schema: 1\nhosts:\n"
	const dev1 = "  dev-1:\n" +
		"    host_key: \"ed25519:E3jd1jkxuRiV/iJRKjvVm4bmwiIXj6Y+J33UcEyjn5E=\"\n" +
		"\n" +
		"# the age key was rotated by hand once\n" +
		"    age_recipient: age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq\n" +
		"    tags: [tag:dev]\n" +
		"      # indented deeper\n" +
		"    enrolled_at: 2026-12-17T09:30:00Z\n" +
		"\n" +
		"    fetch_key: \"" + otherFetchKey + " old\"\n"
	const gpu3 = "\n  # rack 2\n  gpu-3:\n" +
		"    host_key: \"ed25519:mC5uQ0c2b2p4d1Jx8kxuRiV/iJRKjvVm4bmwiIXj6Y4=\"\n" +
		"    age_recipient: age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj\n" +
		"    tags: [tag:dev]\n" +
		"    enrolled_at: 2026-12-18T09:00:00Z\n"
	m := example(t)
	m.WriteString("machines/enrolled.yaml", head+dev1+gpu3)
	retire(t, m, edit.Entry{Name: "gpu-3", HostKey: "ed25519:mC5uQ0c2b2p4d1Jx8kxuRiV/iJRKjvVm4bmwiIXj6Y4=", AgeRecipient: "age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj"})
	if err := edit.Check(m, &edit.Change{}, now); err != nil {
		t.Fatal(err)
	}

	c, err := edit.RemoveHost(m, now, "dev-1")
	if err != nil {
		t.Fatal(err)
	}
	if got := string(c.Files["machines/enrolled.yaml"]); got != head+gpu3 {
		t.Errorf("removed:\n%s", got)
	}
	if err := edit.Check(m, c, now); err != nil {
		t.Error(err)
	}

	e := edit.Entry{Name: "dev-1", HostKey: "ed25519:E3jd1jkxuRiV/iJRKjvVm4bmwiIXj6Y+J33UcEyjn5E=",
		AgeRecipient: "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq",
		Tags:         []string{"tag:dev"}, EnrolledAt: time.Date(2026, 12, 17, 9, 30, 0, 0, time.UTC),
		FetchKey: strings.Split(printed, "fetch_key: \"")[1][:80]}
	c, err = edit.AddHost(m, now, e)
	if err != nil {
		t.Fatal(err)
	}
	want := head + strings.Replace(dev1, otherFetchKey+" old", e.FetchKey, 1) + gpu3
	if got := string(c.Files["machines/enrolled.yaml"]); got != want {
		t.Errorf("replaced the key:\n%s", got)
	}
}

// Review cli M13: adding a member to a group's one-line list changes only
// the bytes of the new member and one separator, written as the list
// already writes them; every other byte of groups.yaml stays.
func TestReviewCliM13(t *testing.T) {
	for _, c := range []struct{ list, want string }{
		{"[user:tim]", "[user:sarah, user:tim]"},
		{"[user:tim,user:zed]", "[user:sarah,user:tim,user:zed]"},
		{"[ user:tim ,  user:zed ]", "[ user:sarah ,  user:tim ,  user:zed ]"},
		{"[user:zed,user:tim]", "[user:zed,user:tim,user:sarah]"},
		{"[ user:abe ]", "[ user:abe, user:sarah ]"},
		{"[]", "[user:sarah]"},
	} {
		m := example(t)
		head := "schema: 1\ngroups:\n  engineering:\n    gid: 40100\n    members:   "
		tail := "   # the team\n"
		m.WriteString("groups.yaml", head+c.list+tail)
		for _, u := range []string{"abe", "zed"} {
			if strings.Contains(c.list, u) {
				uid := map[string]string{"abe": "10001", "zed": "10002"}[u]
				sub := map[string]string{"abe": "1879113728", "zed": "1879179264"}[u]
				m.WriteString("people/people.yaml", read(t, m, "people/people.yaml")+"  "+u+":\n    uid: "+uid+"\n    subid_start: "+sub+"\n    name: \""+u+"\"\n    status: \"active\"\n")
				m.WriteString("retired-ids", read(t, m, "retired-ids")+"uid "+uid+" "+u+" 2026-12-17\nsubid "+sub+" "+u+" 2026-12-17\n")
			}
		}
		ch, err := edit.AddPerson(m, now, edit.NewPerson{Username: "sarah", Name: "Sarah", Keys: []string{newKey(t, "s")}, Groups: []string{"engineering"}})
		if err != nil {
			t.Fatalf("%s: %v", c.list, err)
		}
		if got := string(ch.Files["groups.yaml"]); got != head+c.want+tail {
			t.Errorf("%s: got\n%s\nwant\n%s", c.list, got, head+c.want+tail)
		}
		if err := edit.Check(m, ch, now); err != nil {
			t.Errorf("%s: %v", c.list, err)
		}
	}
}
