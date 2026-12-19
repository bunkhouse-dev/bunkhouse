package load_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source"
	"bunkhouse.io/internal/policy/source/memsource"
)

// faulty is a source that adds entries with names no file may have, and
// fails to list or read where it is told to, as a broken backend could.
type faulty struct {
	*memsource.Mem
	badNames  map[string]string // directory, then a name to add to its listing
	listFails map[string]bool
	readFails map[string]bool
}

func (f faulty) ReadDir(dir string) ([]source.Entry, error) {
	if f.listFails[dir] {
		return nil, errors.New("listing failed\nwith a second line")
	}
	entries, err := f.Mem.ReadDir(dir)
	if name, ok := f.badNames[dir]; ok {
		entries = append(entries, source.Entry{Name: name, Kind: source.File})
	}
	return entries, err
}

func (f faulty) ReadFile(name string, max int64) ([]byte, error) {
	if f.readFails[name] {
		return nil, errors.New("read failed")
	}
	return f.Mem.ReadFile(name, max)
}

func TestFaultySource(t *testing.T) {
	withDirs := func(t *testing.T) *memsource.Mem {
		m := example(t)
		m.WriteString("people/admin-keys/tim.pub", edKey+"\n")
		m.WriteString("people/admin-dotfiles/tim/.bashrc", "x\n")
		m.WriteString("dotfiles/.config/x", "x\n")
		return m
	}
	for _, c := range []struct {
		name string
		src  func(m *memsource.Mem) faulty
		want []string
	}{
		{"the root cannot be listed", func(m *memsource.Mem) faulty {
			return faulty{Mem: m, listFails: map[string]bool{".": true}}
		}, []string{":0 blocking 1"}},
		{"people cannot be listed", func(m *memsource.Mem) faulty {
			return faulty{Mem: m, listFails: map[string]bool{"people": true}}
		}, []string{"people:0 blocking 1"}},
		{"people/keys cannot be listed", func(m *memsource.Mem) faulty {
			return faulty{Mem: m, listFails: map[string]bool{"people/keys": true}}
		}, []string{"people/keys:0 blocking 1"}},
		{"people/admin-dotfiles cannot be listed", func(m *memsource.Mem) faulty {
			return faulty{Mem: m, listFails: map[string]bool{"people/admin-dotfiles": true}}
		}, []string{"people/admin-dotfiles:0 blocking 1"}},
		{"a dotfiles directory cannot be listed", func(m *memsource.Mem) faulty {
			return faulty{Mem: m, listFails: map[string]bool{"dotfiles/.config": true}}
		}, []string{"dotfiles/.config:0 blocking 1"}},
		{"a file cannot be read", func(m *memsource.Mem) faulty {
			return faulty{Mem: m, readFails: map[string]bool{"groups.yaml": true}}
		}, []string{"groups.yaml:0 blocking 1"}},
		{"bad names", func(m *memsource.Mem) faulty {
			return faulty{Mem: m, badNames: map[string]string{
				".":                         "..",
				"machines":                  "a/b.yaml",
				"people/keys":               "",
				"people/admin-dotfiles":     ".",
				"people/admin-dotfiles/tim": "x\x00y",
			}}
		}, []string{":0 blocking 1", "machines:0 blocking 1", "people/keys:0 blocking 1", "people/admin-dotfiles:0 blocking 1", "people/admin-dotfiles/tim:0 blocking 1"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, findings := load.Load(c.src(withDirs(t)))
			expect(t, findings, c.want...)
			for _, f := range findings {
				if strings.ContainsAny(f.String(), "\n\x00") {
					t.Errorf("a finding holds a line break or a NUL: %q", f.String())
				}
			}
		})
	}
}

// TestMoreRules covers the remaining ways a file can be wrong.
func TestMoreRules(t *testing.T) {
	runRules(t, []rule{
		{"a quorum that is not an integer", replace("admins.yaml", "  admins: 1", "  admins: one"), []string{"admins.yaml:5 blocking 1"}},
		{"a quorum that is a single value", replace("admins.yaml", "quorum:\n  admins: 1\n  privileged: 1\n  approval: 1\n", "quorum: 1\n"), []string{"admins.yaml:4 blocking 1"}},
		{"ttl.privileged not a duration", replace("admins.yaml", "privileged: 24h", `privileged: "1y"`), []string{"admins.yaml:10 blocking 1"}},
		{"groups.yaml outside the profile", write("groups.yaml", "schema: 1\ngroups: !!map {}\n"), []string{"groups.yaml:2 blocking 1"}},
		{"people/people.yaml outside the profile", write("people/people.yaml", "schema: 2\npeople: {}\n"), []string{"people/people.yaml:1 blocking 1"}},
		{"machines/enrolled.yaml outside the profile", write("machines/enrolled.yaml", "schema: 1\nhosts: {}\n---\n"), []string{"machines/enrolled.yaml:3 blocking 1"}},
		{"a tag file outside the profile", write("machines/dev.yaml", ""), []string{"machines/dev.yaml:1 blocking 1"}},
		{"a kind that is a list", replace("machines/dev.yaml", "kind: delegated", "kind: [delegated]"), []string{"machines/dev.yaml:2 blocking 1"}},
		{"a list item that is a mapping", replace("machines/dev.yaml", "login: [group:engineering]", "login:\n  - group: engineering"), []string{"machines/dev.yaml:4 blocking 1"}},
		{"members that are a mapping", replace("groups.yaml", "[user:tim]", "{}"), []string{"groups.yaml:5 blocking 1"}},
		{"people/admin-dotfiles that is a file", write("people/admin-dotfiles", "x\n"), []string{"people/admin-dotfiles:0 blocking 1"}},
		{"people/keys/tim.pub that is a directory", func(t *testing.T, m *memsource.Mem) { m.Remove("people/keys/tim.pub"); m.Mkdir("people/keys/tim.pub") }, []string{"people/keys/tim.pub:0 blocking 1"}},
		{"a retired-ids line that is not UTF-8", write("retired-ids", "uid 10000 \xfe 2026-12-17\n"), []string{"retired-ids:1 blocking 1"}},
		{"a recipient file with a byte order mark", write("people/keys/tim.age", "\ufeff"+recipient+"\n"), []string{"people/keys/tim.age:1 blocking 1"}},
	})
}

func TestFindingStrings(t *testing.T) {
	for _, c := range []struct {
		f    load.Finding
		want string
	}{
		{load.Finding{Severity: load.Blocking, Check: 2, Pos: load.Pos{File: "a.yaml", Line: 3, Column: 4}, Message: "m"}, "a.yaml:3:4: blocking 2: m"},
		{load.Finding{Severity: load.FollowUp, Check: 5, Pos: load.Pos{File: "b"}, Message: "m"}, "b: follow-up 5: m"},
		{load.Finding{Pos: load.Pos{File: "d"}, Message: "m"}, "d: unknown 0: m"},
	} {
		if got := c.f.String(); got != c.want {
			t.Errorf("String() = %q, want %q", got, c.want)
		}
	}
	if load.Blocked([]load.Finding{{Severity: load.FollowUp}}) {
		t.Error("Blocked with no blocking finding")
	}
	if !load.Blocked([]load.Finding{{Severity: load.FollowUp}, {Severity: load.Blocking}}) {
		t.Error("not Blocked with a blocking finding")
	}
}

func TestQuote(t *testing.T) {
	for in, want := range map[string]string{
		"plain":                       `"plain"`,
		"line\nbreak":                 `"line\nbreak"`,
		strings.Repeat("a", 64):       `"` + strings.Repeat("a", 64) + `"`,
		strings.Repeat("a", 65):       `"` + strings.Repeat("a", 64) + `"...`,
		strings.Repeat("a", 63) + "é": `"` + strings.Repeat("a", 63) + `"...`,
	} {
		if got := load.Quote(in); got != want {
			t.Errorf("Quote(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestValues(t *testing.T) {
	if !(load.Person{Status: "active"}).Active() || (load.Person{Status: "removed"}).Active() {
		t.Error("Active does not follow status")
	}
	if got := (load.Ref{Prefix: "group", Name: "ml"}).String(); got != "group:ml" {
		t.Errorf("Ref.String() = %q", got)
	}
}

// TestRenderPeople: the fixed form of C1's example, with every optional key.
func TestRenderPeople(t *testing.T) {
	people := []load.Person{
		{
			Username:   "sarah",
			UID:        load.Value[int64]{V: 10042},
			SubIDStart: load.Value[int64]{V: 1881800704},
			Name:       `Sarah "S" Chen \ ML`,
			Email:      load.Value[string]{Pos: load.Pos{Line: 1}, V: "sarah@example.com"},
			IDPID:      load.Value[string]{Pos: load.Pos{Line: 1}, V: "118234567890123456789"},
			Status:     "removed",
			RemovedAt:  time.Date(2026, 12, 17, 9, 30, 0, 0, time.UTC),
		},
		{Username: "tim", UID: load.Value[int64]{V: 10000}, SubIDStart: load.Value[int64]{V: 1879048192}, Name: "Tim", Status: "active"},
	}
	want := `schema: 1
people:
  tim:
    uid: 10000
    subid_start: 1879048192
    name: "Tim"
    status: "active"
  sarah:
    uid: 10042
    subid_start: 1881800704
    name: "Sarah \"S\" Chen \\ ML"
    email: "sarah@example.com"
    idp_id: "118234567890123456789"
    status: "removed"
    removed_at: "2026-12-17T09:30:00Z"
`
	if got := string(load.RenderPeople(people)); got != want {
		t.Errorf("RenderPeople =\n%s\nwant\n%s", got, want)
	}
	if got := string(load.RenderPeople(nil)); got != "schema: 1\npeople: {}\n" {
		t.Errorf("RenderPeople(nil) = %q", got)
	}
	m := example(t)
	m.Write("people/people.yaml", []byte(want))
	m.WriteString("retired-ids", "")
	p, findings := load.Load(m)
	expect(t, findings)
	if len(p.People) != 2 || p.People[1].Name != `Sarah "S" Chen \ ML` || !p.People[0].Active() {
		t.Errorf("the rendering loads as %+v", p.People)
	}
}
