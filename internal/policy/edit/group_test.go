package edit_test

import (
	"errors"
	"strings"
	"testing"

	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/usernames"
)

// A group made by hand: the next GID, its retired-ids line, its members as
// one sorted list, and the rest of groups.yaml as it was.
func TestAddGroup(t *testing.T) {
	m := example(t)
	head := read(t, m, "groups.yaml")
	c, err := edit.AddGroup(m, now, "ml-research", []string{"group:engineering", "user:tim", "user:tim"})
	if err != nil {
		t.Fatal(err)
	}
	if err := edit.Check(m, c, now); err != nil {
		t.Fatal(err)
	}
	if g := string(c.Files["groups.yaml"]); g != head+"  ml-research:\n    gid: 40101\n    members: [group:engineering, user:tim]\n" {
		t.Errorf("groups.yaml:\n%s", g)
	}
	if r := string(c.Files["retired-ids"]); !strings.HasSuffix(r, "\ngid 40101 ml-research 2026-12-18\n") {
		t.Errorf("retired-ids:\n%s", r)
	}
	apply(m, c)

	// No members is an empty list.
	c, err = edit.AddGroup(m, now, "ops", nil)
	if err != nil || !strings.HasSuffix(string(c.Files["groups.yaml"]), "  ops:\n    gid: 40102\n    members: []\n") || edit.Check(m, c, now) != nil {
		t.Errorf("ops: %v\n%s", err, c.Files["groups.yaml"])
	}

	for name, tt := range map[string]struct {
		group   string
		members []string
		want    string
	}{
		"taken":           {"engineering", nil, "in groups.yaml already"},
		"a person's name": {"tim", nil, "is a person"},
		"malformed":       {"ML", nil, "group name"},
		"ends in -admin":  {"db-admin", nil, "-admin"},
		"bare person":     {"x", []string{"tim"}, `"tim" has no prefix: a reference is user:NAME for a person or a service account, or group:NAME for a group (did you mean "user:tim"?)`},
		"bare group":      {"x", []string{"enginering"}, `(did you mean "group:engineering"?)`},
		"unknown group":   {"x", []string{"group:enginering"}, `there is no group "enginering" in groups.yaml or people/idp-groups.yaml (did you mean "group:engineering"?)`},
		"unknown person":  {"x", []string{"user:tia"}, `there is no person or service account "tia" in people/people.yaml or people/service-accounts.yaml (did you mean "user:tim"?)`},
		"a tag":           {"x", []string{"tag:dev"}, "is not user:NAME or group:NAME"},
		"itself":          {"x", []string{"group:x"}, `there is no group "x"`},
	} {
		if _, err := edit.AddGroup(m, now, tt.group, tt.members); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
	}

	// groups: {} is not appended to: the lines are given to paste.
	m.WriteString("groups.yaml", "schema: 1\ngroups: {}\n")
	m.WriteString("machines/dev.yaml", "schema: 1\nkind: delegated\nlogin: [user:tim]\nsudo: [user:tim]\n")
	if _, err := edit.AddGroup(m, now, "lab", []string{"user:tim"}); !errors.Is(err, edit.ErrPaste) || !strings.Contains(err.Error(), "  lab:\n    gid: 40102\n    members: [user:tim]\n") {
		t.Errorf("paste: %v", err)
	}
}

// Members change in place, one at a time, every other byte as it was; a
// list in another shape, and a group from the directory, are refused.
func TestChangeGroup(t *testing.T) {
	m := example(t)
	head := "schema: 1\n# Our groups.\ngroups:\n"
	m.WriteString("groups.yaml", head+
		"  engineering:   # everyone\n    gid: 40100\n    members: [user:tim]  # sorted\n"+
		"  block:\n    gid: 40101\n    members:\n      - user:tim\n")
	m.WriteString("retired-ids", read(t, m, "retired-ids")+"gid 40101 block 2026-12-17\n")
	c, err := edit.ChangeGroup(m, now, "engineering", []string{"group:block"}, []string{"user:tim"})
	if err != nil {
		t.Fatal(err)
	}
	want := head + "  engineering:   # everyone\n    gid: 40100\n    members: [group:block]  # sorted\n" + "  block:\n    gid: 40101\n    members:\n      - user:tim\n"
	if g := string(c.Files["groups.yaml"]); g != want {
		t.Errorf("groups.yaml:\n%s\nwant:\n%s", g, want)
	}
	if c.Summary != "change the group engineering: take out user:tim, add group:block" {
		t.Errorf("summary %q", c.Summary)
	}
	// The change takes tim out of the group that dev logs in by, which
	// is allowed: dev's own sudo still names him.
	if err := edit.Check(m, c, now); err != nil {
		t.Fatal(err)
	}

	for name, tt := range map[string]struct {
		group       string
		add, remove []string
		want        string
	}{
		"another shape":  {"block", []string{"group:engineering"}, nil, "does not write members as a one-line list"},
		"not a member":   {"engineering", nil, []string{"group:block"}, `"group:block" is not a member of the group engineering`},
		"a member":       {"engineering", []string{"user:tim"}, nil, "is a member of the group engineering already"},
		"itself":         {"engineering", []string{"group:engineering"}, nil, "cannot be a member of itself"},
		"no such group":  {"enginering", []string{"user:tim"}, nil, `there is no group "enginering" in groups.yaml (did you mean "engineering"?)`},
		"nothing":        {"engineering", nil, nil, "give --add-member or --remove-member"},
		"bare to remove": {"engineering", nil, []string{"tim"}, `(did you mean "user:tim"?)`},
	} {
		if _, err := edit.ChangeGroup(m, now, tt.group, tt.add, tt.remove); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
	}

	// A cycle is the checks' to refuse.
	m.WriteString("groups.yaml", head+"  engineering:\n    gid: 40100\n    members: [user:tim]\n  block:\n    gid: 40101\n    members: [group:engineering]\n")
	c, err = edit.ChangeGroup(m, now, "engineering", []string{"group:block"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := edit.Check(m, c, now); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Errorf("a cycle: %v", err)
	}
}

// A group from the directory follows it: no command changes it.
func TestMirroredGroup(t *testing.T) {
	m := example(t)
	m.WriteString("sync.yaml", "schema: 1\nprovider: google\ndomain: example.org\n")
	m.WriteString("usernames.go", string(usernames.Starter))
	m.WriteString("people/people.yaml", strings.Replace(read(t, m, "people/people.yaml"), "    status:", "    email: \"tim@example.org\"\n    idp_id: \"1\"\n    status:", 1))
	m.WriteString("people/idp-groups.yaml", "schema: 1\ngroups:\n  ml-research:\n    gid: 40101\n    idp_id: \"g1\"\n    status: \"active\"\n    members:\n      - \"user:tim\"\n")
	m.WriteString("retired-ids", read(t, m, "retired-ids")+"gid 40101 ml-research 2026-12-17\n")
	for name, err := range map[string]error{
		"set":    second(edit.ChangeGroup(m, now, "ml-research", []string{"user:tim"}, nil)),
		"remove": second(edit.RemoveGroup(m, now, "ml-research")),
		"add":    second(edit.AddGroup(m, now, "ml-research", nil)),
	} {
		if err == nil || !strings.Contains(err.Error(), "the group ml-research comes from Google Workspace: the sync job writes it in people/idp-groups.yaml, and it follows the directory") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func second[T any](_ T, err error) error { return err }

// A group goes only when nothing refers to it; its entry's lines go and
// nothing else, and the last one leaves groups written {}.
func TestRemoveGroup(t *testing.T) {
	m := example(t)
	if _, err := edit.RemoveGroup(m, now, "engineering"); err == nil || !strings.Contains(err.Error(), "the group engineering is still in use, so it stays: login of tag:dev") {
		t.Errorf("in use: %v", err)
	}
	m.WriteString("groups.yaml", "schema: 1\ngroups:\n  engineering:\n    gid: 40100\n    members: [user:tim]\n  # spare\n  spare:  # for later\n    gid: 40101\n\n    # nobody yet\n    members: []\n  # the end\n")
	m.WriteString("retired-ids", read(t, m, "retired-ids")+"gid 40101 spare 2026-12-17\n")
	c, err := edit.RemoveGroup(m, now, "spare")
	if err != nil {
		t.Fatal(err)
	}
	if g, want := string(c.Files["groups.yaml"]), "schema: 1\ngroups:\n  engineering:\n    gid: 40100\n    members: [user:tim]\n  # spare\n  # the end\n"; g != want {
		t.Errorf("groups.yaml:\n%s\nwant:\n%s", g, want)
	}
	if err := edit.Check(m, c, now); err != nil {
		t.Fatal(err)
	}

	// The last group.
	m.WriteString("machines/dev.yaml", "schema: 1\nkind: delegated\nlogin: [user:tim]\nsudo: [user:tim]\n")
	m.WriteString("groups.yaml", "schema: 1\ngroups:\n  engineering:\n    gid: 40100\n    members: [user:tim]\n")
	c, err = edit.RemoveGroup(m, now, "engineering")
	if err != nil {
		t.Fatal(err)
	}
	if g := string(c.Files["groups.yaml"]); g != "schema: 1\ngroups: {}\n" {
		t.Errorf("groups.yaml:\n%s", g)
	}
	if err := edit.Check(m, c, now); err != nil {
		t.Errorf("the last group: %v", err)
	}
}
