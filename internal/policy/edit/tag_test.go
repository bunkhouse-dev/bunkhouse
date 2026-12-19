package edit_test

import (
	"errors"
	"strings"
	"testing"

	"bunkhouse.io/internal/policy/edit"
)

// A new tag's file: the kind, then each key given, sorted, in C1's order.
// It is signed, so only the checks that signing satisfies are left.
func TestAddTag(t *testing.T) {
	m := example(t)
	c, err := edit.AddTag(m, now, edit.NewTag{
		Name: "gpu", Kind: "protected",
		Login:              []string{"user:tim", "group:engineering"},
		AllowedLocalGroups: []string{"video", "render"},
		LocalGroups:        []edit.LocalGrant{{Group: "render", Member: "group:engineering"}, {Group: "video", Member: "user:tim"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "schema: 1\nkind: protected\nlogin: [group:engineering, user:tim]\nallowed_local_groups: [render, video]\nlocal_groups:\n  render: [group:engineering]\n  video: [user:tim]\n"
	if got := string(c.Files["machines/gpu.yaml"]); got != want {
		t.Errorf("gpu.yaml:\n%s\nwant:\n%s", got, want)
	}
	if c.Summary != "add the protected tag gpu" {
		t.Errorf("summary %q", c.Summary)
	}
	if err := edit.CheckBeforeSigning(m, c, now); err != nil {
		t.Fatal(err)
	}
	// Unsigned, the checks refuse it: the kind is signed.
	if err := edit.Check(m, c, now); err == nil {
		t.Error("a new tag passes the checks unsigned")
	}

	c, err = edit.AddTag(m, now, edit.NewTag{Name: "inference", Kind: "protected", AdminOnly: true})
	if err != nil || string(c.Files["machines/inference.yaml"]) != "schema: 1\nkind: protected\nadmin_only: true\n" {
		t.Errorf("admin-only: %v\n%s", err, c.Files["machines/inference.yaml"])
	}

	for name, tt := range map[string]struct {
		tag  edit.NewTag
		want string
	}{
		"no kind":           {edit.NewTag{Name: "x"}, "give the kind, --delegated or --protected"},
		"there already":     {edit.NewTag{Name: "dev", Kind: "delegated"}, "has its file machines/dev.yaml already"},
		"enrolled":          {edit.NewTag{Name: "enrolled", Kind: "protected"}, "reserved"},
		"malformed":         {edit.NewTag{Name: "GPU", Kind: "protected"}, "tag, host or secret name"},
		"sudo on protected": {edit.NewTag{Name: "x", Kind: "protected", Sudo: []string{"user:tim"}}, "--sudo: tag:x is protected, and sudo is allowed only on a delegated tag: a key on the wrong kind of tag is an error, not ignored"},
		"admins on delegated": {edit.NewTag{Name: "x", Kind: "delegated", StandingAdmins: []string{"user:tim"}},
			"--standing-admin: tag:x is delegated, and standing_admins is allowed only on a protected tag"},
		"allowed on delegated":  {edit.NewTag{Name: "x", Kind: "delegated", AllowedLocalGroups: []string{"render"}}, "allowed_local_groups is allowed only on a protected tag"},
		"admin-only delegated":  {edit.NewTag{Name: "x", Kind: "delegated", AdminOnly: true}, "admin_only is allowed only on a protected tag"},
		"admin-only with login": {edit.NewTag{Name: "x", Kind: "protected", AdminOnly: true, Login: []string{"user:tim"}}, "with admin_only: true, login"},
		"no admin account":      {edit.NewTag{Name: "x", Kind: "protected", StandingAdmins: []string{"user:tim"}}, "there is no file people/admin-keys/tim.pub"},
		"a refused group":       {edit.NewTag{Name: "x", Kind: "protected", AllowedLocalGroups: []string{"docker"}}, "docker is a refused local group"},
		"not allowed": {edit.NewTag{Name: "x", Kind: "protected", LocalGroups: []edit.LocalGrant{{Group: "render", Member: "user:tim"}}},
			"render is not in its allowed_local_groups"},
		"a managed group's name": {edit.NewTag{Name: "x", Kind: "delegated", LocalGroups: []edit.LocalGrant{{Group: "engineering", Member: "user:tim"}}}, "is the name of a managed group"},
		"a bare login":           {edit.NewTag{Name: "x", Kind: "delegated", Login: []string{"engineering"}}, `(did you mean "group:engineering"?)`},
	} {
		if _, err := edit.AddTag(m, now, tt.tag); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
	}

	// A name whose file was deleted comes back only with its kind.
	m.WriteString("retired-ids", read(t, m, "retired-ids")+"tag old delegated 2026-12-01\n")
	if _, err := edit.AddTag(m, now, edit.NewTag{Name: "old", Kind: "protected"}); err == nil || !strings.Contains(err.Error(), "was delegated before") {
		t.Errorf("retired kind: %v", err)
	}
	if _, err := edit.AddTag(m, now, edit.NewTag{Name: "old", Kind: "delegated"}); err != nil {
		t.Errorf("retired, same kind: %v", err)
	}
}

// tag set changes lists in place, keeps every other byte, and adds a key
// the file lacks at its end.
func TestChangeTag(t *testing.T) {
	m := example(t)
	head := "# The team's sandboxes.\nschema: 1\nkind: delegated\n"
	m.WriteString("machines/dev.yaml", head+"login: [group:engineering]   # everyone\nsudo: [user:tim]\n")
	c, err := edit.ChangeTag(m, now, "dev", edit.TagChange{
		AddSudo:  []string{"group:engineering"},
		AddLocal: []edit.LocalGrant{{Group: "docker", Member: "group:engineering"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := head + "login: [group:engineering]   # everyone\nsudo: [group:engineering, user:tim]\nlocal_groups:\n  docker: [group:engineering]\n"
	if got := string(c.Files["machines/dev.yaml"]); got != want {
		t.Errorf("dev.yaml:\n%s\nwant:\n%s", got, want)
	}
	if err := edit.Check(m, c, now); err != nil {
		t.Fatalf("an unsigned change: %v", err)
	}
	apply(m, c)

	// A second local group goes after the first; emptying a list takes its
	// line out, and the last one takes local_groups with it.
	c, err = edit.ChangeTag(m, now, "dev", edit.TagChange{AddLocal: []edit.LocalGrant{{Group: "kvm", Member: "user:tim"}}, RemoveSudo: []string{"user:tim"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(c.Files["machines/dev.yaml"]); !strings.HasSuffix(got, "sudo: [group:engineering]\nlocal_groups:\n  docker: [group:engineering]\n  kvm: [user:tim]\n") {
		t.Errorf("dev.yaml:\n%s", got)
	}
	apply(m, c)
	c, err = edit.ChangeTag(m, now, "dev", edit.TagChange{RemoveLocal: []edit.LocalGrant{{Group: "docker", Member: "group:engineering"}, {Group: "kvm", Member: "user:tim"}}})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(c.Files["machines/dev.yaml"]); got != head+"login: [group:engineering]   # everyone\nsudo: [group:engineering]\n" {
		t.Errorf("dev.yaml:\n%s", got)
	}
	if err := edit.Check(m, c, now); err != nil {
		t.Fatal(err)
	}

	// The kind never changes; the same kind is no change of kind.
	if _, err := edit.ChangeTag(m, now, "dev", edit.TagChange{Kind: "protected", AddLogin: []string{"user:tim"}}); !errors.Is(err, edit.ErrKind) || !strings.Contains(err.Error(), "bunkhouse tag add NAME --protected") {
		t.Errorf("a change of kind: %v", err)
	}
	if _, err := edit.ChangeTag(m, now, "dev", edit.TagChange{Kind: "delegated", AddLogin: []string{"user:tim"}}); err != nil {
		t.Errorf("the same kind: %v", err)
	}

	m.WriteString("machines/dev.yaml", head+"login:\n  - group:engineering\nsudo: [user:tim]\n")
	for name, tt := range map[string]struct {
		tag    string
		change edit.TagChange
		want   string
	}{
		"another shape":    {"dev", edit.TagChange{AddLogin: []string{"user:tim"}}, "machines/dev.yaml writes login in a form the tool does not change"},
		"not there":        {"dev", edit.TagChange{RemoveSudo: []string{"group:engineering"}}, "group:engineering is not in sudo of machines/dev.yaml"},
		"there already":    {"dev", edit.TagChange{AddSudo: []string{"user:tim"}}, "user:tim is in sudo of machines/dev.yaml already"},
		"wrong kind":       {"dev", edit.TagChange{Allow: []string{"render"}}, "allowed_local_groups is allowed only on a protected tag"},
		"no such tag":      {"dve", edit.TagChange{AddLogin: []string{"user:tim"}}, `there is no tag "dve": no file machines/dve.yaml (did you mean "dev"?)`},
		"nothing":          {"dev", edit.TagChange{}, "nothing to change"},
		"no local group":   {"dev", edit.TagChange{RemoveLocal: []edit.LocalGrant{{Group: "docker", Member: "user:tim"}}}, "has no local group docker"},
		"an unknown login": {"dev", edit.TagChange{AddSudo: []string{"group:enginering"}}, `(did you mean "group:engineering"?)`},
	} {
		if _, err := edit.ChangeTag(m, now, tt.tag, tt.change); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
	}
}

// tag set adds user_limits at the end, sets one limit line in place and
// adds another under the block, keeps every other byte, and takes the
// whole block out with --no-user-limits. Limits are unsigned, so each
// change passes the checks unsigned.
func TestChangeTagUserLimits(t *testing.T) {
	m := example(t)
	head := "# The team's sandboxes.\nschema: 1\nkind: delegated\nlogin: [group:engineering]\nsudo: [user:tim]\n"
	m.WriteString("machines/dev.yaml", head)
	c, err := edit.ChangeTag(m, now, "dev", edit.TagChange{UserMemory: "65536M", UserCPUs: "16", UserTasks: "4096"})
	if err != nil {
		t.Fatal(err)
	}
	want := head + "user_limits:\n  memory: 64G\n  cpus: 16\n  tasks: 4096\n"
	if got := string(c.Files["machines/dev.yaml"]); got != want {
		t.Errorf("dev.yaml:\n%s\nwant:\n%s", got, want)
	}
	if err := edit.Check(m, c, now); err != nil {
		t.Fatalf("an unsigned change: %v", err)
	}
	if !strings.Contains(c.Summary, "set user_limits memory to 64G") {
		t.Errorf("summary %q", c.Summary)
	}

	// A limit a person wrote, with a comment and four spaces, is set in
	// place; one that is missing goes under it, at its indentation; a key
	// after the block stays after it.
	m.WriteString("machines/dev.yaml", head+"user_limits:\n    memory: 32G   # the box has 128G\n# shared with CI\naddons: []\n")
	c, err = edit.ChangeTag(m, now, "dev", edit.TagChange{UserMemory: "48G", UserCPUs: "0.5"})
	if err != nil {
		t.Fatal(err)
	}
	want = head + "user_limits:\n    memory: 48G\n    cpus: \"0.5\"\n# shared with CI\naddons: []\n"
	if got := string(c.Files["machines/dev.yaml"]); got != want {
		t.Errorf("dev.yaml:\n%s\nwant:\n%s", got, want)
	}
	if err := edit.Check(m, c, now); err != nil {
		t.Fatalf("an unsigned change: %v", err)
	}
	apply(m, c)

	c, err = edit.ChangeTag(m, now, "dev", edit.TagChange{NoUserLimits: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(c.Files["machines/dev.yaml"]); got != head+"# shared with CI\naddons: []\n" {
		t.Errorf("dev.yaml:\n%s", got)
	}
	if err := edit.Check(m, c, now); err != nil {
		t.Fatal(err)
	}

	m.WriteString("machines/dev.yaml", head)
	m.WriteString("machines/prod.yaml", "schema: 1\nkind: protected\nadmin_only: true\n")
	m.WriteString("retired-ids", read(t, m, "retired-ids")+"tag prod protected 2026-12-17\n")
	for name, tt := range map[string]struct {
		tag    string
		change edit.TagChange
		want   string
	}{
		"memory too low":      {"dev", edit.TagChange{UserMemory: "255M"}, "--user-memory \"255M\": 255M is outside 256M to 1024T"},
		"memory with no unit": {"dev", edit.TagChange{UserMemory: "64"}, "--user-memory \"64\": it is a whole number and K, M, G or T"},
		"memory in bytes":     {"dev", edit.TagChange{UserMemory: "64GB"}, "it is a whole number and K, M, G or T"},
		"no CPU":              {"dev", edit.TagChange{UserCPUs: "0"}, "--user-cpus \"0\": 0 CPUs is outside 0.01 to 4096"},
		"three places":        {"dev", edit.TagChange{UserCPUs: "0.125"}, "with at most two digits after the point"},
		"too few tasks":       {"dev", edit.TagChange{UserTasks: "63"}, "--user-tasks \"63\": 63 tasks is outside 64 to 4194304"},
		"tasks not a number":  {"dev", edit.TagChange{UserTasks: "lots"}, "a whole number of tasks"},
		"both ways":           {"dev", edit.TagChange{UserTasks: "4096", NoUserLimits: true}, "--no-user-limits takes user_limits out, and goes with no"},
		"none to take out":    {"dev", edit.TagChange{NoUserLimits: true}, "machines/dev.yaml has no user_limits to take out"},
		"an admin-only tag":   {"prod", edit.TagChange{UserTasks: "4096"}, "tag:prod is admin_only"},
	} {
		if _, err := edit.ChangeTag(m, now, tt.tag, tt.change); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
	}
}

// A tag goes only when no machine carries it and nothing names it. Taking
// one out, which is signed, is in internal/setup.
func TestRemoveTag(t *testing.T) {
	m := example(t)
	if _, err := edit.RemoveTag(m, now, "dev"); err == nil || !strings.Contains(err.Error(), "tag:dev is still in use, so it stays: the machines dev-1 carry it") {
		t.Errorf("in use: %v", err)
	}
}
