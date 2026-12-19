package edit_test

import (
	"strings"
	"testing"

	"bunkhouse.io/internal/build/buildtest"
	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/memsource"
)

// withGroups is the example with the group ml-research and a second host
// on dev.
func withGroups(t *testing.T) *memsource.Mem {
	t.Helper()
	m := example(t)
	data, _ := m.Read("groups.yaml")
	m.WriteString("groups.yaml", string(data)+"  ml-research:\n    gid: 40107\n    members: [user:tim]\n")
	data, _ = m.Read("retired-ids")
	m.WriteString("retired-ids", string(data)+"gid 40107 ml-research 2026-12-17\n")
	return m
}

// secretsYAML is secrets/access.yaml of m.
func secretsYAML(t *testing.T, m *memsource.Mem) string { return read(t, m, edit.AccessFile) }

// add and the four entry changes rewrite secrets/access.yaml whole, in its
// fixed form (owner decision 4).
func TestSecretEntries(t *testing.T) {
	m := withGroups(t)
	c, err := edit.AddSecret(m, now, edit.NewSecret{Name: "hf-token", Tags: []string{"tag:dev"}, Group: "ml-research", EnvVar: "HF_TOKEN", Services: []string{"b.service", "a.service"}, Restart: "auto"})
	if err != nil {
		t.Fatal(err)
	}
	apply(m, c)
	want := "schema: 1\nsecrets:\n  hf-token:\n    generation: 1\n    machines:\n      - \"tag:dev\"\n    reader_group: \"group:ml-research\"\n    env_var: \"HF_TOKEN\"\n    services:\n      - \"a.service\"\n      - \"b.service\"\n    restart: \"auto\"\n"
	if got := secretsYAML(t, m); got != want {
		t.Errorf("after add:\n%s\nwant:\n%s", got, want)
	}
	if c.Summary != "add the secret hf-token" {
		t.Errorf("summary %q", c.Summary)
	}

	change := func(name string, fn func(s *edit.Secrets, e *load.SecretEntry) error) error {
		c, err := edit.ChangeSecret(m, now, name, "change", fn)
		if err == nil {
			apply(m, c)
		}
		return err
	}
	if err := change("hf-token", func(s *edit.Secrets, e *load.SecretEntry) error { return edit.Revoke(s, e, "group:ml-research") }); err != nil {
		t.Fatal(err)
	}
	if got := secretsYAML(t, m); strings.Contains(got, "reader_group") || strings.Contains(got, "env_var") {
		t.Errorf("revoked, the entry keeps its group:\n%s", got)
	}
	if err := change("hf-token", func(s *edit.Secrets, e *load.SecretEntry) error { return edit.Grant(s, e, "group:engineering") }); err != nil {
		t.Fatal(err)
	}
	if err := change("hf-token", edit.Rotate); err != nil {
		t.Fatal(err)
	}
	if got := secretsYAML(t, m); !strings.Contains(got, "generation: 2") || !strings.Contains(got, `reader_group: "group:engineering"`) {
		t.Errorf("granted and rotated:\n%s", got)
	}
	if err := change("hf-token", edit.MarkRemoved); err != nil {
		t.Fatal(err)
	}
	if got := secretsYAML(t, m); !strings.Contains(got, `status: "removed"`) {
		t.Errorf("removed:\n%s", got)
	}
	// "The entry stays, so the name is never used for another secret."
	if _, err := edit.AddSecret(m, now, edit.NewSecret{Name: "hf-token", Tags: []string{"dev"}}); err == nil || !strings.Contains(err.Error(), "never used again") {
		t.Errorf("a removed name again: %v", err)
	}
	if err := change("hf-token", edit.Rotate); err == nil || !strings.Contains(err.Error(), "removed") {
		t.Errorf("a removed secret changed: %v", err)
	}
}

// Each refusal names the thing and the fix (PLAN, section 1.3).
func TestSecretEntryRefusals(t *testing.T) {
	m := withGroups(t)
	c, err := edit.AddSecret(m, now, edit.NewSecret{Name: "hf-token", Tags: []string{"dev"}, Group: "ml-research"})
	if err != nil {
		t.Fatal(err)
	}
	apply(m, c)
	for _, tc := range []struct {
		what string
		n    edit.NewSecret
		want string
	}{
		{"twice", edit.NewSecret{Name: "hf-token", Tags: []string{"dev"}}, "there is a secret hf-token already: bunkhouse secret set hf-token replaces its value"},
		{"a group typo", edit.NewSecret{Name: "x", Tags: []string{"dev"}, Group: "ml-reserch"}, "there is no group ml-reserch; did you mean ml-research?"},
		{"a host for a tag", edit.NewSecret{Name: "x", Tags: []string{"dev-1"}}, "secrets go to tags, not machines. dev-1 has tag dev, which reaches no other machine yet"},
		{"no tag", edit.NewSecret{Name: "x", Tags: []string{"gpu"}}, "there is no tag gpu: no file machines/gpu.yaml. Make it with bunkhouse tag add gpu --delegated|--protected --login REF ..., or write the file by hand"},
		{"no tags", edit.NewSecret{Name: "x"}, "give the tags of the machines that get x"},
		{"env without group", edit.NewSecret{Name: "x", Tags: []string{"dev"}, EnvVar: "X"}, "--env and --link are for the readers of a group"},
		{"a bad name", edit.NewSecret{Name: "X", Tags: []string{"dev"}}, `"X" is not a secret's name`},
	} {
		if _, err := edit.AddSecret(m, now, tc.n); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.what, err, tc.want)
		}
	}
	for _, tc := range []struct {
		what  string
		grant bool
		arg   string
		want  string
	}{
		{"a second group", true, "group:engineering", "hf-token is read by the group ml-research, and a secret has one reader group: revoke it first (bunkhouse secret revoke hf-token group:ml-research), or make a group that holds both"},
		{"the only tag", false, "tag:dev", "tag:dev is the only tag hf-token goes to, and a secret goes to 1 or more: to stop it everywhere, bunkhouse secret remove hf-token"},
		{"a host", false, "tag:dev-1", "secrets go to tags, not machines. dev-1 has tag dev"},
		{"neither", true, "gpu", `"gpu" is neither tag:NAME nor group:NAME`},
	} {
		_, err := edit.ChangeSecret(m, now, "hf-token", "x", func(s *edit.Secrets, e *load.SecretEntry) error {
			if tc.grant {
				return edit.Grant(s, e, tc.arg)
			}
			return edit.Revoke(s, e, tc.arg)
		})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.what, err, tc.want)
		}
	}
	if _, err := edit.ChangeSecret(m, now, "hf-tokn", "x", edit.Rotate); err == nil || !strings.Contains(err.Error(), "did you mean hf-token?") {
		t.Errorf("a typo: %v", err)
	}
}

// A laptop recipient is appended to people/keys/<username>.age; one listed
// already changes nothing.
func TestAddRecipient(t *testing.T) {
	m := example(t)
	r := buildtest.Identity(t, "tim-laptop").AgeRecipient()
	c, err := edit.AddRecipient(m, now, "tim", r)
	if err != nil {
		t.Fatal(err)
	}
	apply(m, c)
	if got := read(t, m, "people/keys/tim.age"); got != r+"\n" {
		t.Errorf("%q", got)
	}
	if c, err := edit.AddRecipient(m, now, "tim", r); c != nil || err != nil {
		t.Errorf("again: %v %v", c, err)
	}
	if _, err := edit.AddRecipient(m, now, "nobody", r); err == nil {
		t.Error("a key for nobody")
	}
	if _, err := edit.AddRecipient(m, now, "tim", "age1nope"); err == nil {
		t.Error("not a recipient")
	}
}
