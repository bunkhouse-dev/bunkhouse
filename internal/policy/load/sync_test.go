package load_test

import (
	"testing"

	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/memsource"
)

// TestSyncYAML covers "sync.yaml".
func TestSyncYAML(t *testing.T) {
	for _, c := range []struct {
		name, file string
		want       []string
	}{
		{"google", "schema: 1\nprovider: google\ndomain: example.com\ngroups:\n  include: [\"ml-*\", engineering]\nmax_removals_per_run: 7\n", nil},
		{"microsoft", "schema: 1\nprovider: microsoft\ntenant: \"0f3e5c1a-1234-4abc-9def-0123456789ab\"\n", nil},
		{"another provider", "schema: 1\nprovider: okta\ndomain: example.com\n", []string{"sync.yaml:2 blocking 1"}},
		{"google without domain", "schema: 1\nprovider: google\n", []string{"sync.yaml:1 blocking 1"}},
		{"google with a tenant", "schema: 1\nprovider: google\ndomain: example.com\ntenant: \"0f3e5c1a-1234-4abc-9def-0123456789ab\"\n", []string{"sync.yaml:4 blocking 1"}},
		{"microsoft without tenant", "schema: 1\nprovider: microsoft\n", []string{"sync.yaml:1 blocking 1"}},
		{"microsoft with a domain", "schema: 1\nprovider: microsoft\ntenant: \"0f3e5c1a-1234-4abc-9def-0123456789ab\"\ndomain: example.com\n", []string{"sync.yaml:4 blocking 1"}},
		{"a tenant in upper case", "schema: 1\nprovider: microsoft\ntenant: \"0F3E5C1A-1234-4ABC-9DEF-0123456789AB\"\n", []string{"sync.yaml:3 blocking 1"}},
		{"a domain in upper case", "schema: 1\nprovider: google\ndomain: Example.com\n", []string{"sync.yaml:3 blocking 1"}},
		{"a pattern with a dot", "schema: 1\nprovider: google\ndomain: example.com\ngroups:\n  include: [ml.research]\n", []string{"sync.yaml:5 blocking 1"}},
		{"a cap too high", "schema: 1\nprovider: google\ndomain: example.com\nmax_removals_per_run: 10001\n", []string{"sync.yaml:4 blocking 1"}},
		{"an unknown key", "schema: 1\nprovider: google\ndomain: example.com\nclient_secret: x\n", []string{"sync.yaml:4 blocking 1"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := memsource.New()
			m.WriteString("sync.yaml", c.file)
			p, findings := load.Load(m)
			var mine []load.Finding
			for _, f := range findings {
				if f.File == "sync.yaml" {
					mine = append(mine, f)
				}
			}
			expect(t, mine, c.want...)
			if c.want == nil && p.Sync == nil {
				t.Error("Sync is nil")
			}
		})
	}
	m := memsource.New()
	m.WriteString("sync.yaml", "schema: 1\nprovider: google\ndomain: example.com\n")
	p, _ := load.Load(m)
	if p.Sync.MaxRemovals.V != load.DefaultMaxRemovals {
		t.Errorf("default cap %d", p.Sync.MaxRemovals.V)
	}
}

func TestMatchInclude(t *testing.T) {
	m := memsource.New()
	m.WriteString("sync.yaml", "schema: 1\nprovider: google\ndomain: example.com\ngroups:\n  include: [\"ml-*\", engineering, \"*-ops\", \"a*b*c\"]\n")
	p, _ := load.Load(m)
	for name, want := range map[string]bool{
		"ml-research": true, "ml-": true, "ml": false, "engineering": true, "engineering2": false,
		"db-ops": true, "-ops": true, "abc": true, "axxbyyc": true, "ab": false,
		"ml-re.search": false, // "*" stands only for characters of a group name
	} {
		if got := p.Sync.MatchInclude(name); got != want {
			t.Errorf("MatchInclude(%q) = %v", name, got)
		}
	}
}

const idpGroupsFile = `schema: 1
groups:
  ml-research:
    gid: 40101
    idp_id: "03q5sasy1abc123"
    idp_email: "ml-research@example.com"
    status: "active"
    members:
      - "user:priya"
      - "user:sarah"
  old-team:
    gid: 40102
    idp_id: "9f1c"
    status: "removed"
    members: []
`

// TestIDPGroups covers "people/idp-groups.yaml" and its fixed form.
func TestIDPGroups(t *testing.T) {
	for _, c := range []struct {
		name, old, new string
		want           []string
	}{
		{"as written", "", "", nil},
		{"members out of order", "      - \"user:priya\"\n      - \"user:sarah\"\n", "      - \"user:sarah\"\n      - \"user:priya\"\n", []string{"people/idp-groups.yaml:9 blocking 1"}},
		{"a group member", "\"user:sarah\"", "\"group:x\"", []string{"people/idp-groups.yaml:10 blocking 5"}},
		{"a removed group with members", "    status: \"removed\"\n    members: []", "    status: \"removed\"\n    members:\n      - \"user:tim\"", []string{"people/idp-groups.yaml:15 blocking 1"}},
		{"a bad idp_id", "\"9f1c\"", "\"9f 1c\"", []string{"people/idp-groups.yaml:13 blocking 1"}},
		{"no idp_id", "    idp_id: \"9f1c\"\n", "", []string{"people/idp-groups.yaml:11 blocking 1"}},
		{"a bad idp_email", "\"ml-research@example.com\"", "\"ml-research\"", []string{"people/idp-groups.yaml:6 blocking 1"}},
		{"another status", "\"removed\"", "\"gone\"", []string{"people/idp-groups.yaml:14 blocking 1"}},
		{"gid order", "gid: 40102", "gid: 40100", []string{"people/idp-groups.yaml:3 blocking 1"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := memsource.New()
			file := idpGroupsFile
			if c.old != "" {
				m.WriteString("people/idp-groups.yaml", file)
				edit(t, m, "people/idp-groups.yaml", c.old, c.new)
			} else {
				m.WriteString("people/idp-groups.yaml", file)
			}
			p, findings := load.Load(m)
			var mine []load.Finding
			for _, f := range findings {
				if f.File == "people/idp-groups.yaml" {
					mine = append(mine, f)
				}
			}
			expect(t, mine, c.want...)
			if c.want == nil {
				if len(p.Groups) != 2 || !p.Groups[0].Mirrored || p.Groups[1].Active() || p.Groups[1].IDPEmail.Line != 0 {
					t.Errorf("groups: %+v", p.Groups)
				}
				if got := string(load.RenderIDPGroups(p.Groups)); got != idpGroupsFile {
					t.Errorf("RenderIDPGroups:\n%s", got)
				}
			}
		})
	}
	if got := string(load.RenderIDPGroups(nil)); got != "schema: 1\ngroups: {}\n" {
		t.Errorf("empty: %q", got)
	}
}
