package check_test

import (
	"testing"

	"bunkhouse.io/internal/policy/check"
	"bunkhouse.io/internal/policy/source/memsource"
)

// TestSyncChange covers check 13.
func TestSyncChange(t *testing.T) {
	idp := "people/idp-groups.yaml"
	for _, c := range []struct {
		name   string
		change func(t *testing.T, m *memsource.Mem)
		want   []string
	}{
		{"nothing", func(t *testing.T, m *memsource.Mem) {}, nil},
		{"a new person and a removal", func(t *testing.T, m *memsource.Mem) {
			edit(t, m, people, "    status: \"active\"", "    status: \"removed\"\n    removed_at: \"2026-12-18T09:00:00Z\"")
			appendTo(m, people, "  sarah:\n    uid: 10001\n    subid_start: 1879113728\n    name: \"Sarah\"\n    email: \"s@example.com\"\n    idp_id: \"2\"\n    status: \"active\"\n")
			appendTo(m, retired, "uid 10001 sarah 2026-12-18\nsubid 1879113728 sarah 2026-12-18\n")
			edit(t, m, idp, "    members:\n      - \"user:tim\"\n", "    members: []\n")
		}, nil},
		{"another file", func(t *testing.T, m *memsource.Mem) { edit(t, m, groups, "[user:tim]", "[]") }, []string{groups + ":0 blocking 13"}},
		{"an idp_id changed", func(t *testing.T, m *memsource.Mem) { edit(t, m, people, "idp_id: \"1\"", "idp_id: \"9\"") }, []string{people + ":8 blocking 13"}},
		{"a group deleted", func(t *testing.T, m *memsource.Mem) { m.WriteString(idp, "schema: 1\ngroups: {}\n") }, []string{idp + ":0 blocking 13"}},
		{"a group renamed", func(t *testing.T, m *memsource.Mem) { edit(t, m, idp, "ml-research:", "ml-r:") }, []string{idp + ":3 blocking 13", idp + ":0 blocking 13"}},
		{"a stray retired line", func(t *testing.T, m *memsource.Mem) { appendTo(m, retired, "gid 40102 other 2026-12-18\n") }, []string{retired + ":8 blocking 13"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			base := example(t)
			mirror(t, base)
			now := base.Clone()
			c.change(t, now)
			expect(t, check.SyncChange(base, now), c.want...)
		})
	}
}
