package check_test

import (
	"strings"
	"testing"

	"bunkhouse.io/internal/policy/check"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/memsource"
)

// againstBase loads both trees and compares the change with the base.
func againstBase(base, change *memsource.Mem) []load.Finding {
	b, bf := load.Load(base)
	p, _ := load.Load(change)
	return check.AgainstBase(b, bf, p)
}

// Each comparison with the base that keeps a name or an ID from being bound
// twice, and a change that only adds, which passes.
func TestAgainstBase(t *testing.T) {
	cases := []struct {
		name   string
		base   func(m *memsource.Mem)
		change func(m *memsource.Mem)
		want   string // "" for no finding
	}{
		{"only adds", nil, func(m *memsource.Mem) {
			addPerson(m, "sarah", 10001, 1879048192+65536)
		}, ""},
		{"a line goes", nil, func(m *memsource.Mem) {
			edit(t, m, "retired-ids", "gid 40100 engineering 2026-12-17\n", "")
		}, "blocking 3: this line differs from line 3 at the base"},
		{"the last lines go", func(m *memsource.Mem) {
			addPerson(m, "sarah", 10001, 1879048192+65536)
		}, func(m *memsource.Mem) {
			addPerson(m, "sarah", 10001, 1879048192+65536)
			data, _ := m.Read("retired-ids")
			m.WriteString("retired-ids", strings.TrimSuffix(string(data), "subid 1879113728 sarah 2026-12-17\n"))
		}, "blocking 3: retired-ids has 7 lines, and 8 at the base"},
		{"a new line below the base's", func(m *memsource.Mem) {
			addPerson(m, "sarah", 10005, 1879048192+65536)
		}, func(m *memsource.Mem) {
			addPerson(m, "sarah", 10005, 1879048192+65536)
			appendTo(m, "retired-ids", "uid 10003 bob 2026-12-17\n")
		}, "blocking 3: this new uid line gives 10003, and the base already has 10005"},
		{"a person goes", func(m *memsource.Mem) {
			addPerson(m, "sarah", 10001, 1879048192+65536)
		}, func(m *memsource.Mem) {
			addPerson(m, "sarah", 10001, 1879048192+65536)
			edit(t, m, "people/people.yaml", "  sarah:\n    uid: 10001\n    subid_start: 1879113728\n    name: \"sarah\"\n    status: \"active\"\n", "")
		}, "blocking 4: the person \"sarah\" is at the base and missing here"},
		{"a uid changes", nil, func(m *memsource.Mem) {
			edit(t, m, "people/people.yaml", "uid: 10000", "uid: 10001")
		}, "blocking 4: the uid of \"tim\" is 10001 here and 10000 at the base"},
		{"a gid changes", nil, func(m *memsource.Mem) {
			edit(t, m, "groups.yaml", "gid: 40100", "gid: 40101")
		}, "blocking 4: the gid of \"engineering\" is 40101 here and 40100 at the base"},
		{"a retired host key comes back", func(m *memsource.Mem) {
			edit(t, m, "machines/enrolled.yaml", "dev-1:", "dev-2:")
			edit(t, m, "retired-ids", "dev-1 2026-12-17\nage", "dev-2 2026-12-17\nage")
			edit(t, m, "retired-ids", "gq dev-1", "gq dev-2")
			m.WriteString("machines/enrolled.yaml", "schema: 1\nhosts: {}\n")
		}, func(m *memsource.Mem) {
			edit(t, m, "retired-ids", "dev-1 2026-12-17\nage", "dev-2 2026-12-17\nage")
			edit(t, m, "retired-ids", "gq dev-1", "gq dev-2")
			edit(t, m, "machines/enrolled.yaml", "dev-1:", "dev-2:")
		}, "blocking 16: this host_key was taken out of machines/enrolled.yaml before the base"},
		{"a base that does not load", func(m *memsource.Mem) {
			m.WriteString("retired-ids", "nonsense\n")
		}, nil, "blocking 3: the base does not pass bunkhouse check"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			base, change := example(t), example(t)
			if c.base != nil {
				c.base(base)
			}
			if c.change != nil {
				c.change(change)
			}
			got := againstBase(base, change)
			if c.want == "" {
				if len(got) != 0 {
					t.Errorf("findings: %v", got)
				}
				return
			}
			var all []string
			for _, f := range got {
				all = append(all, f.String())
			}
			if !strings.Contains(strings.Join(all, "\n"), c.want) {
				t.Errorf("want %q in:\n%s", c.want, strings.Join(all, "\n"))
			}
		})
	}
}
