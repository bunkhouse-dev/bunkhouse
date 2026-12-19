package core_test

import (
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/state"
)

// skipReason returns the reason the plan skipped name for, or "".
func skipReason(p core.Plan, name string, group bool) string {
	for _, s := range p.Skipped {
		if s.Name == name && s.Group == group {
			return s.Reason
		}
	}
	return ""
}

func reported(p core.Plan, part string) bool {
	return slices.ContainsFunc(p.Reports, func(r string) bool { return strings.Contains(r, part) })
}

// TestSubIDCondition is C3, condition 1, after enrollment: a managed UID or
// GID that a local sub-ID range covers is not served, and nothing else is
// taken away.
func TestSubIDCondition(t *testing.T) {
	t.Run("a UID", func(t *testing.T) {
		in := input(t)
		in.Facts.SubUIDs = []core.IDRange{{Owner: "lou", First: 10040, Last: 10049}}
		p := core.Resolve(in)
		if why := skipReason(p, "sarah", false); !strings.Contains(why, "condition 1") || !strings.Contains(why, "Fix:") {
			t.Errorf("sarah: %q", why)
		}
		if _, ok := p.Keys["sarah"]; ok || p.Grants["sarah"].Login {
			t.Error("sarah is served")
		}
		if _, ok := p.Keys["priya"]; !ok || !p.Grants["tim"].Login {
			t.Error("an account the range does not cover lost its grants")
		}
		checkTable(t, p.Table)
	})
	t.Run("a group's GID", func(t *testing.T) {
		in := input(t)
		in.Facts.SubGIDs = []core.IDRange{{Owner: "lou", First: 40100, Last: 40111}}
		p := core.Resolve(in)
		if why := skipReason(p, "engineering", true); !strings.Contains(why, "/etc/subgid") {
			t.Errorf("engineering: %q", why)
		}
		if _, ok := p.Table.Group("engineering"); ok {
			t.Error("engineering is served")
		}
		if _, ok := p.Table.Group("ml-research"); ok {
			t.Error("ml-research (40107) is served")
		}
		if !p.Grants["sarah"].Login {
			t.Error("sarah lost her login")
		}
	})
	t.Run("bunkhouse-people", func(t *testing.T) {
		in := input(t)
		in.Facts.SubGIDs = []core.IDRange{{Owner: "lou", First: 39000, Last: 40000}}
		if p := core.Resolve(in); p.Mode != core.WithdrawAll || !strings.Contains(p.Reason, "condition 1") {
			t.Errorf("mode %s %q", p.Mode, p.Reason)
		}
	})
	t.Run("the pool", func(t *testing.T) {
		in := input(t)
		in.Facts.SubUIDs = []core.IDRange{{Owner: "lou", First: 2147000000, Last: 2147400000}}
		p := core.Resolve(in)
		if !reported(p, "overlaps the sub-ID pool") || len(p.Skipped) != 0 || len(p.Keys) != 3 {
			t.Errorf("reports %q, skipped %v", p.Reports, p.Skipped)
		}
	})
	t.Run("ranges that stay clear", func(t *testing.T) {
		in := input(t)
		in.Facts.SubUIDs = []core.IDRange{{Owner: "lou", First: 100000, Last: 165535}}
		in.Facts.SubGIDs = in.Facts.SubUIDs
		if p := core.Resolve(in); len(p.Skipped) != 0 || reported(p, "sub-ID") || len(p.Keys) != 3 {
			t.Errorf("skipped %v, reports %q", p.Skipped, p.Reports)
		}
	})
}

// TestParseSubIDs reads /etc/subuid as condition 1 needs it.
func TestParseSubIDs(t *testing.T) {
	ranges, bad := core.ParseSubIDs([]byte("# comment\nlou:100000:65536\n\nold:20000:0\nbroken:x:1\nshort:1\n"))
	if !slices.Equal(ranges, []core.IDRange{{Owner: "lou", First: 100000, Last: 165535}}) || !slices.Equal(bad, []int{5, 6}) {
		t.Errorf("ranges %v, bad lines %v", ranges, bad)
	}
}

// TestSudoCondition is C3, condition 3, after enrollment: an identity that a
// sudo rule of the host's own would empower is not served on that host.
func TestSudoCondition(t *testing.T) {
	t.Run("an account sudo answers wrongly for", func(t *testing.T) {
		in := input(t)
		in.Facts.Sudo = []string{`sarah: sudo grants it ["(ALL) ALL"], and the agent wrote []`}
		in.Facts.SudoDenied = []string{"sarah"}
		p := core.Resolve(in)
		if why := skipReason(p, "sarah", false); !strings.Contains(why, "condition 3") || !strings.Contains(why, "Fix:") {
			t.Errorf("sarah: %q", why)
		}
		if _, ok := p.Sudo["sarah"]; ok || p.Grants["sarah"].Login {
			t.Error("sarah is served")
		}
		if _, ok := p.Sudo["tim"]; !ok || !reported(p, "sarah: sudo grants it") {
			t.Errorf("sudo %v, reports %q", p.Sudo, p.Reports)
		}
	})
	t.Run("a managed group named by the host's sudo rules", func(t *testing.T) {
		in := input(t)
		in.Facts.SudoersGroups = []string{"engineering", "sudo"}
		p := core.Resolve(in)
		if why := skipReason(p, "engineering", true); !strings.Contains(why, "condition 3") {
			t.Errorf("engineering: %q", why)
		}
		if _, ok := p.Table.Group("engineering"); ok || !p.Grants["sarah"].Login {
			t.Error("engineering is served, or sarah lost her login")
		}
	})
	t.Run("a managed group named by GID", func(t *testing.T) {
		in := input(t)
		in.Facts.SudoersGroups = []string{"#40107"}
		if p := core.Resolve(in); !strings.Contains(skipReason(p, "ml-research", true), "condition 3") {
			t.Errorf("skipped %v", p.Skipped)
		}
	})
	t.Run("a private group", func(t *testing.T) {
		in := input(t)
		in.Facts.SudoersGroups = []string{"#10042"}
		if p := core.Resolve(in); !strings.Contains(skipReason(p, "sarah", false), "its private group") {
			t.Errorf("skipped %v", p.Skipped)
		}
	})
	t.Run("bunkhouse-people", func(t *testing.T) {
		in := input(t)
		in.Facts.SudoersGroups = []string{"bunkhouse-people"}
		if p := core.Resolve(in); p.Mode != core.WithdrawAll || !strings.Contains(p.Reason, "condition 3") {
			t.Errorf("mode %s %q", p.Mode, p.Reason)
		}
	})
}

// TestSSHCondition is C3, condition 7, after enrollment: while sshd does
// not hold managed names to the key lookup, no keys are published, and
// nothing else changes.
func TestSSHCondition(t *testing.T) {
	in := input(t)
	in.Facts.SSHFault = "an earlier Match block sets authorizedkeysfile"
	p := core.Resolve(in)
	if p.Mode != core.Serve || len(p.Keys) != 0 || !reported(p, "condition 7") {
		t.Errorf("mode %s, keys %v, reports %q", p.Mode, p.Keys, p.Reports)
	}
	if len(p.Sudo) != 3 || !p.Grants["sarah"].Login || len(p.Skipped) != 0 {
		t.Errorf("sudo %v, grants %v", p.Sudo, p.Grants)
	}
}

// TestSubIDBlockCondition is C3, condition 1, for the pool: "A block of the
// sub-ID pool that a local range overlaps is not served." The lines the agent
// wrote are no local range.
func TestSubIDBlockCondition(t *testing.T) {
	in := input(t)
	if p := core.Resolve(in); p.SubIDs["sarah"].Start != 1881800704 || p.SubIDs["sarah"].UID != 10042 {
		t.Fatalf("sarah's block %+v", p.SubIDs["sarah"])
	}
	in.Facts.SubUIDs = []core.IDRange{{Owner: "lou", First: 1881800704 + 65535, Last: 1881800704 + 65535}}
	p := core.Resolve(in)
	if _, ok := p.SubIDs["sarah"]; ok || !reported(p, "sarah: its sub-ID block") {
		t.Errorf("sarah's block %+v, reports %q", p.SubIDs, p.Reports)
	}
	if _, ok := p.SubIDs["tim"]; !ok || !p.Grants["sarah"].Login {
		t.Error("more than the block is withheld")
	}
	in = input(t)
	in.Facts.SubUIDs = []core.IDRange{{Owner: "sarah", First: 1881800704, Last: 1881800704 + 65535}}
	in.InPlace.SubIDs = map[string]state.SubIDRecord{"sarah": {UID: 10042, Start: 1881800704, Status: state.Done}}
	if p := core.Resolve(in); p.SubIDs["sarah"].Start != 1881800704 || reported(p, "sub-ID") {
		t.Errorf("the agent's own line counts as local: %+v %q", p.SubIDs, p.Reports)
	}
}

// TestTailscaleSSHCondition is C3, condition 8: on a protected host no admin
// account is active while Tailscale SSH may be on, and normal accounts are
// served as before. A delegated host does not look.
func TestTailscaleSSHCondition(t *testing.T) {
	for _, why := range []string{"Tailscale SSH is on", "cannot tell whether Tailscale SSH is on: no answer"} {
		in := protected(t)
		in.Facts.TailscaleSSH = why
		p := core.Resolve(in)
		if active(p, "tim-admin") || active(p, "sarah-admin") {
			t.Errorf("%s: an admin account is active", why)
		}
		if _, ok := p.Sudo["tim-admin"]; ok {
			t.Errorf("%s: tim-admin keeps sudo", why)
		}
		if _, ok := p.Keys["tim-admin"]; ok {
			t.Errorf("%s: tim-admin keeps keys", why)
		}
		if !reported(p, "condition 8") || !reported(p, "tailscale set --ssh=false") {
			t.Errorf("%s: reports %q", why, p.Reports)
		}
		if !p.Grants["sarah"].Login || p.Keys["sarah"].UID != 10042 {
			t.Errorf("%s: sarah lost her login", why)
		}
	}
	in := input(t)
	in.Facts.TailscaleSSH = "Tailscale SSH is on"
	if p := core.Resolve(in); reported(p, "condition 8") || !p.Grants["sarah"].Login || len(p.Sudo) != 3 {
		t.Errorf("a delegated host: reports %q, sudo %v", p.Reports, p.Sudo)
	}
}
