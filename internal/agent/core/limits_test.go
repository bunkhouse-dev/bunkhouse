package core_test

import (
	"maps"
	"slices"
	"testing"

	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/bundle/outer"
)

// withPayload gives the input a copy of its payload, changed by f.
func withPayload(in core.Input, f func(p *outer.Payload)) core.Input {
	p := *in.Checkpoint.Payload
	p.Accounts = slices.Clone(p.Accounts)
	p.Tags = slices.Clone(p.Tags)
	f(&p)
	cp := *in.Checkpoint
	cp.Payload = &p
	in.Checkpoint = &cp
	return in
}

// tagNamed returns the index of the payload's tag name.
func tagNamed(p *outer.Payload, name string) int {
	return slices.IndexFunc(p.Tags, func(t outer.Tag) bool { return t.Name == name })
}

// C3, Per-person limits, on gpu-3: every active normal account that may
// log in gets the gpu tag's limits. The standing admin tim-admin does not,
// nor does batch-runner, a service account, once it logs in there too.
func TestLimitsWhose(t *testing.T) {
	in := withPayload(gpu(t), func(p *outer.Payload) {
		i := tagNamed(p, "gpu")
		p.Tags[i].Login = append(slices.Clone(p.Tags[i].Login), "batch-runner")
	})
	p := core.Resolve(in)
	if g := p.Grants["tim-admin"]; !g.Login || !g.Admin {
		t.Fatalf("tim-admin is not a standing admin here: %+v", g)
	}
	if g := p.Grants["batch-runner"]; !g.Login {
		t.Fatalf("batch-runner does not log in: %+v", g)
	}
	want := map[uint32]core.UserLimits{
		10007: {Name: "priya", MemoryMax: 64 << 30, CPUQuota: 1600, TasksMax: 4096},
		10042: {Name: "sarah", MemoryMax: 64 << 30, CPUQuota: 1600, TasksMax: 4096},
	}
	if !p.KeepLimits || !maps.Equal(p.Limits, want) {
		t.Errorf("limits %v %+v, want %+v", p.KeepLimits, p.Limits, want)
	}

	// A tag that sets none: the plan keeps the drop-ins, and there are
	// none, so any on disk go.
	in = withPayload(gpu(t), func(p *outer.Payload) { p.Tags[tagNamed(p, "gpu")].UserLimits = nil })
	if p := core.Resolve(in); !p.KeepLimits || len(p.Limits) != 0 {
		t.Errorf("no limits: %v %+v", p.KeepLimits, p.Limits)
	}

	// An admin-only host serves no normal account.
	inf := gpu(t)
	inf.HostKey = verifytest.HostKey("inf-1")
	inf = withPayload(inf, func(p *outer.Payload) {
		p.Tags[tagNamed(p, "inference")].UserLimits = &outer.UserLimits{TasksMax: 64}
	})
	if p := core.Resolve(inf); !p.AdminOnly || !p.KeepLimits || len(p.Limits) != 0 {
		t.Errorf("admin-only: %v %v %+v", p.AdminOnly, p.KeepLimits, p.Limits)
	}

	// Take-away mode keeps the drop-ins as they are, and says so.
	stale := gpu(t)
	stale.Wall = issued + verifytest.TTLLogin + 1
	if p := core.Resolve(stale); !p.TakeAway || p.KeepLimits || p.Limits != nil || !hasReport(p, "take-away mode", "per-person limits") {
		t.Errorf("take-away: %v %v %+v %q", p.TakeAway, p.KeepLimits, p.Limits, p.Reports)
	}

	// A host that withdraws everything, or does not serve, keeps none.
	other := gpu(t)
	other.Kind = verify.Delegated
	if p := core.Resolve(other); p.Mode != core.WithdrawAll || p.KeepLimits {
		t.Errorf("withdraw all: %v %v", p.Mode, p.KeepLimits)
	}
}

// With several tags each limit is the lowest any of them sets, and a tag
// that sets none adds none.
func TestLimitsLowest(t *testing.T) {
	in := input(t)
	s := *in.Checkpoint.Snapshot
	s.Hosts = slices.Clone(s.Hosts)
	s.Hosts[0].Tags = []string{"dev", "lab", "web"}
	s.Tags = append(slices.Clone(s.Tags), verify.Tag{Name: "lab", Kind: verify.Delegated}, verify.Tag{Name: "web", Kind: verify.Delegated})
	cp := *in.Checkpoint
	cp.Snapshot = &s
	in.Checkpoint = &cp
	in = withPayload(in, func(p *outer.Payload) {
		dev := tagNamed(p, "dev")
		p.Tags[dev].UserLimits = &outer.UserLimits{MemoryMax: 64 << 30, CPUQuota: 800}
		p.Tags[dev].Login = append(slices.Clone(p.Tags[dev].Login), "batch-runner")
		p.Tags = append(p.Tags,
			outer.Tag{Name: "lab", Delegated: &outer.Delegated{}},
			outer.Tag{Name: "web", Login: []string{"sarah"}, Delegated: &outer.Delegated{}, UserLimits: &outer.UserLimits{MemoryMax: 128 << 30, CPUQuota: 1600, TasksMax: 4096}})
	})
	p := core.Resolve(in)
	if !p.Grants["batch-runner"].Login {
		t.Fatal("batch-runner does not log in")
	}
	merged := core.UserLimits{MemoryMax: 64 << 30, CPUQuota: 800, TasksMax: 4096}
	if len(p.Limits) != 3 {
		t.Fatalf("limits %+v", p.Limits)
	}
	for uid, l := range p.Limits {
		got := l
		got.Name = ""
		if got != merged {
			t.Errorf("%s (%d): %+v, want %+v", l.Name, uid, l, merged)
		}
	}
	if _, ok := p.Limits[10043]; ok {
		t.Error("batch-runner, a service account, has limits")
	}
}
