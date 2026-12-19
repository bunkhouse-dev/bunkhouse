package core

import "bunkhouse.io/internal/bundle/outer"

// UserLimits are the per-person limits of one account: C3, "Per-person
// limits". A limit that is not set is 0.
type UserLimits struct {
	// Name is the account's.
	Name string

	// MemoryMax is in bytes, CPUQuota in percent of one CPU.
	MemoryMax, CPUQuota, TasksMax int64
}

// resolveLimits fills p.Limits and p.KeepLimits, for a plan that serves.
//
// C3, Per-person limits: each limit is the lowest that any tag of the host
// sets, and they go to "every active normal account that may log in on the
// host (R15) and that the outer payload does not mark service". They are
// kept "only while the host serves its checkpoint and is not in take-away
// mode". Grants hold only the accounts the bundle gives, so no local
// account or root is among them; an admin account is left out by its
// grant. An admin-only host serves no normal account, so it keeps limits
// for nobody and its drop-ins go.
func resolveLimits(p *Plan, in Input) {
	cp := in.Checkpoint
	host, _ := cp.Snapshot.HostByKey(in.HostKey)
	var merged outer.UserLimits
	for _, name := range host.Tags {
		t, ok := outerTag(cp.Payload, name)
		if !ok || t.UserLimits == nil {
			continue
		}
		merged.MemoryMax = lowest(merged.MemoryMax, t.UserLimits.MemoryMax)
		merged.CPUQuota = lowest(merged.CPUQuota, t.UserLimits.CPUQuota)
		merged.TasksMax = lowest(merged.TasksMax, t.UserLimits.TasksMax)
	}
	if p.TakeAway {
		if merged != (outer.UserLimits{}) {
			p.Reports = append(p.Reports, "the host is in take-away mode: its per-person limits are left as they are until a fresh bundle arrives")
		}
		return
	}
	p.KeepLimits = true
	p.Limits = map[uint32]UserLimits{}
	if merged == (outer.UserLimits{}) || p.AdminOnly {
		return
	}
	service := map[string]bool{}
	for _, a := range cp.Payload.Accounts {
		service[a.Username] = a.Service
	}
	for name, g := range p.Grants {
		if !g.Login || g.Admin || service[name] {
			continue
		}
		p.Limits[g.UID] = UserLimits{Name: name, MemoryMax: merged.MemoryMax, CPUQuota: merged.CPUQuota, TasksMax: merged.TasksMax}
	}
}

// lowest is the lower of two limits, where 0 is no limit.
func lowest(a, b int64) int64 {
	switch {
	case a == 0:
		return b
	case b == 0:
		return a
	}
	return min(a, b)
}
