package apply_test

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/apply"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/bundle/outer"
)

// limitsOn gives the tag dev the limits given, or none.
func limitsOn(l *outer.UserLimits) func(*outer.Payload, *verify.Snapshot) {
	return func(p *outer.Payload, _ *verify.Snapshot) { p.Tags[0].UserLimits = l }
}

// ops returns the operations that start with prefix.
func ops(all []string, prefix string) []string {
	var out []string
	for _, op := range all {
		if strings.HasPrefix(op, prefix) {
			out = append(out, op)
		}
	}
	return out
}

const limitsPrefix = system.LimitsDir + "/user-"

// C3, Per-person limits: a drop-in for each person who logs in on dev-1,
// with a line for each limit that is set; one daemon-reload after any
// change and none without; a changed limit written again; a drop-in for
// an account that should have none removed; and the admin's own files
// left alone.
func TestLimitsReconcile(t *testing.T) {
	h := newHost(t)
	h.commit(h.checkpoint(limitsOn(&outer.UserLimits{MemoryMax: 64 << 30, CPUQuota: 50})))
	h.mustReconcile()
	if got := ops(h.fake.Ops, "limits "); !slices.Equal(got, []string{"limits 10001", "limits 10007", "limits 10042"}) {
		t.Errorf("limits written %v", got)
	}
	if got := ops(h.fake.Ops, "daemon-reload"); len(got) != 1 {
		t.Errorf("reloads %v", got)
	}
	want := "# Written by the Bunkhouse agent: the per-person limits of this host's tags.\n[Slice]\nMemoryMax=68719476736\nCPUQuota=50%\n"
	p := limitsPrefix + "10042.slice.d/50-bunkhouse.conf"
	if got := string(h.fake.Files[p]); got != want {
		t.Errorf("the drop-in:\n%s\nwant:\n%s", got, want)
	}
	if h.fake.Meta[p].Mode != 0o644 {
		t.Errorf("mode %v", h.fake.Meta[p].Mode)
	}
	if string(h.fake.SliceLimits[10042]) != want || len(h.fake.SliceLimits) != 3 {
		t.Errorf("systemd holds %v", h.fake.SliceLimits)
	}

	// Nothing changed: nothing written, no reload.
	h.fake.Ops = nil
	h.mustReconcile()
	if got := append(ops(h.fake.Ops, "limits"), ops(h.fake.Ops, "daemon-reload")...); len(got) != 0 {
		t.Errorf("a second reconcile: %v", got)
	}

	// A changed limit, an admin's own drop-in beside ours, and a drop-in
	// of ours for an account that does not log in here.
	h.fake.Files[limitsPrefix+"10042.slice.d/override.conf"] = []byte("[Slice]\nMemoryMax=1G\n")
	h.fake.Files[limitsPrefix+"10099.slice.d/50-bunkhouse.conf"] = []byte("[Slice]\nTasksMax=64\n")
	h.fake.Ops = nil
	h.commit(h.checkpoint(limitsOn(&outer.UserLimits{TasksMax: 4096})))
	h.mustReconcile()
	if got := ops(h.fake.Ops, "limits "); len(got) != 3 || !slices.Contains(ops(h.fake.Ops, "unlimits "), "unlimits 10099") {
		t.Errorf("ops %v", h.fake.Ops)
	}
	if got := ops(h.fake.Ops, "daemon-reload"); len(got) != 1 {
		t.Errorf("reloads %v", got)
	}
	if got := string(h.fake.Files[p]); !strings.HasSuffix(got, "[Slice]\nTasksMax=4096\n") {
		t.Errorf("the drop-in:\n%s", got)
	}

	// Out of the policy, every drop-in of ours goes and systemd is told;
	// the admin's stays.
	h.fake.Ops = nil
	h.commit(h.checkpoint(limitsOn(nil)))
	h.mustReconcile()
	if got := ops(h.fake.Ops, "unlimits "); !slices.Equal(got, []string{"unlimits 10001", "unlimits 10007", "unlimits 10042"}) {
		t.Errorf("removed %v", got)
	}
	if limits, _ := h.fake.Limits(); len(limits) != 0 || len(h.fake.SliceLimits) != 0 {
		t.Errorf("left %v, systemd holds %v", limits, h.fake.SliceLimits)
	}
	if _, ok := h.fake.Files[limitsPrefix+"10042.slice.d/override.conf"]; !ok {
		t.Error("the admin's own drop-in went")
	}

	// A reload that fails fails the reconcile.
	h.commit(h.checkpoint(limitsOn(&outer.UserLimits{TasksMax: 64})))
	h.fake.Fail = map[string]error{"daemon-reload": errors.New("connection refused")}
	if err := h.reconcile(); err == nil || !strings.Contains(err.Error(), "per-person limits") {
		t.Errorf("a failed reload: %v", err)
	}
}

// In take-away mode the drop-ins stay as they are, one for an account
// that no longer logs in included; a fresh bundle brings them in line.
// Without systemd none is written.
func TestLimitsLeftAlone(t *testing.T) {
	h := newHost(t)
	h.commit(h.checkpoint(limitsOn(&outer.UserLimits{TasksMax: 4096})))
	h.mustReconcile()
	stray := limitsPrefix + "10099.slice.d/50-bunkhouse.conf"
	h.fake.Files[stray] = []byte("[Slice]\nTasksMax=64\n")
	before := maps.Clone(h.fake.Files)

	h.wall = issued + verifytest.TTLLogin + 1
	h.fake.Ops = nil
	if p := h.resolve(); !p.TakeAway {
		t.Fatal("not in take-away mode")
	}
	h.mustReconcile()
	if got := append(ops(h.fake.Ops, "limits"), ops(h.fake.Ops, "unlimits")...); len(got) != 0 {
		t.Errorf("take-away mode changed %v", got)
	}
	if limits, _ := h.fake.Limits(); len(limits) != 4 || string(h.fake.Files[stray]) != string(before[stray]) {
		t.Errorf("take-away mode left %v", limits)
	}

	n := newHost(t)
	n.fake.NoSystemd = true
	n.commit(n.checkpoint(limitsOn(&outer.UserLimits{TasksMax: 4096})))
	n.mustReconcile()
	if got := ops(n.fake.Ops, "limits"); len(got) != 0 {
		t.Errorf("without systemd: %v", got)
	}
}

// bunkhouse status reads the drop-ins, with each account's name.
func TestLimitsReport(t *testing.T) {
	h := newHost(t)
	h.commit(h.checkpoint(limitsOn(&outer.UserLimits{MemoryMax: 64 << 30, CPUQuota: 1600, TasksMax: 4096})))
	h.mustReconcile()
	h.fake.Files[limitsPrefix+"10099.slice.d/50-bunkhouse.conf"] = []byte("[Slice]\nCPUQuota=50%\n")
	got, err := apply.LimitsReport(h.store.State(), h.fake)
	if err != nil {
		t.Fatal(err)
	}
	want := []apply.AccountLimits{
		{Account: "tim", UID: 10001, MemoryMax: 64 << 30, CPUQuota: 1600, TasksMax: 4096},
		{Account: "priya", UID: 10007, MemoryMax: 64 << 30, CPUQuota: 1600, TasksMax: 4096},
		{Account: "sarah", UID: 10042, MemoryMax: 64 << 30, CPUQuota: 1600, TasksMax: 4096},
		{UID: 10099, CPUQuota: 50},
	}
	if !slices.Equal(got, want) {
		t.Errorf("report %+v", got)
	}
}
