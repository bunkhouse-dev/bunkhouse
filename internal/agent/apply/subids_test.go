package apply_test

import (
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/bundle/outer"
)

const localSubIDs = "lou:100000:65536\n"

// TestSubIDs: each account that may log in gets its block in /etc/subuid and
// /etc/subgid after the host's own lines, which stay byte for byte; a
// removal takes only the agent's line away.
func TestSubIDs(t *testing.T) {
	h := newHost(t)
	h.fake.Files["/etc/subuid"] = []byte(localSubIDs)
	h.fake.Files["/etc/subgid"] = []byte(localSubIDs)
	h.commit(h.checkpoint(nil))
	h.mustReconcile()
	want := localSubIDs + "priya:1879506944:65536\nsarah:1881800704:65536\ntim:1879113728:65536\n"
	for _, file := range []string{"/etc/subuid", "/etc/subgid"} {
		if got := string(h.fake.Files[file]); got != want {
			t.Errorf("%s\n%q\nwant\n%q", file, got, want)
		}
	}
	st := h.store.State()
	if rec := st.InPlace.SubIDs["sarah"]; rec != (state.SubIDRecord{UID: 10042, Start: 1881800704, Status: state.Done}) {
		t.Errorf("record %+v", rec)
	}
	if len(st.Bindings.SubIDs) != 3 {
		t.Errorf("bindings %+v", st.Bindings.SubIDs)
	}
	// The agent's own lines are no local range on the next run.
	h.fake.Ops = nil
	h.mustReconcile()
	if len(h.fake.Ops) != 0 {
		t.Errorf("a second reconcile changes %v", h.fake.Ops)
	}

	h.commit(h.checkpoint(func(p *outer.Payload, _ *verify.Snapshot) {
		p.Accounts[2].Status = outer.Removed
		p.Accounts[2].Keys = nil
		p.OwnDotfiles = nil
	}))
	h.mustReconcile()
	want = localSubIDs + "priya:1879506944:65536\ntim:1879113728:65536\n"
	if got := string(h.fake.Files["/etc/subuid"]); got != want {
		t.Errorf("after the removal\n%q\nwant\n%q", got, want)
	}
	if _, ok := h.store.State().InPlace.SubIDs["sarah"]; ok {
		t.Error("the record of sarah's block is left")
	}
}

// TestSubIDOverlap: C3, condition 1, "A block of the sub-ID pool that a local
// range overlaps is not served": the block is withheld and reported, and
// the account is otherwise served.
func TestSubIDOverlap(t *testing.T) {
	h := newHost(t)
	h.fake.Files["/etc/subuid"] = []byte("lou:1881800704:10\n")
	h.commit(h.checkpoint(nil))
	p := h.resolve()
	if _, ok := p.SubIDs["sarah"]; ok {
		t.Error("sarah's block is planned though a local range overlaps it")
	}
	if _, ok := p.SubIDs["tim"]; !ok {
		t.Error("tim's block, which nothing overlaps, is not planned")
	}
	if !p.Grants["sarah"].Login {
		t.Error("sarah loses her login over her block")
	}
	found := false
	for _, r := range p.Reports {
		found = found || strings.Contains(r, "sarah: its sub-ID block") && strings.Contains(r, "condition 1")
	}
	if !found {
		t.Errorf("not reported: %q", p.Reports)
	}
	h.mustReconcile()
	if got := string(h.fake.Files["/etc/subuid"]); strings.Contains(got, "sarah:") || !strings.HasPrefix(got, "lou:1881800704:10\n") {
		t.Errorf("/etc/subuid %q", got)
	}
}

// TestSubIDBinding: R9, an entry contradicts the table when "a recorded UID
// has another block", and is skipped.
func TestSubIDBinding(t *testing.T) {
	h := newHost(t)
	h.commit(h.checkpoint(nil))
	h.mustReconcile()
	h.commit(h.checkpoint(func(p *outer.Payload, _ *verify.Snapshot) {
		p.Accounts[2].SubIDStart += 65536 * 2
	}))
	p := h.resolve()
	skipped := false
	for _, s := range p.Skipped {
		skipped = skipped || s.Name == "sarah" && strings.Contains(s.Reason, "sub-ID block")
	}
	if !skipped || p.Grants["sarah"].Login {
		t.Errorf("sarah is not skipped: %+v %+v", p.Skipped, p.Grants["sarah"])
	}
	h.mustReconcile()
	if got := string(h.fake.Files["/etc/subuid"]); strings.Contains(got, "sarah:") {
		t.Errorf("/etc/subuid keeps sarah's line: %q", got)
	}
}

// TestSubIDTakeAway: a stale checkpoint adds no block the host did not have
// in place, and keeps the ones it had.
func TestSubIDTakeAway(t *testing.T) {
	h := newHost(t)
	h.commit(h.checkpoint(func(p *outer.Payload, _ *verify.Snapshot) { p.Accounts[3].SubIDStart = 0 }))
	h.mustReconcile()
	h.commit(h.checkpoint(nil))
	h.wall = issued + 8*86400
	p := h.resolve()
	if !p.TakeAway {
		t.Fatal("not in take-away mode")
	}
	if _, ok := p.SubIDs["tim"]; ok {
		t.Error("take-away mode adds tim's block")
	}
	if _, ok := p.SubIDs["sarah"]; !ok {
		t.Error("take-away mode drops sarah's block, which was in place")
	}
}
