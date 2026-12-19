package core_test

import (
	"testing"

	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/verify/verifytest"
)

// TestReviewAgentM9: in take-away mode an account that is in place as a
// locked entry stays locked, though the checkpoint makes it active: the
// mode adds nothing the host did not have in place.
func TestReviewAgentM9(t *testing.T) {
	in := input(t)
	in.Wall = issued + verifytest.TTLLogin
	in.InPlace.Table = &state.Table{
		Accounts: []state.Account{{Name: "sarah", UID: 10042, GID: 10042, Home: "/home/sarah", Shell: core.LockedShell, Locked: true}},
		Groups:   []state.Group{{Name: "sarah", GID: 10042}},
	}
	p := core.Resolve(in)
	if !p.TakeAway {
		t.Fatal("not in take-away mode")
	}
	checkTable(t, p.Table)
	a, ok := p.Table.Account("sarah")
	if !ok || !a.Locked || a.Shell != core.LockedShell || a.Login {
		t.Errorf("sarah, locked in place, is %+v in take-away mode", a)
	}
}
