package apply_test

import (
	"slices"
	"testing"

	"bunkhouse.io/internal/agent/apply"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/bundle/outer"
)

// C3, R9: the clash rule "covers admin account names as well", so the
// admin accounts of the snapshot are looked up with the payload's accounts,
// each with its private group.
func TestLookupsForAdminAccounts(t *testing.T) {
	p := &outer.Payload{Accounts: []outer.Account{{Username: "sarah", UID: 10042}}}
	s := &verify.Snapshot{AdminAccounts: []verify.AdminAccount{{Name: "sarah-admin", UID: 25042}}}
	l := apply.LookupsFor(p, s, state.Bindings{})
	want := []state.Binding{{Name: "sarah", ID: 10042}, {Name: "sarah-admin", ID: 25042}}
	if !slices.Equal(l.Accounts, want) {
		t.Errorf("accounts %+v", l.Accounts)
	}
	if !slices.Contains(l.Groups, state.Binding{Name: "sarah-admin", ID: 25042}) {
		t.Errorf("groups %+v", l.Groups)
	}
	if l := apply.LookupsFor(nil, s, state.Bindings{}); len(l.Accounts) != 1 || l.Accounts[0].Name != "sarah-admin" {
		t.Errorf("without a payload: %+v", l.Accounts)
	}
}
