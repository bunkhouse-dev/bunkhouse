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

// sarahAdmin is C2's example: sarah-admin, since 12.
func sarahAdmin(since int64) verify.AdminAccount {
	return verifytest.AdminAccount("sarah", 10042, since)
}

// withSarah returns the example payload with sarah's status and UID set.
func withSarah(t *testing.T, status outer.Status, uid int64) *outer.Payload {
	t.Helper()
	p := verifytest.C2Example(t)
	p.Accounts[2].Status = status
	p.Accounts[2].UID = uid
	return p
}

func TestOwnerActive(t *testing.T) {
	a := sarahAdmin(12)
	if name, uid := core.Owner(a); name != "sarah" || uid != 10042 {
		t.Errorf("owner %s %d", name, uid)
	}
	cases := []struct {
		name string
		p    *outer.Payload
		want bool
	}{
		{"active", withSarah(t, outer.Active, 10042), true},
		{"removed", withSarah(t, outer.Removed, 10042), false},
		{"another UID", withSarah(t, outer.Active, 10050), false},
		{"no entry", &outer.Payload{}, false},
	}
	for _, c := range cases {
		if got := core.OwnerActive(c.p, a); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

// C2's example under "The hold", step by step.
func TestHolds(t *testing.T) {
	snap := func(serial, since int64) *verify.Snapshot {
		return &verify.Snapshot{PolicySerial: serial, AdminAccounts: []verify.AdminAccount{sarahAdmin(since)}}
	}
	active := withSarah(t, outer.Active, 10042)
	removed := withSarah(t, outer.Removed, 10042)

	// sarah is marked removed and inf-1 commits snapshot 18: a hold 18.
	h := core.NextHolds(nil, snap(18, 12), removed)
	if !maps.Equal(h, map[string]int64{"sarah-admin": 18}) || !core.Held(h, sarahAdmin(12)) {
		t.Fatalf("holds %v", h)
	}
	// A bundle that shows sarah active again, with snapshot 18: the hold
	// stands, "because 18 is not below 12".
	if h = core.NextHolds(h, snap(18, 12), active); h["sarah-admin"] != 18 || !core.Held(h, sarahAdmin(12)) {
		t.Errorf("after an outer reinstatement %v", h)
	}
	// Snapshot 19 leaves since at 12: the hold stands.
	if h = core.NextHolds(h, snap(19, 12), active); h["sarah-admin"] != 18 {
		t.Errorf("after 19 %v", h)
	}
	// A reinstatement in a bundle that still shows sarah removed: the old
	// hold ends and a new one is recorded with the new number.
	if again := core.NextHolds(h, snap(20, 20), removed); again["sarah-admin"] != 20 || !core.Held(again, sarahAdmin(20)) {
		t.Errorf("a reinstatement while removed %v", again)
	}
	// Snapshot 20 reinstates her with since 20: the hold ends.
	if h = core.NextHolds(h, snap(20, 20), active); h != nil || core.Held(h, sarahAdmin(20)) {
		t.Errorf("after the reinstatement %v", h)
	}
	// A hold already there is raised; one on an account the snapshot no
	// longer has stays.
	h = core.NextHolds(map[string]int64{"sarah-admin": 18, "gone-admin": 4}, snap(21, 12), removed)
	if !maps.Equal(h, map[string]int64{"sarah-admin": 21, "gone-admin": 4}) {
		t.Errorf("holds %v", h)
	}
}

func TestRevoked(t *testing.T) {
	s19 := &verify.Snapshot{RevokedApprovals: []string{"apr-b", "apr-a"}}
	got := core.NextRevoked(nil, false, s19)
	if !slices.Equal(got, []string{"apr-a", "apr-b"}) {
		t.Fatalf("revoked %v", got)
	}
	// Snapshot 20 leaves apr-a out by mistake: it is still remembered.
	s20 := &verify.Snapshot{RevokedApprovals: []string{"apr-b", "apr-c"}}
	if got = core.NextRevoked(got, false, s20); !slices.Equal(got, []string{"apr-a", "apr-b", "apr-c"}) {
		t.Errorf("revoked %v", got)
	}
	// A later admins record empties the set, then adds the snapshot's.
	if got = core.NextRevoked(got, true, s20); !slices.Equal(got, []string{"apr-b", "apr-c"}) {
		t.Errorf("after a new head %v", got)
	}
	if got = core.NextRevoked(got, true, &verify.Snapshot{}); got != nil {
		t.Errorf("empty %v", got)
	}
}
