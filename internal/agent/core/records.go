package core

import (
	"maps"
	"slices"
	"strings"

	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/names"
)

// AdminUIDOffset is what an admin account's UID adds to its owner's. C2,
// Identity: "the owner's UID plus 15000".
const AdminUIDOffset = 15000

// Owner returns the username and UID of an admin account's owner. C2,
// Identity: "Its owner is the person whose username is the name without
// -admin, and the owner's UID is the admin account's UID minus 15000."
func Owner(a verify.AdminAccount) (string, int64) {
	return strings.TrimSuffix(a.Name, names.AdminSuffix), a.UID - AdminUIDOffset
}

// OwnerActive reports whether the bundle shows the owner of a as active. C2,
// Ownership: "The owner is active when the outer payload's accounts has an
// entry with that username, that uid and status: active. A removed entry,
// an entry with the same name and another UID, and no entry at all each mean
// the owner is not active." A skip under R9 is the host's own fact and is
// not read here.
func OwnerActive(p *outer.Payload, a verify.AdminAccount) bool {
	name, uid := Owner(a)
	for _, acc := range p.Accounts {
		if acc.Username == name {
			return acc.UID == uid && acc.Status == outer.Active
		}
	}
	return false
}

// NextHolds returns the holds after a commit of a bundle with the snapshot
// s and the outer payload p, given the holds had before it. C2, The hold:
//
//   - "A hold ends in one way only: the host commits a snapshot in which the
//     account's since is higher than the hold's number."
//   - "When a host commits a bundle in which an admin account of the
//     snapshot has an owner who is not active, it records a hold on that
//     account. The hold's number is that snapshot's policy_serial. If the
//     host already has a hold on the account, the number is raised to it."
//   - "If the snapshot that reinstates an account arrives in a bundle that
//     still shows the owner as not active, the old hold ends and a new one
//     is recorded with the new number."
//
// A hold on an account that is not in s stays: only a higher since ends it.
func NextHolds(had map[string]int64, s *verify.Snapshot, p *outer.Payload) map[string]int64 {
	next := maps.Clone(had)
	if next == nil {
		next = map[string]int64{}
	}
	for _, a := range s.AdminAccounts {
		if n, ok := next[a.Name]; ok && a.Since > n {
			delete(next, a.Name)
		}
		if !OwnerActive(p, a) {
			next[a.Name] = max(next[a.Name], s.PolicySerial)
		}
	}
	if len(next) == 0 {
		return nil
	}
	return next
}

// Held reports whether a is held under holds. C2: "An account is held on a
// host while the host has a hold on it whose number is at least the
// account's since."
func Held(holds map[string]int64, a verify.AdminAccount) bool {
	n, ok := holds[a.Name]
	return ok && n >= a.Since
}

// NextRevoked returns the remembered revocations after a commit of a bundle
// with the snapshot s, given those had before it. laterHead says the bundle's
// head is a later admins record than the pinned one. C3, At the commit: "The
// bindings, revocations, holds and retired keys it brings are added"; What
// the host remembers: revoked tickets are dropped "When the host commits a
// bundle with a later admins record, under which the ticket no longer
// verifies." The set is emptied first and then takes the snapshot's own.
func NextRevoked(had []string, laterHead bool, s *verify.Snapshot) []string {
	var next []string
	if !laterHead {
		next = slices.Clone(had)
	}
	for _, id := range s.RevokedApprovals {
		if !slices.Contains(next, id) {
			next = append(next, id)
		}
	}
	slices.Sort(next)
	return next
}
