// Package check makes the checks of `bunkhouse check` that need only one
// state of the policy directory: no base, no signature and no chain. C1,
// "What bunkhouse check enforces", numbers the checks; each function here
// carries out one numbered check, or the part of it that the files package
// load reads allow, and every finding names its file, line and check.
//
// Check 1, "Every file parses under the rules above", is made by load.Load
// as it reads. AgainstBase makes the comparisons with the base that need
// the files alone: check 4, the base halves of 3, 11 and 16, and the parts
// of 14 that need no chain. The comparisons that need the signed files or
// the chain (8, 9, 10 and the rest of 14) are made by
// internal/build/release, and so is follow-up 1 (Recipients), which needs
// the verified snapshot. The base half of 6 is not made here. Check 13, on
// a change the sync job makes, is SyncChange.
//
// It is CLI-only, like everything under internal/policy.
package check

import (
	"time"

	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source"
)

// Tree loads a state and makes every check of this package on it. now is the
// clock of the machine that runs the check, which the ticket limit of check
// 15 and follow-ups 2 and 5 need. The findings are sorted by place.
func Tree(src source.Source, now time.Time) []load.Finding {
	p, findings := load.Load(src)
	findings = append(findings, All(p, now)...)
	load.Sort(findings)
	return findings
}

// All makes every check of this package on a loaded state.
func All(p *load.Policy, now time.Time) []load.Finding {
	var all []load.Finding
	for _, check := range []func(*load.Policy) []load.Finding{
		Names,
		IDs,
		References,
		Tags,
		NFS,
		UsernameFunction,
		Limits,
		Secrets,
		Dotfiles,
		RetiredHostsAndTags,
		AdminNames,
	} {
		all = append(all, check(p)...)
	}
	for _, check := range []func(*load.Policy, time.Time) []load.Finding{
		TicketLimit,
		Outstanding,
		BundleKeyExpiry,
	} {
		all = append(all, check(p, now)...)
	}
	return all
}

// index holds the names of a state for the checks to look up.
type index struct {
	people map[string]*load.Person

	// accounts are the normal accounts, people and service accounts.
	accounts  map[string]load.Account
	groups    map[string]*load.Group
	tags      map[string]*load.Tag
	adminKeys map[string]bool
}

func newIndex(p *load.Policy) index {
	ix := index{
		people:    map[string]*load.Person{},
		accounts:  map[string]load.Account{},
		groups:    map[string]*load.Group{},
		tags:      map[string]*load.Tag{},
		adminKeys: map[string]bool{},
	}
	for i := range p.People {
		ix.people[p.People[i].Username] = &p.People[i]
	}
	for _, a := range p.Accounts() {
		if _, dup := ix.accounts[a.Username]; !dup {
			ix.accounts[a.Username] = a
		}
	}
	for i := range p.Groups {
		if _, dup := ix.groups[p.Groups[i].Name]; !dup {
			ix.groups[p.Groups[i].Name] = &p.Groups[i]
		}
	}
	for i := range p.Tags {
		ix.tags[p.Tags[i].Name] = &p.Tags[i]
	}
	for _, u := range p.AdminKeyFiles {
		ix.adminKeys[u] = true
	}
	return ix
}

// report collects the findings of one check.
type report struct {
	load.Report
}

func (r *report) block(check int, at load.Pos, format string, args ...any) {
	r.Add(load.Blocking, check, at, format, args...)
}

func (r *report) followUp(check int, at load.Pos, format string, args ...any) {
	r.Add(load.FollowUp, check, at, format, args...)
}
