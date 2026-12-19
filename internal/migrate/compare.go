package migrate

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/policy/check"
	"bunkhouse.io/internal/policy/load"
	policysource "bunkhouse.io/internal/policy/source"
)

// Bunkhouse's ranges (C1, "Names and IDs").
const (
	firstManagedID = 10000      // people and service accounts start here
	lastManagedID  = 59999      // groups end here; 60000 and up is never managed
	adminOffset    = 15000      // an admin account's UID is its owner's plus this
	peopleGID      = 40000      // bunkhouse-people
	firstSubID     = 1879048192 // the sub-ID pool
	lastSubID      = 2147352575
	firstLocalUser = 1000 // where the base systems start people's local accounts
	nobodyID       = 65534
)

// cloudDefaults are the accounts that cloud images and installers make for
// whoever first logs in, shared by everyone who has the key.
var cloudDefaults = []string{
	"ubuntu", "debian", "admin", "ec2-user", "rocky", "almalinux", "centos",
	"cloud-user", "fedora", "azureuser", "opc",
}

// managed is a name and an ID that the policy binds.
type managed struct {
	Name string
	ID   int64
	// Kind is person, service account, admin account, account (a line of
	// retired-ids with no entry: someone removed from the file), group, or
	// built-in group.
	Kind string
	// Status is a person's or a service account's: active, suspended or
	// removed.
	Status string
	// PrivateOf is the account whose private group this is, or "".
	PrivateOf string
}

// policyView is what the scan compares a machine with: every name and ID
// the policy binds, accounts and groups apart.
type policyView struct {
	from     string // what was read; "" for no policy
	accounts map[string]managed
	uids     map[int64]managed
	groups   map[string]managed
	gids     map[int64]managed
}

func newPolicyView(from string) *policyView {
	return &policyView{
		from:     from,
		accounts: map[string]managed{}, uids: map[int64]managed{},
		groups: map[string]managed{}, gids: map[int64]managed{},
	}
}

// readPolicy reads the names and IDs of the policy in src: people and
// their admin accounts, groups, every uid and gid of retired-ids, and the
// built-in group, with each account's private group.
func readPolicy(src policysource.Source, from string) (*policyView, error) {
	p, findings := load.Load(src)
	if load.Blocked(findings) {
		return nil, errors.New("it does not pass bunkhouse check, which lists why")
	}
	v := newPolicyView(from)
	people := map[string]load.Person{}
	for _, person := range p.People {
		people[person.Username] = person
		v.addAccount(managed{Name: person.Username, ID: person.UID.V, Kind: "person", Status: person.Status})
	}
	for _, sa := range p.ServiceAccounts {
		v.addAccount(managed{Name: sa.Username, ID: sa.UID.V, Kind: "service account", Status: sa.Status.V})
	}
	for _, owner := range p.AdminKeyFiles {
		if person, ok := people[owner]; ok {
			v.addAccount(managed{Name: owner + names.AdminSuffix, ID: person.UID.V + adminOffset, Kind: "admin account"})
		}
	}
	for _, g := range p.Groups {
		v.addGroup(managed{Name: g.Name, ID: g.GID.V, Kind: "group"})
	}
	for _, l := range p.RetiredIDs {
		switch l.Kind {
		case "uid":
			v.addAccount(managed{Name: l.Name, ID: l.ID, Kind: "account"})
		case "gid":
			v.addGroup(managed{Name: l.Name, ID: l.ID, Kind: "group"})
		}
	}
	v.addGroup(managed{Name: "bunkhouse-people", ID: peopleGID, Kind: "built-in group"})
	return v, nil
}

// addAccount adds an account and its private group, unless the name is
// there already.
func (v *policyView) addAccount(m managed) {
	if _, ok := v.accounts[m.Name]; ok {
		return
	}
	v.accounts[m.Name] = m
	if _, ok := v.uids[m.ID]; !ok {
		v.uids[m.ID] = m
	}
	v.addGroup(managed{Name: m.Name, ID: m.ID, Kind: "private group", PrivateOf: m.Name})
}

// addGroup adds a group, unless the name is there already.
func (v *policyView) addGroup(m managed) {
	if _, ok := v.groups[m.Name]; ok {
		return
	}
	v.groups[m.Name] = m
	if _, ok := v.gids[m.ID]; !ok {
		v.gids[m.ID] = m
	}
}

// inRange reports whether a UID or GID is in Bunkhouse's range.
func inRange(id int64) bool { return id >= firstManagedID && id <= lastManagedID }

// Report is what the scan shows, and the --json output; scanUsage
// documents its shape.
type Report struct {
	// Policy is what the machines were compared with: the Git ref of the
	// accepted policy or a directory, or "" with --no-policy.
	Policy string `json:"policy"`

	Machines []MachineReport `json:"machines"`

	// DifferentUIDs are the usernames that have a different UID on two
	// scanned machines.
	DifferentUIDs []DifferentUID `json:"different_uids"`

	// NotScanned are the machines the scan could not read.
	NotScanned []NotScanned `json:"not_scanned"`
}

// MachineReport is one machine.
type MachineReport struct {
	Target    string `json:"target"` // root@HOST, or local
	Hostname  string `json:"hostname"`
	OS        string `json:"os"`
	OSID      string `json:"os_id"`
	Installed bool   `json:"bunkhouse_installed"`
	Enrolled  bool   `json:"bunkhouse_enrolled"`

	Files FileCount `json:"files"`

	Clashes        []Clash        `json:"clashes"`
	InRange        []InRange      `json:"in_range"`
	GroupClashes   []GroupClash   `json:"group_clashes"`
	SubIDOverlaps  []SubIDOverlap `json:"subid_overlaps"`
	SharedAccounts []Account      `json:"shared_accounts"`
	Unmatched      []Account      `json:"unmatched"`
}

// FileCount says what the file count covered.
type FileCount struct {
	Paths   []string `json:"paths"`   // counted
	Missing []string `json:"missing"` // not directories on the machine
	// Complete is false when the count stopped at the time limit, or did
	// not run; Note says why in words.
	Complete       bool   `json:"complete"`
	Note           string `json:"note,omitempty"`
	TimeoutSeconds int64  `json:"timeout_seconds"`
}

// Clash is a local account whose name the policy binds.
type Clash struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`             // person, admin account or account
	Status    string `json:"status,omitempty"` // a person's
	LocalUID  int64  `json:"local_uid"`
	PolicyUID int64  `json:"policy_uid"`
	usage
	Meaning string `json:"meaning"`
}

// InRange is a local account, a local group or files whose ID is in
// Bunkhouse's range.
type InRange struct {
	Kind string `json:"kind"` // uid or gid
	ID   int64  `json:"id"`
	// LocalName is the local account or group with the ID, or "" for
	// files whose owner or group has no local entry.
	LocalName string `json:"local_name"`
	// PolicyName and PolicyKind are what the policy binds the ID to, or
	// "".
	PolicyName string `json:"policy_name,omitempty"`
	PolicyKind string `json:"policy_kind,omitempty"`
	usage
	Meaning string `json:"meaning"`
}

// GroupClash is a local group with the name of a managed group, or that
// lists a managed account as a member.
type GroupClash struct {
	Name       string `json:"name"`
	LocalGID   int64  `json:"local_gid"`
	PolicyKind string `json:"policy_kind,omitempty"` // with a managed group's name
	PolicyGID  int64  `json:"policy_gid,omitempty"`
	Member     string `json:"member,omitempty"` // a managed account it lists
	Meaning    string `json:"meaning"`
}

// SubIDOverlap is a local sub-ID range that overlaps Bunkhouse's.
type SubIDOverlap struct {
	File    string `json:"file"`
	Name    string `json:"name"`
	Start   int64  `json:"start"`
	Count   int64  `json:"count"`
	Meaning string `json:"meaning"`
}

// Account is a local account the policy does not bind.
type Account struct {
	Name     string   `json:"name"`
	UID      int64    `json:"uid"`
	GID      int64    `json:"gid"`
	Home     string   `json:"home"`
	Password string   `json:"password"`        // set, empty or none
	Keys     int      `json:"authorized_keys"` // lines in authorized_keys and authorized_keys2
	Sudo     []string `json:"sudo"`            // the sudoers files that grant it, and "group G" for sudo, wheel or admin
	usage
	// Reserved says that the name is one Bunkhouse never gives a managed
	// account (C1, "Reserved names").
	Reserved bool `json:"reserved"`
}

// DifferentUID is a username with different UIDs on scanned machines.
type DifferentUID struct {
	Name      string       `json:"name"`
	PolicyUID int64        `json:"policy_uid,omitempty"`
	UIDs      []MachineUID `json:"uids"`
}

// MachineUID is the UID of a username on one machine.
type MachineUID struct {
	Target string `json:"target"`
	UID    int64  `json:"uid"`
}

// NotScanned is a machine the scan could not read, and why.
type NotScanned struct {
	Target string `json:"target"`
	Error  string `json:"error"`
}

// compareMachine is the report of one machine.
func compareMachine(target string, f *facts, v *policyView, limitSeconds int64) MachineReport {
	r := MachineReport{
		Target: target, Hostname: f.Hostname, OS: f.OS, OSID: f.OSID,
		Installed: f.Installed, Enrolled: f.Enrolled,
		Files:   fileCount(f, limitSeconds),
		Clashes: []Clash{}, InRange: []InRange{}, GroupClashes: []GroupClash{},
		SubIDOverlaps: []SubIDOverlap{}, SharedAccounts: []Account{}, Unmatched: []Account{},
	}
	localNames := map[string]localAccount{}
	localUIDs := map[int64]bool{}
	for _, a := range f.Accounts {
		localNames[a.Name] = a
		localUIDs[a.UID] = true
	}
	localGIDs := map[int64]bool{}
	for _, g := range f.Groups {
		localGIDs[g.GID] = true
	}
	rules := readSudoers(f.sudoers)

	// Local accounts with a managed name.
	for _, a := range f.Accounts {
		m, ok := v.accounts[a.Name]
		if !ok {
			continue
		}
		r.Clashes = append(r.Clashes, Clash{
			Name: a.Name, Kind: m.Kind, Status: m.Status, LocalUID: a.UID, PolicyUID: m.ID,
			usage: f.ByUID[a.UID], Meaning: clashMeaning(m),
		})
	}

	// IDs in Bunkhouse's range: local accounts, then files whose owner has
	// no local account; the same for groups.
	for _, a := range f.Accounts {
		if _, named := v.accounts[a.Name]; named || !inRange(a.UID) {
			continue
		}
		r.InRange = append(r.InRange, rangeEntry("uid", a.UID, a.Name, v.uids, f.ByUID[a.UID]))
	}
	for _, id := range sortedKeys(f.ByUID) {
		if inRange(id) && !localUIDs[id] {
			r.InRange = append(r.InRange, rangeEntry("uid", id, "", v.uids, f.ByUID[id]))
		}
	}
	for _, g := range f.Groups {
		if _, named := v.groups[g.Name]; named || !inRange(g.GID) {
			continue
		}
		r.InRange = append(r.InRange, rangeEntry("gid", g.GID, g.Name, v.gids, f.ByGID[g.GID]))
	}
	for _, id := range sortedKeys(f.ByGID) {
		if inRange(id) && !localGIDs[id] {
			r.InRange = append(r.InRange, rangeEntry("gid", id, "", v.gids, f.ByGID[id]))
		}
	}

	// Local groups with a managed group's name, and local groups that list
	// a managed account with no local account of that name.
	for _, g := range f.Groups {
		if m, ok := v.groups[g.Name]; ok {
			if _, clash := localNames[m.PrivateOf]; !(m.PrivateOf != "" && clash) {
				r.GroupClashes = append(r.GroupClashes, GroupClash{
					Name: g.Name, LocalGID: g.GID, PolicyKind: m.Kind, PolicyGID: m.ID, Meaning: groupMeaning(m),
				})
			}
		}
		for _, member := range g.Members {
			if _, managedName := v.accounts[member]; !managedName {
				continue
			}
			if _, local := localNames[member]; local {
				continue
			}
			r.GroupClashes = append(r.GroupClashes, GroupClash{
				Name: g.Name, LocalGID: g.GID, Member: member,
				Meaning: fmt.Sprintf("Bunkhouse does not serve %s on this machine while the local group %s lists the name.", member, g.Name),
			})
		}
	}

	// Sub-ID ranges that overlap Bunkhouse's (C3, condition 1).
	for _, s := range f.SubIDs {
		end := s.Start + s.Count - 1
		if s.Start <= lastManagedID && end >= firstManagedID || s.Start <= lastSubID && end >= firstSubID {
			r.SubIDOverlaps = append(r.SubIDOverlaps, SubIDOverlap{
				File: s.File, Name: s.Name, Start: s.Start, Count: s.Count,
				Meaning: fmt.Sprintf("Enrollment refuses this machine until the range is moved out of %d-%d and %d-%d.", firstManagedID, lastManagedID, firstSubID, lastSubID),
			})
		}
	}

	// The local accounts the policy does not bind: shared ones with a way
	// in, and people's own.
	for _, a := range f.Accounts {
		if _, named := v.accounts[a.Name]; named {
			continue
		}
		acc := Account{
			Name: a.Name, UID: a.UID, GID: a.GID, Home: a.Home, Password: a.Password, Keys: a.Keys,
			Sudo: rules.sudoFor(a, memberOf(a, f.Groups)), usage: f.ByUID[a.UID],
			Reserved: check.ReservedName(a.Name),
		}
		if acc.Sudo == nil || a.UID == 0 {
			// root needs no sudo to be root.
			acc.Sudo = []string{}
		}
		shared := a.UID < firstLocalUser || slices.Contains(cloudDefaults, a.Name)
		wayIn := a.Keys > 0 || a.Password != "none" || len(acc.Sudo) > 0
		switch {
		case shared && wayIn:
			r.SharedAccounts = append(r.SharedAccounts, acc)
		case personal(a):
			r.Unmatched = append(r.Unmatched, acc)
		}
	}
	return r
}

// personal reports whether a local account is one a person may use: a UID
// of 1000 and up, other than nobody's.
func personal(a localAccount) bool {
	return a.UID >= firstLocalUser && a.UID != nobodyID && a.UID < 4294967294
}

// memberOf are the groups a local account is in: its primary group and
// every group that lists it.
func memberOf(a localAccount, groups []localGroup) []localGroup {
	var out []localGroup
	for _, g := range groups {
		if g.GID == a.GID || slices.Contains(g.Members, a.Name) {
			out = append(out, g)
		}
	}
	return out
}

// rangeEntry is one ID in Bunkhouse's range, and what it means.
func rangeEntry(kind string, id int64, local string, bound map[int64]managed, u usage) InRange {
	e := InRange{Kind: kind, ID: id, LocalName: local, usage: u}
	what, a := "account", "an account"
	if kind == "gid" {
		what, a = "group", "a group"
	}
	if m, ok := bound[id]; ok {
		e.PolicyName, e.PolicyKind = m.Name, m.Kind
		if local != "" {
			e.Meaning = fmt.Sprintf("The policy gives %s %d to the %s %s: Bunkhouse does not serve %s on this machine while %s has it.", strings.ToUpper(kind), id, m.Kind, m.Name, m.Name, local)
		} else {
			e.Meaning = fmt.Sprintf("These files have no local %s, and the policy gives %s %d to the %s %s: they will be %s's on this machine.", what, strings.ToUpper(kind), id, m.Kind, m.Name, m.Name)
		}
		return e
	}
	if local != "" {
		e.Meaning = fmt.Sprintf("The policy does not use %s %d yet. When Bunkhouse gives it to %s, that %s is not served on this machine.", strings.ToUpper(kind), id, a, what)
	} else {
		e.Meaning = fmt.Sprintf("These files have no local %s. When Bunkhouse gives %s %d to %s, they will be its files on this machine.", what, strings.ToUpper(kind), id, a)
	}
	return e
}

// clashMeaning is what a local account with a managed name means for the
// identity of that name (C3, "A local account that collides", and R9).
func clashMeaning(m managed) string {
	switch {
	case m.Kind == "person" && m.Status == "active":
		return fmt.Sprintf("%s keeps the local account here, and Bunkhouse does not serve %s on this machine: none of the policy's keys, groups, sudo or secrets reach it until the local account is moved.", m.Name, m.Name)
	case m.Kind == "person":
		return fmt.Sprintf("%s is %s in the policy, so nobody loses access here; the local account stays as it is.", m.Name, m.Status)
	case m.Kind == "service account":
		return fmt.Sprintf("The service account %s keeps the local account here: Bunkhouse does not serve it on this machine, so its keys and groups do not reach it until the local account is moved.", m.Name)
	case m.Kind == "admin account":
		return fmt.Sprintf("Bunkhouse does not serve the admin account %s on this machine: its owner cannot be root here through Bunkhouse until the local account is moved.", m.Name)
	}
	return fmt.Sprintf("The policy binds %s to UID %d (someone removed from the policy): Bunkhouse does not serve it on this machine, and the local account stays as it is.", m.Name, m.ID)
}

// groupMeaning is what a local group with a managed group's name means.
func groupMeaning(m managed) string {
	switch m.Kind {
	case "private group":
		return fmt.Sprintf("It has the name of %s's private group: Bunkhouse does not serve %s on this machine until it is renamed or removed.", m.PrivateOf, m.PrivateOf)
	case "built-in group":
		return fmt.Sprintf("Bunkhouse needs %s on every machine it serves: it serves no account here until the group is renamed or removed.", m.Name)
	}
	return fmt.Sprintf("Bunkhouse does not serve the group %s on this machine: its members do not get it here, and a secret it reads is delivered to root only.", m.Name)
}

// fileCount says what the count covered, in words where it fell short.
func fileCount(f *facts, limitSeconds int64) FileCount {
	c := FileCount{Paths: f.Paths, Missing: f.Missing, TimeoutSeconds: limitSeconds, Complete: true}
	if c.Paths == nil {
		c.Paths = []string{}
	}
	if c.Missing == nil {
		c.Missing = []string{}
	}
	switch {
	case f.FindNote == "none":
		c.Complete, c.Note = false, "none of the paths is on this machine"
	case f.FindNote == "nofind":
		c.Complete, c.Note = false, "this machine has no find command"
	case f.FindNote == "noprintf":
		c.Complete, c.Note = false, "this machine's find is not GNU find, which the count needs"
	case f.FindNote == "noawk":
		c.Complete, c.Note = false, "this machine has no awk command, which the count needs"
	case f.TimedOut:
		c.Complete, c.Note = false, fmt.Sprintf("the count stopped at the time limit of %s: the numbers are partial", seconds(limitSeconds))
	case f.FindCode > 1:
		c.Complete, c.Note = false, fmt.Sprintf("find stopped with status %d: the numbers may be partial", f.FindCode)
	case f.FindCode < 0:
		c.Complete, c.Note = false, "the count did not run"
	}
	if c.Complete && f.NoLimit {
		c.Note = "this machine has no timeout command, so the count ran with no time limit"
	}
	return c
}

// differentUIDs are the usernames with different UIDs across machines,
// among the accounts people use.
func differentUIDs(machines []MachineReport, all map[string][]localAccount, v *policyView) []DifferentUID {
	byName := map[string][]MachineUID{}
	for _, m := range machines {
		for _, a := range all[m.Target] {
			if a.UID == 0 || !personal(a) {
				continue
			}
			byName[a.Name] = append(byName[a.Name], MachineUID{Target: m.Target, UID: a.UID})
		}
	}
	out := []DifferentUID{}
	for _, name := range sortedKeys(byName) {
		uids := byName[name]
		if !slices.ContainsFunc(uids, func(u MachineUID) bool { return u.UID != uids[0].UID }) {
			continue
		}
		d := DifferentUID{Name: name, UIDs: uids}
		if m, ok := v.accounts[name]; ok {
			d.PolicyUID = m.ID
		}
		out = append(out, d)
	}
	return out
}

// sortedKeys are the keys of m, sorted.
func sortedKeys[K int64 | string, V any](m map[K]V) []K {
	keys := make([]K, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
