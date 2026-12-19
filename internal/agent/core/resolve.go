package core

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/signing"
)

// The fixed parts of the accounts a host serves.
const (
	// PeopleGroup and PeopleGID are the built-in group. C1, "Names and
	// IDs": "Every host serves a group named bunkhouse-people, GID 40000,
	// that holds every Bunkhouse account on that host".
	PeopleGroup = "bunkhouse-people"
	PeopleGID   = 40000

	// HomeDir is the directory of normal accounts' homes. C1, Accounts:
	// "Home: /home/<username>".
	HomeDir = "/home/"

	// AdminHomeDir is the directory of admin accounts' homes. C2,
	// Identity: "Home: /var/lib/bunkhouse/admin-homes/<name>".
	AdminHomeDir = "/var/lib/bunkhouse/admin-homes/"

	// AdminGecos starts the display name of an admin account. C2,
	// Identity: "Display name: admin account of <owner>".
	AdminGecos = "admin account of "

	// DefaultShell is the shell of a normal account whose own the host does
	// not list. C1, Accounts: "shell from extras.yaml if the host lists it
	// in /etc/shells, else /bin/bash".
	DefaultShell = "/bin/bash"

	// LockedShell is the shell of a locked entry. C1: "a nologin shell". C3
	// does not name the path; this is where Debian and Ubuntu install it.
	LockedShell = "/usr/sbin/nologin"

	// SubIDPoolFirst and SubIDPoolLast bound the sub-ID pool. C1, Names and
	// IDs: "1879048192-2147352575 | Sub-ID blocks of 65,536".
	SubIDPoolFirst = 1879048192
	SubIDPoolLast  = 2147352575

	// SubIDBlock is the size of one block. C1: "Sub-ID blocks of 65,536".
	SubIDBlock = 65536

	// ClockFault is how far behind the floor the wall clock may be. C3,
	// Clock fault: "a wall clock that is more than 600 seconds behind the
	// floor".
	ClockFault = 600
)

// Facts are the host's own facts that resolution reads. The apply package
// gathers them.
type Facts struct {
	// Users are the local accounts: every entry of the host's files, and
	// every entry from another NSS source that is not one the agent serves.
	Users []LocalUser

	// Groups are the local groups, likewise, with the members that
	// /etc/group and /etc/gshadow list for each, administrators included.
	Groups []LocalGroup

	// Shells are the shells /etc/shells lists.
	Shells []string

	// SSHLocal are the names the sshd drop-in lists as local accounts. sshd
	// does not hold them to their policy keys (C3, condition 7), so none is
	// served as a managed account. The agent keeps the list the same as the
	// local accounts; this covers a list it could not rewrite.
	SSHLocal []string

	// Sudo describes each way in which the host's sudo grants a managed
	// account something other than the rules the agent wrote, or could
	// not be asked (C3, condition 3). Each is reported.
	Sudo []string

	// SudoAsked are the accounts of the table on disk that sudo was asked
	// about.
	SudoAsked []string

	// SudoDenied are the accounts of the table that Sudo is about, in any
	// case. C3, condition 3: the host does not serve the identities that
	// such a rule would empower, so none of them is served.
	SudoDenied []string

	// SubUIDs and SubGIDs are the local sub-ID ranges of /etc/subuid and
	// /etc/subgid. C3, condition 1: a managed UID or GID that one covers is
	// not served, nor is a block of the pool that one overlaps.
	SubUIDs, SubGIDs []IDRange

	// SSHFault says why sshd's effective configuration does not hold a
	// managed name to the key lookup (C3, condition 7), or "". While it
	// is set the host publishes no keys.
	SSHFault string

	// Reports are other things the gathering found that a person should
	// know, such as a line of /etc/subuid that does not parse.
	Reports []string

	// SudoersGroups are the groups that the host's own sudo rules name, in
	// lower case, with "#<gid>" for a group named by GID (%#gid). C3, R3,
	// the fourth check a local group passes before anyone is added to it:
	// "no sudo rule on the host names it".
	SudoersGroups []string

	// SudoersUnknown: a file that sudo reads could not be read or parsed,
	// so which groups its rules name is not known, and no local group
	// passes the fourth check of R3.
	SudoersUnknown bool

	// TailscaleSSH says why Tailscale's own SSH server is, or may be, on,
	// or is "" when it is off or the host has no Tailscale. C3, condition
	// 8: on a protected host no admin account is active while it is.
	TailscaleSSH string
}

// IDRange is a local sub-ID range: Owner may map First to Last, both
// included.
type IDRange struct {
	Owner       string
	First, Last uint64
}

// covering returns the range of list that covers id.
func covering(list []IDRange, id uint64) (IDRange, bool) {
	for _, r := range list {
		if r.First <= id && id <= r.Last {
			return r, true
		}
	}
	return IDRange{}, false
}

// ParseSubIDs reads /etc/subuid or /etc/subgid: name:start:count lines. A
// range of no IDs is left out. bad holds the numbers, from 1, of the lines
// that do not parse, which give no range.
func ParseSubIDs(b []byte) (ranges []IDRange, bad []int) {
	for n, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) != 3 {
			bad = append(bad, n+1)
			continue
		}
		start, err1 := strconv.ParseUint(fields[1], 10, 32)
		count, err2 := strconv.ParseUint(fields[2], 10, 32)
		if err1 != nil || err2 != nil {
			bad = append(bad, n+1)
			continue
		}
		if count > 0 {
			ranges = append(ranges, IDRange{Owner: fields[0], First: start, Last: start + count - 1})
		}
	}
	return ranges, bad
}

// LocalUser is a local account.
type LocalUser struct {
	Name string
	UID  uint32
}

// LocalGroup is a local group.
type LocalGroup struct {
	Name    string
	GID     uint32
	Members []string
}

// Checkpoint is what resolution reads of the checkpoint.
type Checkpoint struct {
	Payload  *outer.Payload
	Snapshot *verify.Snapshot

	// IssuedAt is the bundle's issued_at, from which the windows run.
	IssuedAt int64

	// TTL is the head's ttl.
	TTL state.TTL

	// Tickets are the tickets of the bundle that passed step 9 (rules 1
	// and 2). Resolution applies rules 3 to 8.
	Tickets []verify.Ticket
}

// Input is everything Resolve reads.
type Input struct {
	// Checkpoint is nil before the first commit.
	Checkpoint *Checkpoint

	// HostKey is the host's own host key, in the form the snapshot writes
	// it.
	HostKey string

	// Kind is the kind the host was first managed under, or "".
	Kind verify.Kind

	// EnrolledKind is the kind given at enrollment, or "" for a host
	// enrolled without one. C2, Enrollment, step 4: a host holds to it from
	// its first snapshot on.
	EnrolledKind verify.Kind

	Bindings state.Bindings

	// Commit says the resolution is step 12's, for the commit, which binds
	// everything the host will serve (Plan.Bind). R9: "Entries are added at
	// step 12 for everything the host will serve." A reconcile serves only
	// identities a commit has bound: one that becomes eligible between two
	// commits, such as an account a clash kept out, waits for the next.
	Commit bool

	// InPlace is the in-place record, which take-away mode reads.
	InPlace state.InPlace

	Facts Facts

	// Wall is the wall clock and Floor the time floor, in Unix seconds.
	Wall, Floor int64

	// LocalTTL is the host's own ttl; a value of 0 sets nothing. C3,
	// Deadlines: "A TTL is the head's value, or the host's local value if
	// that is shorter."
	LocalTTL state.TTL

	// Holds are the host's holds on admin accounts, by account name, and
	// Revoked the revocations it remembers: after the commit, for the
	// resolution of a commit (NextHolds, NextRevoked).
	Holds   map[string]int64
	Revoked []string
}

// Mode says what a host does with its checkpoint.
type Mode int

// The modes.
const (
	// Idle: there is no checkpoint, or the host is not in the signed host
	// list and has never been managed. Nothing is served and nothing is
	// touched.
	Idle Mode = iota + 1

	// Serve: the host serves what the plan says, under its kind.
	Serve

	// WithdrawAll: R5, "If it managed something before, it withdraws all
	// of it: every sudo rule, key and secret is removed and every account
	// becomes a locked entry and is torn down." Also a host where a local
	// group has taken bunkhouse-people, which withdraws the locked entries
	// as well, because none can be served.
	WithdrawAll

	// Refuse: the snapshot lists the host with tags this version cannot
	// read: a tag it does not have, or tags of two kinds or of none it
	// knows. Nothing is done at all, and Reason says why.
	Refuse
)

func (m Mode) String() string {
	switch m {
	case Idle:
		return "idle"
	case Serve:
		return "serve"
	case WithdrawAll:
		return "withdraw all"
	case Refuse:
		return "refuse"
	}
	return fmt.Sprintf("Mode(%d)", int(m))
}

// Plan is what a host should look like.
type Plan struct {
	Mode Mode

	// Reason says why for WithdrawAll and Refuse.
	Reason string

	// Kind is the kind the snapshot lists the host under, or "" when it
	// does not list it. A commit records it as the host's kind if the host
	// has none yet (R5).
	Kind verify.Kind

	// AdminOnly: the host is an admin-only host, a protected host with at
	// least one tag marked admin_only. R6: it "serves no normal account,
	// active or locked".
	AdminOnly bool

	// Now is the later of the wall clock and the floor.
	Now int64

	// Stale is "now has reached issued_at + ttl.login", and ClockFault is a
	// wall clock more than 600 seconds behind the floor. Either puts the
	// host in TakeAway mode.
	Stale, ClockFault, TakeAway bool

	// LoginDeadline and PrivilegedDeadline are issued_at plus each TTL.
	LoginDeadline, PrivilegedDeadline int64

	// Table is the table the host should serve, after take-away mode.
	Table state.Table

	// Keys and Sudo are the keys files and sudo rules it should have, by
	// account name, after the windows and take-away mode. Their Status is
	// not set.
	Keys map[string]state.KeysFile
	Sudo map[string]state.SudoRule

	// Grants are what the checkpoint grants each served account by policy,
	// whatever the windows: the basis of the teardown events (Teardowns).
	Grants map[string]Grant

	// Bind is the bindings a commit of this checkpoint adds: everything
	// the host will serve.
	Bind state.Bindings

	// Skipped lists the identities skipped under R9.
	Skipped []Skip

	// Contested holds the UIDs that a local account has. "No process is
	// ended by a UID that a local account also has."
	Contested map[uint32]bool

	// Reports are things to report that are not skips. One may end with
	// " Fix: " and what an operator does about it.
	Reports []string

	// LocalGroups are the local group memberships the host should have, by
	// local group name: the groups that pass the checks of R3 and the
	// accounts that the policy puts in each.
	LocalGroups map[string]LocalGroupGrant

	// AdminSources are when the sources of each active admin account end,
	// by account name. C3, At the commit, item 4: "Then the record is
	// rewritten from the new checkpoint."
	AdminSources map[string]state.AdminSource

	// Secrets are the secrets the host should deliver, by secret name
	// (resolveSecrets).
	Secrets map[string]SecretPlan

	// AdminDotfiles are the signed files of each active admin account's
	// home, by account name (resolveHomes).
	AdminDotfiles map[string]AdminDotfilesPlan

	// Views are the account views to write, by account name: one for each
	// normal account that may log in here and each active admin account
	// (resolveHomes, and resolveSecrets for their Secrets).
	Views map[string]AccountView

	// Dotfiles is the content of the files that the views of normal
	// accounts list (resolveHomes), which the agent puts where the
	// session hook installs them from.
	Dotfiles DotfilesContent

	// SubIDs are the sub-ID blocks the host should have in /etc/subuid and
	// /etc/subgid, by account name, after take-away mode. Their Status is
	// not set. R15: a normal account gets sub-IDs on a host "only if it is
	// in login of one of the host's tags"; C1: an admin account never has
	// a block.
	SubIDs map[string]state.SubIDRecord

	// Folders are the shared folders the host should keep, sorted by path
	// (resolveFolders).
	Folders []FolderPlan

	// NFS is what the host should export and mount (resolveNFS).
	NFS NFSPlan

	// Limits are the per-person limits the host should have, by UID, and
	// KeepLimits says whether the reconcile brings its drop-ins in line
	// with them at all: it does not in take-away mode, or when the host
	// does not serve (resolveLimits).
	Limits     map[uint32]UserLimits
	KeepLimits bool
}

// LocalGroupGrant is the memberships of one local group that the policy
// grants on the host.
type LocalGroupGrant struct {
	// GID is the GID the host's facts gave the group.
	GID uint32

	// Members are the names of the accounts in it, sorted.
	Members []string

	// Deadline is when the memberships lapse. C3, What ends each thing:
	// allowed local groups on protected hosts end at issued_at + ttl.login,
	// and local groups on delegated hosts at issued_at + ttl.privileged.
	Deadline int64
}

// Grant is what the checkpoint grants one account by policy.
type Grant struct {
	UID uint32

	// Login: the account is active and may log in here (R15).
	Login bool

	// Sudo: it has sudo here, which on a delegated host is a sensitive
	// capability (R14, event 2).
	Sudo bool

	// Admin: it is an admin account. R6: no admin account becomes active
	// on a newly admin-only host before the normal accounts are gone.
	Admin bool

	// LocalGroups are the local groups it is in here by policy, sorted.
	// Losing one by policy is a sensitive capability lost (R14, event 2).
	LocalGroups []string

	// Keys are an active admin account's keys in the snapshot. R14, event
	// 4: "A key is removed from an active admin account's keys." Empty for
	// a normal account, whose keys are no teardown event.
	Keys []string

	// Readers are the secrets delivered here whose reader group it is in
	// by policy, sorted. R14, event 2: losing "membership of the reader
	// group of a secret delivered there" is a sensitive capability lost.
	Readers []string
}

// Skip is one identity skipped under R9.
type Skip struct {
	Name  string
	ID    int64
	Group bool // a group, not an account

	// Reason says why. Like a report, it may end with " Fix: " and what
	// an operator does about it.
	Reason string
}

// Resolve works out the plan. It has no side effects.
func Resolve(in Input) Plan {
	p := Plan{
		Now:       max(in.Wall, in.Floor),
		Keys:      map[string]state.KeysFile{},
		Sudo:      map[string]state.SudoRule{},
		Grants:    map[string]Grant{},
		Contested: map[uint32]bool{},
		SubIDs:    map[string]state.SubIDRecord{},
	}
	p.ClockFault = in.Wall < in.Floor-ClockFault
	p.Reports = append(p.Reports, in.Facts.Sudo...)
	p.Reports = append(p.Reports, in.Facts.Reports...)
	for _, u := range in.Facts.Users {
		p.Contested[u.UID] = true
	}
	if in.Checkpoint == nil {
		p.Mode = Idle
		return p
	}
	cp := in.Checkpoint
	ttl := cp.TTL
	if in.LocalTTL.Login > 0 && in.LocalTTL.Login < ttl.Login {
		ttl.Login = in.LocalTTL.Login
	}
	if in.LocalTTL.Privileged > 0 && in.LocalTTL.Privileged < ttl.Privileged {
		ttl.Privileged = in.LocalTTL.Privileged
	}
	p.LoginDeadline = cp.IssuedAt + ttl.Login
	p.PrivilegedDeadline = cp.IssuedAt + ttl.Privileged
	p.Stale = p.Now >= p.LoginDeadline
	p.TakeAway = p.Stale || p.ClockFault

	// R5: "A host looks for the entry in hosts whose host_key is its own."
	host, listed := cp.Snapshot.HostByKey(in.HostKey)
	if !listed {
		if in.Kind == "" {
			p.Mode = Idle
			p.Reason = "this host is not in the signed host list. Fix: an admin accepts it with bunkhouse machine accept"
			return p
		}
		return withdrawAll(p, in, "this host is no longer in the signed host list")
	}
	kind, err := hostKind(cp.Snapshot, host)
	if err != nil {
		p.Mode = Refuse
		p.Reason = err.Error()
		return p
	}
	p.Kind = kind
	// R5: the host's kind is the one it was enrolled with, or else the
	// one it was first managed under.
	own := in.Kind
	if own == "" {
		own = in.EnrolledKind
	}
	switch {
	case own != "" && own != kind:
		// R5: "A snapshot that lists the host under the other kind makes
		// it withdraw everything in the same way and report it. It never
		// operates under the other kind."
		return withdrawAll(p, in, fmt.Sprintf("the snapshot lists this %s host as %s", own, kind))
	}
	p.Mode = Serve
	serve(&p, in, host, kind)
	if p.Mode == Serve {
		// After the accounts: secrets and homes follow who is served.
		resolveSecrets(&p, in)
		resolveHomes(&p, in)
		resolveFolders(&p, in)
		resolveNFS(&p, in)
		resolveLimits(&p, in)
	}
	if p.Kind == verify.Protected && p.Mode == Serve && in.Facts.TailscaleSSH != "" {
		// C3, condition 8: every admin account is locked (adminAccounts).
		p.Reports = append(p.Reports, "no admin account is active on this host while Tailscale SSH may be on (C3, condition 8): "+
			in.Facts.TailscaleSSH+". Fix: run tailscale set --ssh=false as root on this host")
	}
	if in.Facts.SSHFault != "" {
		// C3, condition 7: while sshd does not hold managed names to the
		// key lookup, the host publishes no keys. Nothing else changes, and
		// nothing is torn down.
		p.Keys = map[string]state.KeysFile{}
		p.Reports = append(p.Reports, "no keys are published on this host until sshd holds managed names to the key lookup (C3, condition 7): "+in.Facts.SSHFault)
	}
	uids, gids := localSubIDs(in.Facts, in.InPlace)
	for _, r := range slices.Concat(uids, gids) {
		if r.First <= SubIDPoolLast && r.Last >= SubIDPoolFirst {
			// C3, condition 1: "A block of the sub-ID pool that a local
			// range overlaps is not served." The blocks it overlaps are
			// withheld in subIDs; the range itself is reported here.
			p.Reports = append(p.Reports, fmt.Sprintf("the local sub-ID range of %s, %d-%d, overlaps the sub-ID pool, and no block it overlaps is served (C3, condition 1). Fix: move that range out of %d-%d",
				r.Owner, r.First, r.Last, SubIDPoolFirst, SubIDPoolLast))
		}
	}
	return p
}

// localSubIDs returns the local ranges of /etc/subuid and /etc/subgid: every
// range of the files but the lines the agent wrote, which the in-place record
// names by account and start. C3, condition 1 is about local ranges.
func localSubIDs(f Facts, had state.InPlace) (uids, gids []IDRange) {
	local := func(list []IDRange) []IDRange {
		var out []IDRange
		for _, r := range list {
			if rec, ok := had.SubIDs[r.Owner]; ok && uint64(rec.Start) == r.First && r.Last == r.First+SubIDBlock-1 {
				continue
			}
			out = append(out, r)
		}
		return out
	}
	return local(f.SubUIDs), local(f.SubGIDs)
}

// hostKind returns the one kind of the host's tags. "hosts[].tags: 1 to 16
// tag names, sorted. Each is in tags, and all have the same kind." The
// snapshot verifier checks this; it is checked again here because a host
// must never operate under two kinds.
func hostKind(s *verify.Snapshot, h verify.Host) (verify.Kind, error) {
	var kind verify.Kind
	for _, name := range h.Tags {
		t, ok := s.Tag(name)
		if !ok {
			return "", fmt.Errorf("the host's tag %s is not a tag of the snapshot", name)
		}
		if kind != "" && t.Kind != kind {
			return "", fmt.Errorf("the host's tags are of more than one kind")
		}
		kind = t.Kind
	}
	if kind != verify.Protected && kind != verify.Delegated {
		return "", fmt.Errorf("the host's tags are of no known kind")
	}
	return kind, nil
}

// facts indexes the host's facts for the clash rule. "Wherever a name is
// still compared, case is ignored."
type facts struct {
	userNames  map[string]bool
	userIDs    map[uint32]bool
	groupNames map[string]bool
	groupIDs   map[uint32]bool
	members    map[string]bool // every name a local group lists, other than the agent's own
	shells     map[string]bool
	sshLocal   map[string]bool

	// C3, conditions 1 and 3: the local sub-ID ranges, the accounts sudo
	// answers wrongly for, and the groups the host's sudo rules name.
	subUIDs, subGIDs []IDRange
	sudoDenied       map[string]bool
	sudoersGroups    map[string]bool
}

// index indexes f. A member that the in-place record holds as one the agent
// wrote in that group, under the GID it had, is the agent's own and is left
// out of members. C3, condition 5: "No local group lists as a member a name
// that a managed account uses, normal or admin, other than the memberships
// the agent wrote." A record entered and not marked done counts ("After a
// crash, an item that is entered and not marked done counts as the agent's
// own for the clash rule"), and so does one being withdrawn, which the agent
// wrote and has not yet removed.
func index(f Facts, had state.InPlace) facts {
	x := facts{
		userNames: map[string]bool{}, userIDs: map[uint32]bool{},
		groupNames: map[string]bool{}, groupIDs: map[uint32]bool{},
		members: map[string]bool{}, shells: map[string]bool{}, sshLocal: map[string]bool{},
		sudoDenied: map[string]bool{}, sudoersGroups: map[string]bool{},
	}
	x.subUIDs, x.subGIDs = localSubIDs(f, had)
	for _, n := range f.SudoDenied {
		x.sudoDenied[strings.ToLower(n)] = true
	}
	for _, g := range f.SudoersGroups {
		x.sudoersGroups[strings.ToLower(g)] = true
	}
	for _, n := range f.SSHLocal {
		x.sshLocal[strings.ToLower(n)] = true
	}
	for _, u := range f.Users {
		x.userNames[strings.ToLower(u.Name)] = true
		x.userIDs[u.UID] = true
	}
	for _, g := range f.Groups {
		x.groupNames[strings.ToLower(g.Name)] = true
		x.groupIDs[g.GID] = true
		rec, recorded := had.LocalGroups[g.Name]
		for _, m := range g.Members {
			if recorded && rec.GID == g.GID {
				if _, own := rec.Members[m]; own {
					continue
				}
			}
			x.members[strings.ToLower(m)] = true
		}
	}
	for _, s := range f.Shells {
		x.shells[s] = true
	}
	return x
}

// accountClash says why an account with name and uid clashes with the host,
// or "". R9: "A managed account or group clashes when a local account or
// group, from the host's files or any other NSS source, has its name or its
// ID. It also clashes when a local group already lists the managed account's
// name as a member, other than a membership the agent wrote." The account's
// private group, which has its name and its UID as GID, is checked as a
// group. Each reason ends with what an operator does about it, after
// "Fix:", which bunkhouse status shows apart.
func (x facts) accountClash(name string, uid uint32) string {
	lower := strings.ToLower(name)
	switch {
	case x.userNames[lower]:
		return fmt.Sprintf("a local account has the name. Fix: remove or rename that local account (getent passwd %s shows it)", name)
	case x.userIDs[uid]:
		return fmt.Sprintf("a local account has the UID. Fix: remove that local account, or move its UID out of 10000-59999 (getent passwd %d shows it)", uid)
	case x.groupNames[lower]:
		return fmt.Sprintf("a local group has the name of its private group. Fix: remove or rename that local group (getent group %s shows it)", name)
	case x.groupIDs[uid]:
		return fmt.Sprintf("a local group has the GID of its private group. Fix: remove that local group, or move its GID out of 10000-59999 (getent group %d shows it)", uid)
	case x.members[lower]:
		return fmt.Sprintf("a local group lists the name as a member. Fix: take %s out of the local groups that list it, in /etc/group and /etc/gshadow", name)
	case x.sshLocal[lower]:
		return "the sshd drop-in lists the name as a local account. Fix: the agent could not rewrite the drop-in from the host's local accounts; sudo journalctl -u bunkhoused says why"
	}
	if why := x.unsafeGroup(name, uid); why != "" {
		return "its private group: " + why
	}
	switch r, ok := covering(x.subUIDs, uint64(uid)); {
	case x.sudoDenied[lower]:
		return "sudo on this host grants it something the agent did not write (C3, condition 3). Fix: remove that rule from the host's sudo rules; the account is served again once sudo answers as the agent wrote (restart bunkhoused if the rules come from a directory service)"
	case ok:
		return fmt.Sprintf("the sub-ID range of %s in /etc/subuid, %d-%d, covers its UID (C3, condition 1). Fix: move that range out of 10000-59999", r.Owner, r.First, r.Last)
	}
	return ""
}

// unsafeGroup says why a managed group with name and gid must not be served
// on this host, or "". C3, condition 1: a local sub-ID range in /etc/subgid
// that covers the GID lets its owner act as the group. Condition 3: a sudo
// rule of the host's own that names the group empowers its members.
func (x facts) unsafeGroup(name string, gid uint32) string {
	if x.sudoersGroups[strings.ToLower(name)] || x.sudoersGroups["#"+strconv.FormatUint(uint64(gid), 10)] {
		return fmt.Sprintf("the host's sudo rules name the group %s (C3, condition 3). Fix: remove that rule from the host's sudo rules", name)
	}
	if r, ok := covering(x.subGIDs, uint64(gid)); ok {
		return fmt.Sprintf("the sub-ID range of %s in /etc/subgid, %d-%d, covers the GID %d (C3, condition 1). Fix: move that range out of 10000-59999", r.Owner, r.First, r.Last, gid)
	}
	return ""
}

// taken reports whether a local account or group has the name or the ID of
// a bound identity: C3, "A local account that collides". Such an identity
// is not served at all, not even as a locked entry.
func (x facts) taken(name string, uid uint32) bool {
	lower := strings.ToLower(name)
	return x.userNames[lower] || x.userIDs[uid] || x.groupNames[lower] || x.groupIDs[uid]
}

// bindings indexes the bindings of one kind, "account" or "group", for R9's
// contradiction rule.
type bindings struct {
	kind   string
	byName map[string]int64
	byID   map[int64]string
}

func indexBindings(list []state.Binding, kind string) bindings {
	b := bindings{kind: kind, byName: map[string]int64{}, byID: map[int64]string{}}
	for _, e := range list {
		b.byName[e.Name] = e.ID
		b.byID[e.ID] = e.Name
	}
	return b
}

// contradicts says why name and id contradict the bindings, or "". R9: "An
// entry contradicts the table when a recorded name has another ID, a
// recorded ID has another name". The fix is to clear the binding that is in
// the way (C5, "Clearing a binding"), when the bundle is right.
func (b bindings) contradicts(name string, id int64) string {
	if bound, ok := b.byName[name]; ok && bound != id {
		return fmt.Sprintf("the host has bound the name to %d. Fix: %s", bound, clearBinding(fmt.Sprintf("%d is right for %s", id, name), b.kind, name))
	}
	if bound, ok := b.byID[id]; ok && bound != name {
		return fmt.Sprintf("the host has bound the ID to %s. Fix: %s", bound, clearBinding(fmt.Sprintf("%d now belongs to %s", id, name), b.kind, bound))
	}
	return ""
}

// clearBinding is how an operator clears a binding, when what holds.
func clearBinding(when, kind, key string) string {
	return fmt.Sprintf("if %s, clear the old binding as root: systemctl stop bunkhoused; bunkhoused clear-binding %s %s; systemctl start bunkhoused", when, kind, key)
}

// serve fills p for a host that the snapshot lists, under kind. R15: "For
// each of the host's signed tags, the host takes the outer tags entry of the
// same name. If there is none it uses an empty one: no logins, no sudo, no
// local groups." "What the tags grant adds up. Restrictions combine the
// strict way: the host is admin-only if any tag is." "A normal account gets
// keys, sudo, local groups, sub-IDs, a home, the session hook and secret
// links on a host only if it is in login of one of the host's tags."
func serve(p *Plan, in Input, host verify.Host, kind verify.Kind) {
	x := index(in.Facts, in.InPlace)
	if x.groupNames[PeopleGroup] || x.groupIDs[PeopleGID] {
		// C3, "A local account that collides": the agent "stops serving
		// the managed entry, so no second entry with that name or ID
		// resolves; withdraws its grants". Every account the host serves
		// is in bunkhouse-people (C1), and the key lookup trusts that
		// group (R13), so no account can be served: everything is
		// withdrawn, as R9 has it for a skip, and the accounts that had a
		// login are torn down (FactTeardowns). No UID is contested.
		p.Mode = WithdrawAll
		p.Reason = fmt.Sprintf("a local group has the name or the GID of %s, so this host serves no managed account until an operator removes it. "+
			"Fix: remove or rename that local group, or move its GID (getent group %s and getent group %d show it)", PeopleGroup, PeopleGroup, PeopleGID)
		return
	}
	if why := x.unsafeGroup(PeopleGroup, PeopleGID); why != "" {
		// Every account is in bunkhouse-people, so a rule or a range that
		// reaches it reaches every account: none is served.
		p.Mode = WithdrawAll
		why, fix, _ := strings.Cut(why, " Fix: ")
		p.Reason = why + " This host serves no managed account until then. Fix: " + fix
		return
	}
	r := &resolver{
		p: p, in: in, x: x, host: host, kind: kind,
		accounts: indexBindings(in.Bindings.Accounts, "account"),
		subIDs:   indexSubIDs(in.Bindings.SubIDs),
		served:   map[string]state.Account{},
		skipped:  map[string]bool{},
		local:    map[string]map[string]bool{},
	}
	for _, name := range host.Tags {
		// hostKind has found every tag in the snapshot.
		t, _ := in.Checkpoint.Snapshot.Tag(name)
		r.signed = append(r.signed, t)
		if kind == verify.Protected && t.AdminOnly {
			p.AdminOnly = true
		}
	}
	r.addons()
	// R6: "An admin-only host serves no normal account, active or locked.
	// Nothing from the outer payload's accounts, groups or tags reaches its
	// account tables."
	if !p.AdminOnly {
		r.normalAccounts()
	}
	if kind == verify.Protected {
		r.adminAccounts()
	}
	r.lockedFromBindings()
	if !p.AdminOnly {
		r.normalKeysAndSudo()
	}
	var managed []state.Group
	if !p.AdminOnly {
		managed = r.managedGroups()
	}
	localGroups := r.localGroups()

	for name, g := range p.Grants {
		if g.Login {
			p.Bind.AddAccount(name, int64(g.UID))
		}
	}
	p.Table = buildTable(r.order, r.served, managed)
	if p.TakeAway {
		p.Table = restrict(p.Table, in.InPlace.Table)
	}
	r.localGroupWindows(localGroups)
}

// Addons are the add-ons this agent has. This version has none.
var Addons []string

// addons reports each add-on that a tag of the host switches on and this
// agent does not have. C3, Add-ons: "A host skips an add-on it does not
// have, and reports it." On a protected tag the add-ons are the snapshot's;
// on a delegated one, the outer payload's.
func (r *resolver) addons() {
	var on []string
	for i, name := range r.host.Tags {
		if r.kind == verify.Protected {
			on = append(on, r.signed[i].Addons...)
		} else if t, ok := outerTag(r.in.Checkpoint.Payload, name); ok && t.Delegated != nil {
			on = append(on, t.Delegated.Addons...)
		}
	}
	slices.Sort(on)
	for _, a := range slices.Compact(on) {
		if !slices.Contains(Addons, a) {
			r.p.Reports = append(r.p.Reports, fmt.Sprintf("the add-on %s is switched on for this host and is not on it: it is skipped", a))
		}
	}
}

// resolver is one resolution of a host the snapshot lists.
type resolver struct {
	p    *Plan
	in   Input
	x    facts
	host verify.Host
	kind verify.Kind

	// signed holds the snapshot's entry of each of the host's tags, in the
	// order of host.Tags.
	signed []verify.Tag

	accounts bindings
	subIDs   subIDBindings
	served   map[string]state.Account
	order    []string

	// skipped holds the names of the normal accounts skipped under R9.
	skipped map[string]bool

	// local holds, by local group name, the accounts that the tags put in
	// it, before the checks of R3.
	local map[string]map[string]bool
}

func (r *resolver) add(a state.Account) {
	r.served[a.Name] = a
	r.order = append(r.order, a.Name)
}

func (r *resolver) skip(name string, id int64, why string) {
	r.p.Skipped = append(r.p.Skipped, Skip{Name: name, ID: id, Reason: why})
}

// outerTag returns the outer payload's entry for the tag name.
func outerTag(p *outer.Payload, name string) (outer.Tag, bool) {
	i, found := slices.BinarySearchFunc(p.Tags, name, func(t outer.Tag, n string) int { return strings.Compare(t.Name, n) })
	if !found {
		return outer.Tag{}, false
	}
	return p.Tags[i], true
}

// adminIdentity reports whether a name or a UID is one that only the
// snapshot gives. R2: "A name ending in -admin and an ID in 25000-39999 come
// only from the snapshot."
func adminIdentity(name string, uid int64) bool {
	return strings.HasSuffix(name, names.AdminSuffix) || uid >= signing.MinAdminUID && uid <= signing.MaxAdminUID
}

// normalAccounts serves the normal accounts of the outer payload that may log
// in here, and those the host has bound, which it serves as locked entries.
func (r *resolver) normalAccounts() {
	cp := r.in.Checkpoint
	login := map[string]bool{}
	sudo := map[string]bool{}
	for i, name := range r.host.Tags {
		t, found := outerTag(cp.Payload, name)
		if !found {
			continue
		}
		for _, u := range t.Login {
			login[u] = true
		}
		// R3: "The agent never writes a sudo rule for a normal account"
		// on a protected host. Step 10 rejects a protected tag with sudo;
		// only a delegated tag's is read.
		if r.kind == verify.Delegated && t.Delegated != nil {
			for _, u := range t.Delegated.Sudo {
				sudo[u] = true
			}
		}
		for _, lg := range t.LocalGroups {
			// R3: an account gets a local group on a protected host only
			// if "a tag of the host lists the account for that group in
			// the outer payload, and the same tag lists the group in its
			// signed allowed_local_groups". Step 10 rejects a bundle that
			// breaks this; it is checked again here, per tag.
			if r.kind == verify.Protected && !slices.Contains(r.signed[i].AllowedLocalGroups, lg.Group) {
				r.p.Reports = append(r.p.Reports, fmt.Sprintf("tag %s lists local group %s, which its allowed_local_groups does not have", t.Name, lg.Group))
				continue
			}
			if r.local[lg.Group] == nil {
				r.local[lg.Group] = map[string]bool{}
			}
			for _, m := range lg.Members {
				r.local[lg.Group][m] = true
			}
		}
	}

	for _, a := range cp.Payload.Accounts {
		if adminIdentity(a.Username, a.UID) {
			// Step 5 rejects such a bundle; it is checked again here.
			r.p.Reports = append(r.p.Reports, fmt.Sprintf("%s (%d): the outer payload gives a name or UID of an admin account, which only the snapshot gives", a.Username, a.UID))
			continue
		}
		uid := uint32(a.UID)
		_, bound := r.accounts.byName[a.Username]
		active := a.Status == outer.Active && login[a.Username]
		if !active && !bound {
			continue
		}
		why := r.accounts.contradicts(a.Username, a.UID)
		if why == "" && a.SubIDStart != 0 {
			why = r.subIDs.contradicts(a.UID, a.SubIDStart)
		}
		if why != "" {
			r.skip(a.Username, a.UID, why)
			r.skipped[a.Username] = true
			continue
		}
		if why := r.x.accountClash(a.Username, uid); why != "" {
			r.skip(a.Username, a.UID, why)
			r.skipped[a.Username] = true
			continue
		}
		if !bound && !r.in.Commit {
			r.p.Reports = append(r.p.Reports, fmt.Sprintf("%s (%d): no commit has bound it, so it is served from the next commit", a.Username, a.UID))
			continue
		}
		entry := state.Account{Name: a.Username, UID: uid, GID: uid, Gecos: a.Gecos, Home: HomeDir + a.Username}
		if active {
			entry.Shell = DefaultShell
			if r.x.shells[a.Shell] {
				entry.Shell = a.Shell
			}
			r.p.Grants[a.Username] = Grant{UID: uid, Login: true, Sudo: sudo[a.Username]}
		} else {
			entry.Shell = LockedShell
			entry.Locked = true
			r.p.Grants[a.Username] = Grant{UID: uid}
		}
		r.add(entry)
	}
}

// normalKeysAndSudo gives the normal accounts that may log in their keys and
// sudo, inside their windows.
func (r *resolver) normalKeysAndSudo() {
	p := r.p
	for _, a := range r.in.Checkpoint.Payload.Accounts {
		g, ok := p.Grants[a.Username]
		if !ok || !g.Login || g.Admin {
			continue
		}
		if len(a.Keys) > 0 && !p.TakeAway {
			p.Keys[a.Username] = state.KeysFile{UID: g.UID, Deadline: p.LoginDeadline, Keys: slices.Clone(a.Keys)}
			entry := r.served[a.Username]
			entry.Login = true
			r.served[a.Username] = entry
		}
		// C3, Take-away mode: "A grant with the privileged window is not
		// made once now has reached issued_at + ttl.privileged."
		if g.Sudo && !p.TakeAway && p.Now < p.PrivilegedDeadline {
			p.Sudo[a.Username] = state.SudoRule{UID: g.UID, Deadline: p.PrivilegedDeadline}
		}
		if a.SubIDStart != 0 {
			r.subIDBlock(a.Username, g.UID, a.SubIDStart)
		}
	}
}

// subIDBlock plans the sub-ID block that starts at start for the account
// name with uid, which may log in here. C1: "Every person gets one. A
// service account gets one only when asked for at allocation." C3, condition
// 1: "A block of the sub-ID pool that a local range overlaps is not served."
// A block no commit has bound waits for the next commit, as an account does.
// Take-away mode adds no block the host did not have in place.
func (r *resolver) subIDBlock(name string, uid uint32, start int64) {
	p := r.p
	last := start + SubIDBlock - 1
	if start < SubIDPoolFirst || last > SubIDPoolLast || (start-SubIDPoolFirst)%SubIDBlock != 0 {
		// R9: a block outside its range rejects the bundle, which step 5
		// does; it is checked again here.
		p.Reports = append(p.Reports, fmt.Sprintf("%s: %d is not the start of a block of the sub-ID pool, so it gets no sub-IDs", name, start))
		return
	}
	for _, list := range []struct {
		file   string
		ranges []IDRange
	}{{"/etc/subuid", r.x.subUIDs}, {"/etc/subgid", r.x.subGIDs}} {
		for _, l := range list.ranges {
			if l.First <= uint64(last) && l.Last >= uint64(start) {
				p.Reports = append(p.Reports, fmt.Sprintf("%s: its sub-ID block %d-%d is not served: the local range of %s in %s, %d-%d, overlaps it (C3, condition 1). Fix: move that range out of %d-%d",
					name, start, last, l.Owner, list.file, l.First, l.Last, SubIDPoolFirst, SubIDPoolLast))
				return
			}
		}
	}
	if _, bound := r.subIDs.byUID[int64(uid)]; !bound && !r.in.Commit {
		p.Reports = append(p.Reports, fmt.Sprintf("%s: no commit has bound its sub-ID block, so it is served from the next commit", name))
		return
	}
	p.Bind.AddSubID(int64(uid), start)
	if p.TakeAway {
		had, ok := r.in.InPlace.SubIDs[name]
		if !ok || had.Status != state.Done || had.UID != uid || had.Start != start {
			return
		}
	}
	p.SubIDs[name] = state.SubIDRecord{UID: uid, Start: start}
}

// subIDBindings indexes the sub-ID bindings for R9's contradiction rule.
type subIDBindings struct {
	byUID, byStart map[int64]int64
}

func indexSubIDs(list []state.SubIDBinding) subIDBindings {
	b := subIDBindings{byUID: map[int64]int64{}, byStart: map[int64]int64{}}
	for _, e := range list {
		b.byUID[e.UID] = e.Start
		b.byStart[e.Start] = e.UID
	}
	return b
}

// contradicts says why uid and the block at start contradict the bindings,
// or "". R9: an entry contradicts the table when "a recorded UID has another
// block, or a recorded block has another UID".
func (b subIDBindings) contradicts(uid, start int64) string {
	if bound, ok := b.byUID[uid]; ok && bound != start {
		return fmt.Sprintf("the host has bound its UID to the sub-ID block at %d. Fix: %s", bound, clearBinding(fmt.Sprintf("the block at %d is right for it", start), "subid", strconv.FormatInt(uid, 10)))
	}
	if bound, ok := b.byStart[start]; ok && bound != uid {
		return fmt.Sprintf("the host has bound the sub-ID block at %d to UID %d. Fix: %s", start, bound, clearBinding(fmt.Sprintf("the block now belongs to UID %d", uid), "subid", strconv.FormatInt(bound, 10)))
	}
	return ""
}

// managedGroups returns the managed groups: those with a member who may log
// in here, and those the host has bound. An admin account is never a member
// (C2, Identity: "Other groups: bunkhouse-people only").
func (r *resolver) managedGroups() []state.Group {
	p, x := r.p, r.x
	groups := indexBindings(r.in.Bindings.Groups, "group")
	var managed []state.Group
	for _, g := range r.in.Checkpoint.Payload.Groups {
		var members []string
		for _, m := range g.Members {
			if gr := p.Grants[m]; gr.Login && !gr.Admin {
				members = append(members, m)
			}
		}
		_, bound := groups.byName[g.Name]
		if len(members) == 0 && !bound {
			continue
		}
		if why := groups.contradicts(g.Name, g.GID); why != "" {
			p.Skipped = append(p.Skipped, Skip{Name: g.Name, ID: g.GID, Group: true, Reason: why})
			continue
		}
		lower := strings.ToLower(g.Name)
		if x.groupNames[lower] || x.groupIDs[uint32(g.GID)] {
			p.Skipped = append(p.Skipped, Skip{Name: g.Name, ID: g.GID, Group: true, Reason: fmt.Sprintf(
				"a local group has the name or the GID. Fix: remove or rename that local group, or move its GID out of 10000-59999 (getent group %s and getent group %d show it)", g.Name, g.GID)})
			continue
		}
		if _, clash := r.served[g.Name]; clash {
			p.Skipped = append(p.Skipped, Skip{Name: g.Name, ID: g.GID, Group: true, Reason: "an account the host serves has the name. Fix: give the group another name in the policy"})
			continue
		}
		if why := x.unsafeGroup(g.Name, uint32(g.GID)); why != "" {
			p.Skipped = append(p.Skipped, Skip{Name: g.Name, ID: g.GID, Group: true, Reason: why})
			continue
		}
		if !bound && !r.in.Commit {
			p.Reports = append(p.Reports, fmt.Sprintf("group %s (%d): no commit has bound it, so it is served from the next commit", g.Name, g.GID))
			continue
		}
		managed = append(managed, state.Group{Name: g.Name, GID: uint32(g.GID), Members: members})
		p.Bind.AddGroup(g.Name, g.GID)
	}
	return managed
}

// lockedFromBindings adds a locked entry for each bound account that is not
// served yet, unless its name or ID is taken locally. On an admin-only host
// only bound admin accounts get one (R6: "serves no normal account, active
// or locked").
func (r *resolver) lockedFromBindings() {
	list := r.in.Bindings.Accounts
	if r.p.AdminOnly {
		list = slices.DeleteFunc(slices.Clone(list), func(b state.Binding) bool { return !adminIdentity(b.Name, b.ID) })
	}
	addLockedFromBindings(r.p, list, r.x, r.served, r.add)
}

// addLockedFromBindings adds a locked entry for each bound account that is
// not served yet, unless its name or ID is taken locally. R9, what a skip
// means: "The identity the host has a binding for keeps its locked entry and
// is torn down. The exception is an identity whose name or ID a local
// account has taken". A bound admin account keeps the home and display name
// of an admin account.
func addLockedFromBindings(p *Plan, list []state.Binding, x facts, served map[string]state.Account, add func(state.Account)) {
	for _, b := range list {
		if _, ok := served[b.Name]; ok {
			continue
		}
		uid := uint32(b.ID)
		if x.taken(b.Name, uid) {
			p.Reports = append(p.Reports, fmt.Sprintf("%s (%d): a local account or group has taken the name or the ID; the host no longer serves it. Fix: remove that local account or group (getent passwd or getent group, with the name or the ID, shows it)", b.Name, b.ID))
			continue
		}
		a := state.Account{Name: b.Name, UID: uid, GID: uid, Gecos: b.Name, Home: HomeDir + b.Name, Shell: LockedShell, Locked: true}
		admin := adminIdentity(b.Name, b.ID)
		if admin {
			a.Gecos = AdminGecos + strings.TrimSuffix(b.Name, names.AdminSuffix)
			a.Home = AdminHomeDir + b.Name
		}
		add(a)
		p.Grants[b.Name] = Grant{UID: uid, Admin: admin}
	}
}

// buildTable makes the table: the accounts, a private group for each, the
// managed groups, and bunkhouse-people holding every account. C1: a locked
// entry has "no group beyond its private group and bunkhouse-people".
func buildTable(order []string, served map[string]state.Account, managed []state.Group) state.Table {
	var t state.Table
	people := state.Group{Name: PeopleGroup, GID: PeopleGID}
	for _, name := range order {
		a := served[name]
		t.Accounts = append(t.Accounts, a)
		t.Groups = append(t.Groups, state.Group{Name: a.Name, GID: a.UID})
		people.Members = append(people.Members, a.Name)
	}
	if len(t.Accounts) > 0 {
		t.Groups = append(t.Groups, people)
	}
	t.Groups = append(t.Groups, managed...)
	return Sorted(t)
}

// Sorted returns t with its accounts, groups and members sorted by name, as
// the table holds them.
func Sorted(t state.Table) state.Table {
	t.Accounts = slices.Clone(t.Accounts)
	slices.SortFunc(t.Accounts, func(a, b state.Account) int { return strings.Compare(a.Name, b.Name) })
	groups := make([]state.Group, len(t.Groups))
	for i, g := range t.Groups {
		g.Members = slices.Sorted(slices.Values(g.Members))
		groups[i] = g
	}
	slices.SortFunc(groups, func(a, b state.Group) int { return strings.Compare(a.Name, b.Name) })
	t.Groups = groups
	return t
}

// restrict is take-away mode for the table: "A reconcile adds nothing that
// the host does not already have in place: no account that it did not serve;
// no group membership, managed or local, that it had not written". An account
// stays only if the table marked done had it with the same UID; a managed
// group only if that table had it; a member only if it listed the member. An
// account that table had as a locked entry stays one, though the checkpoint
// makes it active: unlocking it would add a shell and memberships the host
// did not have in place. A private group and bunkhouse-people follow the
// accounts.
func restrict(want state.Table, had *state.Table) state.Table {
	var t state.Table
	kept := map[string]bool{}
	locked := map[string]bool{}
	for _, a := range want.Accounts {
		old, ok := had.Account(a.Name)
		if !ok || old.UID != a.UID {
			continue
		}
		if old.Locked {
			a.Shell, a.Locked, a.Login = LockedShell, true, false
			locked[a.Name] = true
		}
		t.Accounts = append(t.Accounts, a)
		kept[a.Name] = true
	}
	for _, g := range want.Groups {
		switch {
		case g.Name == PeopleGroup:
			g.Members = keep(g.Members, func(m string) bool { return kept[m] })
			if len(g.Members) == 0 {
				continue
			}
		case kept[g.Name]:
			// A private group of an account that stays.
		default:
			if _, isAccount := want.Account(g.Name); isAccount {
				continue
			}
			old, ok := had.Group(g.Name)
			if !ok || old.GID != g.GID {
				continue
			}
			g.Members = keep(g.Members, func(m string) bool { return kept[m] && !locked[m] && slices.Contains(old.Members, m) })
		}
		t.Groups = append(t.Groups, g)
	}
	return t
}

func keep(list []string, f func(string) bool) []string {
	var out []string
	for _, s := range list {
		if f(s) {
			out = append(out, s)
		}
	}
	return out
}

// withdrawAll is R5: every account the host has bound becomes a locked
// entry, and nothing is granted.
func withdrawAll(p Plan, in Input, reason string) Plan {
	p.Mode = WithdrawAll
	p.Reason = reason
	x := index(in.Facts, in.InPlace)
	served := map[string]state.Account{}
	var order []string
	addLockedFromBindings(&p, in.Bindings.Accounts, x, served, func(a state.Account) {
		served[a.Name] = a
		order = append(order, a.Name)
	})
	p.Table = buildTable(order, served, nil)
	return p
}

// The teardown events of R14, by their numbers there.
const (
	// EventNormalLogin: "A normal account becomes removed, is no longer
	// in the bundle, is skipped (R9), or loses its login on the host."
	EventNormalLogin = 1

	// EventSensitive: "A normal account loses, by policy, a sensitive
	// capability on the host: sudo, a local group, or membership of the
	// reader group of a secret delivered there."
	EventSensitive = 2

	// EventAdminInactive: "An admin account stops being active on the
	// host".
	EventAdminInactive = 3

	// EventAdminKey: "A key is removed from an active admin account's
	// keys."
	EventAdminKey = 4

	// EventWithdrawAll: "The host leaves the signed host list, or is
	// listed under the other kind (every account)."
	EventWithdrawAll = 5

	// EventAdminOnly: "The host becomes admin-only (every normal
	// account)."
	EventAdminOnly = 6
)

// Teardowns returns the teardown events (R14) that a change from the old
// plan to the new one creates, for the accounts the old one served, each
// with its event number. Lapses are not events: Grant does not depend on the
// windows.
func Teardowns(old, new Plan, now int64) []state.Teardown {
	var out []state.Teardown
	for _, name := range slices.Sorted(maps.Keys(old.Grants)) {
		was := old.Grants[name]
		is, still := new.Grants[name]
		reason, event := "", 0
		switch {
		case new.Mode == WithdrawAll && old.Mode != WithdrawAll:
			why, _, _ := strings.Cut(new.Reason, " Fix: ")
			reason, event = "the host withdraws everything: "+why, EventWithdrawAll
		case new.Mode == WithdrawAll:
			continue
		case !was.Admin && new.AdminOnly && !old.AdminOnly:
			// R6: "When a host that served normal accounts becomes
			// admin-only, that is a teardown event for every one of
			// them", locked entries included.
			reason, event = "the host became admin-only", EventAdminOnly
		case !was.Login:
			continue
		case was.Admin && (!still || is.UID != was.UID || !is.Login):
			// "it is suspended, it is held, its last source ends (a
			// ticket expires or is revoked, a standing entry is
			// removed), it leaves the snapshot".
			reason, event = "it is no longer active on this host", EventAdminInactive
		case !still || is.UID != was.UID || !is.Login:
			reason, event = "it no longer has a login on this host", EventNormalLogin
		case was.Admin:
			gone := slices.DeleteFunc(slices.Clone(was.Keys), func(k string) bool { return slices.Contains(is.Keys, k) })
			if len(gone) == 0 {
				continue
			}
			reason, event = "a key was removed from it", EventAdminKey
		case was.Sudo && !is.Sudo:
			reason, event = "it lost sudo on this host", EventSensitive
		default:
			lost := slices.DeleteFunc(slices.Clone(was.LocalGroups), func(g string) bool { return slices.Contains(is.LocalGroups, g) })
			unread := slices.DeleteFunc(slices.Clone(was.Readers), func(s string) bool { return slices.Contains(is.Readers, s) })
			switch {
			case len(lost) > 0:
				reason, event = "it lost the local group "+strings.Join(lost, ", ")+" on this host", EventSensitive
			case len(unread) > 0:
				reason, event = "it no longer reads the secret "+strings.Join(unread, ", ")+" on this host", EventSensitive
			default:
				continue
			}
		}
		out = append(out, state.Teardown{Name: name, UID: was.UID, Reason: reason, Since: now, Event: event})
	}
	return out
}

// FactTeardowns returns the teardown events that time and the host's facts
// have created since the last completed reconcile: C3, "Order within a
// reconcile", step 3, "a ticket that expired, an admin account whose recorded
// sources have ended (R14), a clash that appeared".
//
//   - An account that the in-place table serves as active, and that the plan
//     no longer lets log in under the same UID, is torn down. Between two
//     commits the policy is the same, so only the facts or the time can have
//     caused that: a clash, or an admin account's last ticket that ended.
//   - An admin account whose recorded sources end at or before now is torn
//     down, even if a newer source has started since: R14, event 3, "If its
//     sources ended at any moment since the last completed reconcile, the
//     account is torn down before any newer source is honoured".
//
// Teardowns covers the events a commit creates.
func FactTeardowns(had *state.InPlace, p Plan) []state.Teardown {
	if p.Mode != Serve && p.Mode != WithdrawAll {
		return nil
	}
	var out []state.Teardown
	seen := map[string]bool{}
	owed := map[string]bool{}
	for _, t := range []*state.Table{had.Table, had.TableEntered} {
		if t == nil {
			continue
		}
		for _, a := range t.Accounts {
			if a.Locked || seen[a.Name] {
				continue
			}
			seen[a.Name] = true
			if g := p.Grants[a.Name]; g.Login && g.UID == a.UID {
				continue
			}
			event := EventNormalLogin
			if adminIdentity(a.Name, int64(a.UID)) {
				event = EventAdminInactive
			}
			out = append(out, state.Teardown{Name: a.Name, UID: a.UID, Reason: "it is no longer served as it was on this host", Since: p.Now, Event: event})
			owed[a.Name] = true
		}
	}
	for _, name := range slices.Sorted(maps.Keys(had.AdminSources)) {
		rec := had.AdminSources[name]
		if rec.End == 0 || rec.End > p.Now || owed[name] {
			continue
		}
		out = append(out, state.Teardown{Name: name, UID: rec.UID, Since: p.Now, Event: EventAdminInactive,
			Reason: fmt.Sprintf("its sources ended at %s", time.Unix(rec.End, 0).UTC().Format(time.RFC3339))})
	}
	return out
}
