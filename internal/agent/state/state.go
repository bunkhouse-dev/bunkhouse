// Package state is the host agent's durable memory: the records of C3, "What
// the host remembers" (docs/contracts/C3-host-behaviour.md), that a delegated
// host needs, stored as C5 (docs/contracts/C5-agent-state.md) says.
//
// # The directory
//
// Everything lives in one directory, mode 0700, owned by root. Enrollment
// makes it (Create); the agent refuses to run without state.json (Open).
// One store at a time writes it, holding a lock on the directory:
//
//   - state.json, mode 0600: one JSON object, the State type below. Its
//     member names are the json tags of the types in this package.
//   - bundle-<64 hex digits>.json, mode 0600: the checkpoint's bundle.json,
//     whole, named by the SHA-256 of its bytes. state.json names the one
//     that is the checkpoint, and any other is left over from a commit that
//     was interrupted or replaced, and is removed.
//
// A file is changed only by writing a new file in the directory whose name
// starts with a dot, flushing it, renaming it over the old one and flushing
// the directory. So each change of state.json is one atomic, durable step: a
// crash leaves the old state or the new one. A commit writes the bundle file
// first and then state.json, which names it, so the rename of state.json is
// the commit (C3, "At the commit": "in one atomic, durable step").
//
// # state.json
//
//	{
//	  "format": 1,
//	  "checkpoint": {                       // absent before the first commit
//	    "bundle": "bundle-<hex>.json",
//	    "org_id": "...", "head_version": 3, "head_hash": "sha256:...",
//	    "epoch": 1, "serial": 4812, "issued_at": 1797500100,
//	    "payload_hash": "sha256:...",
//	    "policy_serial": 18, "snapshot_hash": "sha256:...", "signed_at": 1797499800,
//	    "ttl": {"login": 604800, "privileged": 86400},  // the head's
//	    "snapshot": { ... },                // verify.Snapshot
//	    "tickets": [ ... ]                  // verify.Ticket, those kept at step 9
//	  },
//	  "time_floor": 1797500100,
//	  "bindings": {"accounts": [{"name": "sarah", "id": 10042}], "groups": [...],
//	               "subids": [{"uid": 10042, "start": 1881800704}]},
//	  "retired_bundle_keys": {"ids": ["build-2026-09"], "ed25519": ["<base64>"]},
//	  "holds": {"sarah-admin": 18},         // absent when there are none
//	  "revoked_approvals": ["apr-..."],     // sorted; absent when there are none
//	  "kind": "delegated",                  // absent until first managed
//	  "enrolled_kind": "protected",         // absent for a host enrolled without one
//	  "owed_teardowns": [{"name": "sarah", "uid": 10042, "reason": "...", "since": 1797500100, "event": 1}],
//	  "in_place": { ... },                  // InPlace
//	  "last_completed_reconcile": 1797500200,
//	  "last_completed_reconcile_payload": "sha256:...", // the checkpoint it reconciled
//	  "last_tick": {"started_ns": 1797500190123456789, "error": "..."},
//	  "refused": [{"what": "account sarah (10042)", "why": "...", "fix": "..."}]
//	}
//
// Every member added after format 1 was first written is optional, so a
// state.json written before it reads as empty records, and the format stays
// 1. Those are the kept tickets, the holds, the remembered revocations, the
// kind given at enrollment, the bundle of the last completed reconcile, the
// sub-ID bindings, what the last reconcile refused, and in the in-place record the local group memberships
// the agent wrote, when each active admin account's sources end, the secrets
// it delivered, the admin dotfiles it installed, the secrets it handed to
// services and the sub-ID blocks it wrote. In the
// checkpoint's snapshot, the members of each secret after its name are
// optional too: a checkpoint stored with names only is read again from its
// bundle (verify.Snapshot.Legacy).
package state

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"bunkhouse.io/internal/agent/verify"
)

// Format is the version of state.json this package reads and writes.
const Format = 1

// The names in the directory.
const (
	stateFile    = "state.json"
	bundlePrefix = "bundle-"
	bundleSuffix = ".json"
)

// State is the content of state.json.
type State struct {
	Format int `json:"format"`

	// Checkpoint is the newest bundle accepted, or nil before the first.
	Checkpoint *Checkpoint `json:"checkpoint,omitempty"`

	// TimeFloor is the highest issued_at accepted. "Never lowered."
	TimeFloor int64 `json:"time_floor"`

	// Bindings are added at every commit and "never [dropped] by a bundle,
	// an epoch change or a removal".
	Bindings Bindings `json:"bindings"`

	// RetiredKeys are the retired bundle keys. "Never" dropped.
	RetiredKeys RetiredKeys `json:"retired_bundle_keys"`

	// Holds are the holds on admin accounts, by account name: the number
	// of each. C3, What the host remembers: "Holds: an account and a
	// number", dropped "When the host commits a snapshot whose since for
	// the account is higher than the number."
	Holds map[string]int64 `json:"holds,omitempty"`

	// Revoked holds, sorted, every approval_id whose revocation the host
	// accepted. C3: dropped "When the host commits a bundle with a later
	// admins record, under which the ticket no longer verifies."
	Revoked []string `json:"revoked_approvals,omitempty"`

	// Kind is the kind the host was first managed under, or "" before
	// that. "Never" dropped.
	Kind verify.Kind `json:"kind,omitempty"`

	// EnrolledKind is the kind given at enrollment, recorded before the
	// first snapshot is committed, or "" for a host enrolled without one.
	// C2, Enrollment, step 4: "The host records the kind it is enrolled
	// as". Never dropped.
	EnrolledKind verify.Kind `json:"enrolled_kind,omitempty"`

	// Owed holds the teardowns that are not finished. One is dropped "only
	// when the teardown has finished".
	Owed []Teardown `json:"owed_teardowns,omitempty"`

	// InPlace is what the host has put in place.
	InPlace InPlace `json:"in_place"`

	// LastReconcile is the now of the last reconcile that completed (C3,
	// "Order within a reconcile", step 6), or 0.
	LastReconcile int64 `json:"last_completed_reconcile,omitempty"`

	// ReconciledPayload is the checkpoint's payload hash when that
	// reconcile completed: which bundle it put in place. Enrollment waits
	// for it to be the checkpoint's before it says the host serves.
	ReconciledPayload string `json:"last_completed_reconcile_payload,omitempty"`

	// LastTick is how the agent's last tick ended, for bunkhoused tick and
	// bunkhouse status. It is not one of C3's records.
	LastTick *Tick `json:"last_tick,omitempty"`

	// Refused is what the last reconcile refused or held back, for
	// bunkhouse status: why the host serves nothing, each identity skipped
	// (R9), each other report, each admin dotfile not written, and each
	// copy kept of an admin account's edit. Every reconcile replaces it,
	// so an entry goes once its cause has. It is not one of C3's records.
	Refused []Refusal `json:"refused,omitempty"`
}

// Refusal is one thing the agent refused or held back: what it is about,
// such as an account, a group or a file ("" when Why names it), why, and
// what an operator does about it ("" when nothing is to be done).
type Refusal struct {
	What string `json:"what,omitempty"`
	Why  string `json:"why"`
	Fix  string `json:"fix,omitempty"`
}

// Tick is one tick of the agent: a fetch, and a reconcile.
type Tick struct {
	// Started is when the tick started, by the host's wall clock, in
	// nanoseconds since 1970. A tick that started after bunkhoused tick
	// woke the agent is one the wake caused.
	Started int64 `json:"started_ns"`

	// Error is why the fetch, the commit or the reconcile failed, or "".
	Error string `json:"error,omitempty"`
}

// Checkpoint is what the host keeps of the newest bundle it accepted. C3: "the
// newest bundle accepted, whole, and what the host took from it: the pinned
// head, epoch, serial, issued_at, the payload's hash, policy_serial, the
// snapshot's hash and signed_at".
type Checkpoint struct {
	// Bundle names the file in the directory that holds the bundle.
	Bundle string `json:"bundle"`

	// The pinned head. C2, Pinning: "A host stores org_id and the hash and
	// version of the head it last accepted."
	OrgID       string `json:"org_id"`
	HeadVersion int64  `json:"head_version"`
	HeadHash    string `json:"head_hash"`

	Epoch       int64  `json:"epoch"`
	Serial      int64  `json:"serial"`
	IssuedAt    int64  `json:"issued_at"`
	PayloadHash string `json:"payload_hash"`

	PolicySerial int64  `json:"policy_serial"`
	SnapshotHash string `json:"snapshot_hash"`
	SignedAt     int64  `json:"signed_at"`

	// TTL is the head's ttl, from which the windows are worked out.
	TTL TTL `json:"ttl"`

	// Snapshot is what the host took from the snapshot.
	Snapshot verify.Snapshot `json:"snapshot"`

	// Tickets holds what the host took from the tickets of the bundle that
	// passed step 9. C2: "A host keeps no ticket apart from the bundle it
	// holds"; these are read from that bundle, so that a reconcile does not
	// verify them again, and are replaced with it.
	Tickets []verify.Ticket `json:"tickets,omitempty"`
}

// TTL holds the two lifetimes, in seconds.
type TTL struct {
	Login      int64 `json:"login"`
	Privileged int64 `json:"privileged"`
}

// Bindings is the table of R9: "account name and UID, group name and GID,
// UID and sub-ID block, for everything the host has committed to serve".
type Bindings struct {
	Accounts []Binding `json:"accounts,omitempty"`
	Groups   []Binding `json:"groups,omitempty"`

	// SubIDs binds a UID to the start of its sub-ID block. R9: an entry
	// contradicts the table when "a recorded UID has another block, or a
	// recorded block has another UID".
	SubIDs []SubIDBinding `json:"subids,omitempty"`
}

// SubIDBinding is one UID bound to the sub-ID block that starts at Start.
type SubIDBinding struct {
	UID   int64 `json:"uid"`
	Start int64 `json:"start"`
}

// AddSubID records a sub-ID binding unless it is there already, and keeps
// the list sorted by UID. A pair that contradicts an entry is the caller's
// to refuse; AddSubID does not check.
func (b *Bindings) AddSubID(uid, start int64) {
	for _, s := range b.SubIDs {
		if s.UID == uid && s.Start == start {
			return
		}
	}
	b.SubIDs = append(b.SubIDs, SubIDBinding{UID: uid, Start: start})
	slices.SortFunc(b.SubIDs, func(x, y SubIDBinding) int {
		if x.UID != y.UID {
			return int(x.UID - y.UID)
		}
		return int(x.Start - y.Start)
	})
}

// Binding is one name bound to one ID.
type Binding struct {
	Name string `json:"name"`
	ID   int64  `json:"id"`
}

// Add records name and id in list unless the pair is there already, and
// keeps the list sorted by name. A pair that contradicts an entry is the
// caller's to refuse; Add does not check.
func addBinding(list []Binding, name string, id int64) []Binding {
	for _, b := range list {
		if b.Name == name && b.ID == id {
			return list
		}
	}
	list = append(list, Binding{Name: name, ID: id})
	slices.SortFunc(list, func(a, b Binding) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return int(a.ID - b.ID)
	})
	return list
}

// AddAccount records an account binding.
func (b *Bindings) AddAccount(name string, uid int64) { b.Accounts = addBinding(b.Accounts, name, uid) }

// AddGroup records a group binding.
func (b *Bindings) AddGroup(name string, gid int64) { b.Groups = addBinding(b.Groups, name, gid) }

// Clear removes the bindings of one account name, one group name or one
// UID's sub-ID block, kind being "account", "group" or "subid", and returns
// each binding removed as "name=id" or "uid=start". C3, What the host
// remembers: bindings are dropped never by a bundle, and "An operator clears
// one" (C5, "Clearing a binding").
func (b *Bindings) Clear(kind, key string) ([]string, error) {
	var removed []string
	drop := func(list []Binding) []Binding {
		return slices.DeleteFunc(list, func(x Binding) bool {
			if x.Name != key {
				return false
			}
			removed = append(removed, fmt.Sprintf("%s=%d", x.Name, x.ID))
			return true
		})
	}
	switch kind {
	case "account":
		b.Accounts = drop(b.Accounts)
	case "group":
		b.Groups = drop(b.Groups)
	case "subid":
		uid, err := strconv.ParseInt(key, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("a sub-ID binding is cleared by its UID, and %q is not one", key)
		}
		b.SubIDs = slices.DeleteFunc(b.SubIDs, func(x SubIDBinding) bool {
			if x.UID != uid {
				return false
			}
			removed = append(removed, fmt.Sprintf("%d=%d", x.UID, x.Start))
			return true
		})
	default:
		return nil, fmt.Errorf("a binding is of an account, a group or a sub-ID block, and %q is none of them", kind)
	}
	return removed, nil
}

// RetiredKeys is the retired bundle keys, by id and by Ed25519 key in
// base64.
type RetiredKeys struct {
	IDs     []string `json:"ids,omitempty"`
	Ed25519 []string `json:"ed25519,omitempty"`
}

// Teardown is one owed teardown (R14): the account whose sessions and
// processes are to be ended, by UID, and why.
type Teardown struct {
	Name   string `json:"name"`
	UID    uint32 `json:"uid"`
	Reason string `json:"reason"`

	// Since is the now at which it was found.
	Since int64 `json:"since"`

	// Event is the number of the R14 teardown event that made it, 1 to 6,
	// or 0 when it is not known, as in a record written before the number
	// was kept. R6: a grant to an admin account waits while a teardown of
	// event 6, "The host becomes admin-only (every normal account)", is
	// owed.
	Event int `json:"event,omitempty"`
}

// AddOwed records t as owed unless a teardown of the same UID is owed
// already, which covers it: a teardown ends every session and process of the
// UID.
func (s *State) AddOwed(t Teardown) {
	for _, o := range s.Owed {
		if o.UID == t.UID {
			return
		}
	}
	s.Owed = append(s.Owed, t)
}

// Owes reports whether a teardown of uid is owed.
func (s *State) Owes(uid uint32) bool {
	return slices.ContainsFunc(s.Owed, func(t Teardown) bool { return t.UID == uid })
}

// DropOwed removes the owed teardown of uid, once it has finished.
func (s *State) DropOwed(uid uint32) {
	s.Owed = slices.DeleteFunc(s.Owed, func(t Teardown) bool { return t.UID == uid })
}

// Status is where an item of the in-place record stands. C3, "Order within a
// reconcile": "A grant: the item is entered in the in-place record, the thing
// is written, the item is marked done. A withdrawal: the item stops saying
// 'in place', the thing is removed, the item is cleared."
type Status string

// The statuses of an item.
const (
	// Entered: the item is about to be written. "After a crash, an item that
	// is entered and not marked done counts as the agent's own for the clash
	// rule (R9), and as not in place for take-away mode."
	Entered Status = "entered"

	// Done: the item is in place.
	Done Status = "done"

	// Withdrawing: the item no longer says "in place" and is about to be
	// removed. Until it is cleared the agent knows the thing may still be
	// there.
	Withdrawing Status = "withdrawing"
)

// InPlace is the record of what the host has put in place: the table, the
// keys files, the sudo rules, the homes it created, the local group
// memberships it wrote and when each active admin account's sources end. C3,
// What the host remembers: "which accounts the host serves, which keys are in
// its keys file, which group memberships it wrote, managed and local, ... and
// when each active admin account's sources end".
type InPlace struct {
	// Table is the content of the table last written and marked done.
	Table *Table `json:"table,omitempty"`

	// TableEntered is the content of a table that was entered and not yet
	// marked done, or nil.
	TableEntered *Table `json:"table_entered,omitempty"`

	// Keys holds a record for each keys file, by account name.
	Keys map[string]KeysFile `json:"keys,omitempty"`

	// Sudo holds a record for each sudo rule, by account name.
	Sudo map[string]SudoRule `json:"sudo,omitempty"`

	// Homes holds, by account name, the UID of each home the agent created.
	// A home is created once and never removed.
	Homes map[string]uint32 `json:"homes,omitempty"`

	// LocalGroups holds, by local group name, the memberships the agent
	// wrote in the host's group files. C3, condition 5: "No local group
	// lists as a member a name that a managed account uses ... other than
	// the memberships the agent wrote."
	LocalGroups map[string]LocalGroupRecord `json:"local_groups,omitempty"`

	// AdminSources holds, by admin account name, when the sources of each
	// active admin account end. C3, At the commit, item 4: "For each admin
	// account the host has recorded as active: if the recorded end of its
	// sources is at or before now, a teardown is added to the owed
	// teardowns. Then the record is rewritten from the new checkpoint."
	AdminSources map[string]AdminSource `json:"admin_sources,omitempty"`

	// Secrets holds, by secret name, each secret the agent delivered. C3,
	// What the host remembers: "which secrets it has delivered and to which
	// readers".
	Secrets map[string]SecretRecord `json:"secrets,omitempty"`

	// AdminDotfiles holds, by admin account name and then by path in its
	// home, each admin dotfile the agent installed. C3: "which admin
	// dotfiles it installed, with the mode and hash it wrote".
	AdminDotfiles map[string]map[string]InstalledFile `json:"admin_dotfiles,omitempty"`

	// Services holds, by secret name, the hand-off of each secret to the
	// systemd units its entry lists, and the restarts owed to units that
	// lost it. C3, "Services". A secret's record outlives the secret's own
	// while a restart is owed.
	Services map[string]ServiceRecord `json:"services,omitempty"`

	// SubIDs holds, by account name, the sub-ID block the agent wrote for
	// it in /etc/subuid and /etc/subgid. Only the lines these records name
	// are the agent's; every other line of those files is local.
	SubIDs map[string]SubIDRecord `json:"subids,omitempty"`

	// NFS is what the agent put in place for the NFS exports and mounts
	// of the host's tags: C3, "NFS exports and mounts".
	NFS *NFSRecord `json:"nfs,omitempty"`
}

// NFSRecord is what the agent put in place for NFS. Only what it records
// here is its own: it never stops, disables or closes what it did not
// start, enable or open.
type NFSRecord struct {
	// Exports are the exports the agent's exports file holds, sorted by
	// path, and ExportsStatus where that file stands.
	Exports       []NFSExportRecord `json:"exports,omitempty"`
	ExportsStatus Status            `json:"exports_status,omitempty"`

	// Server: the agent installed the NFS server, or enabled and started
	// it, so it stops and disables it when the last export goes.
	Server bool `json:"server,omitempty"`

	// FirewalldZone is the firewalld zone in which the agent opened the
	// nfs service, or "".
	FirewalldZone string `json:"firewalld_zone,omitempty"`

	// Mounts holds each mount's units, by the path it is mounted at.
	Mounts map[string]NFSMountRecord `json:"mounts,omitempty"`

	// HomesSEBool: the agent turned the SELinux boolean use_nfs_home_dirs
	// on for a homes mount, so it turns it off when the last one goes.
	HomesSEBool bool `json:"homes_sebool,omitempty"`

	// Problems are what the last reconcile found wrong with NFS on the
	// host, for bunkhouse status.
	Problems []string `json:"problems,omitempty"`
}

// NFSExportRecord is one export the agent wrote.
type NFSExportRecord struct {
	Name    string   `json:"name"`
	Path    string   `json:"path"`
	Network []string `json:"network"`
}

// NFSMountRecord is one mount's pair of units: Unit is the name of both
// without its suffix, and What the server and directory it mounts.
type NFSMountRecord struct {
	Unit   string `json:"unit"`
	What   string `json:"what"`
	Status Status `json:"status"` // entered, done, withdrawing
}

// Empty reports whether the record holds nothing the agent must undo.
func (r *NFSRecord) Empty() bool {
	return r == nil || (len(r.Exports) == 0 && r.ExportsStatus == "" && !r.Server && r.FirewalldZone == "" && len(r.Mounts) == 0 && !r.HomesSEBool)
}

// Moment is an instant of one boot: the kernel's boot ID and the monotonic
// clock in microseconds, the clock systemd stamps a unit's start with.
type Moment struct {
	Boot string `json:"boot"`
	USec uint64 `json:"usec"`
}

// Before reports whether m is set, of the same boot as t, and earlier.
func (m *Moment) Before(t Moment) bool {
	return m != nil && m.Boot == t.Boot && m.USec < t.USec
}

// ServiceRecord is the record of one secret's hand-off to its units. Value
// identifies the value last written (a keyed hash, never the value), and
// ValueAt is the moment after it was first written in its boot: a unit
// running since before then runs on an older value.
type ServiceRecord struct {
	Value   string                `json:"value,omitempty"`
	ValueAt *Moment               `json:"value_at,omitempty"`
	Units   map[string]UnitRecord `json:"units,omitempty"`
}

// UnitRecord is the record of one unit's drop-in for one secret.
//
// A hand-off: the item is entered, the drop-in written, systemd reloaded,
// and the item marked done with Handed, the moment after the reload. With
// restart: auto, RestartedFor is the moment the last restart was for, so
// that a unit is restarted once for each value; RestartFailed says why
// that restart failed.
//
// A withdrawal: the item says withdrawing, the drop-in is removed, systemd
// reloaded, and Owed is set to the moment after the reload: a restart is
// owed to the unit if it is running since before then. Tried is set once
// the restart was tried, and RestartFailed says why it failed. The item is
// cleared once the unit no longer runs since before Owed.
type UnitRecord struct {
	Status        Status  `json:"status"` // entered, done, withdrawing
	Handed        *Moment `json:"handed,omitempty"`
	RestartedFor  *Moment `json:"restarted_for,omitempty"`
	Owed          *Moment `json:"owed,omitempty"`
	Tried         bool    `json:"tried,omitempty"`
	RestartFailed string  `json:"restart_failed,omitempty"`
}

// SubIDRecord is the record of one account's sub-ID block: the account's
// UID, the first ID of the block, and the status of its lines in both
// files. A block is always 65,536 IDs (C1, "Names and IDs").
type SubIDRecord struct {
	UID    uint32 `json:"uid"`
	Start  int64  `json:"start"`
	Status Status `json:"status"` // entered, done, withdrawing
}

// SecretRecord is the record of one delivered secret: the scope of the file
// the agent wrote, the group it can be read by (0: root only), the readers
// it was delivered to, and the hash of the SOPS file the value came from,
// which tells a new value (C3: "an update of its value") from the one
// delivered.
type SecretRecord struct {
	Scope   string   `json:"scope"` // as a payload writes a hash
	GID     uint32   `json:"gid"`
	Readers []string `json:"readers,omitempty"`
	File    string   `json:"file,omitempty"` // as a payload writes a hash
	Status  Status   `json:"status"`         // entered, done, withdrawing
}

// InstalledFile is the record of one file the agent wrote into a home: the
// hash of the bytes and the mode it wrote. "A listed file [is written] only
// when it has not yet installed that path with the entry's mode and hash."
type InstalledFile struct {
	Hash   string `json:"hash"` // as a payload writes a hash
	Mode   int64  `json:"mode"`
	Status Status `json:"status"` // entered, done, withdrawing
}

// LocalGroupRecord is the record of the memberships the agent wrote in one
// local group: the GID the group had when they were written, and the status
// of each member's membership, by account name.
type LocalGroupRecord struct {
	GID     uint32            `json:"gid"`
	Members map[string]Status `json:"members"` // entered, done, withdrawing
}

// AdminSource is the record of when an active admin account's sources end.
// End is the latest expires_at of the tickets that are its sources, or 0
// when a standing entry is among them: a standing entry has no time end,
// and its loss is a teardown at the commit (R14, event 3).
type AdminSource struct {
	UID uint32 `json:"uid"`
	End int64  `json:"end"` // latest ticket expires_at; 0 when a standing entry is a source
}

// Table is the content of a table (C4, "The table").
type Table struct {
	Accounts []Account `json:"accounts"`
	Groups   []Group   `json:"groups"`
}

// Account is one account record of a table.
type Account struct {
	Name  string `json:"name"`
	UID   uint32 `json:"uid"`
	GID   uint32 `json:"gid"`
	Gecos string `json:"gecos"`
	Home  string `json:"home"`
	Shell string `json:"shell"`
	Login bool   `json:"login"`

	// Locked marks a locked entry: the same name and UID, a nologin
	// shell, no group beyond its private group and bunkhouse-people, and
	// no accepted keys (C1, Accounts). The table itself does not hold it.
	Locked bool `json:"locked,omitempty"`
}

// Group is one group record of a table.
type Group struct {
	Name    string   `json:"name"`
	GID     uint32   `json:"gid"`
	Members []string `json:"members,omitempty"`
}

// Account returns the account record named name.
func (t *Table) Account(name string) (Account, bool) {
	if t == nil {
		return Account{}, false
	}
	for _, a := range t.Accounts {
		if a.Name == name {
			return a, true
		}
	}
	return Account{}, false
}

// Group returns the group record named name.
func (t *Table) Group(name string) (Group, bool) {
	if t == nil {
		return Group{}, false
	}
	for _, g := range t.Groups {
		if g.Name == name {
			return g, true
		}
	}
	return Group{}, false
}

// KeysFile is the record of one keys file (C4, "The keys files").
type KeysFile struct {
	UID      uint32   `json:"uid"`
	Deadline int64    `json:"deadline"`
	Keys     []string `json:"keys"`
	Status   Status   `json:"status"`
}

// SudoRule is the record of one sudo rule: its account and the deadline W
// whose second before is its NOTAFTER.
type SudoRule struct {
	UID      uint32 `json:"uid"`
	Deadline int64  `json:"deadline"`
	Status   Status `json:"status"`
}

// Store is the directory and the state last written to it. It is not safe
// for use by more than one goroutine.
type Store struct {
	dir string
	st  State

	// lock is the directory, open, with an exclusive lock on it that is
	// held until Close.
	lock *os.File
}

// ErrBusy is records that another store holds: the service, or another
// bunkhoused that writes them.
var ErrBusy = errors.New("another bunkhoused is using these records: stop the service first, or use bunkhoused tick")

// ErrNoRecords is a directory without state.json, opened by the agent. C3,
// "What the host remembers": the records are durable, and the agent does
// not take their loss for a host with nothing to remember, which would
// accept any bundle from the anchor on and forget the time floor, the
// bindings and the retired keys. Enrollment makes them (Create).
var ErrNoRecords = errors.New("the agent's records have no state.json: they are lost, or the host was never enrolled; enroll it again with bunkhoused enroll")

// Open opens the records in dir, which must be there and hold state.json,
// and reads it. A state.json that is missing, does not parse, or is of another format
// is an error: the agent does not guess at its own memory.
//
// The directory must be owner's (0 on a host) with no access for anyone
// else, and not a symbolic link, and nobody else may change any directory
// above it (checkDir). The records decide whom the host trusts, so they are
// held to the rule for the configuration (daemon.LoadConfig).
//
// The store holds an exclusive lock on the directory until Close, and Open
// fails with ErrBusy while another store holds it, in this process or any
// other. The records have one writer: C3, "A failure never rolls the
// checkpoint back", and two writers that each write the state they read
// would roll back each other's commits.
func Open(dir string, owner uint32) (*Store, error) {
	return open(dir, owner, false)
}

// Create is Open for enrollment: it makes the directory, mode 0700, and a
// state.json with no records, each if it is missing. Records that are
// there already are opened as they are.
func Create(dir string, owner uint32) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return open(dir, owner, true)
}

func open(dir string, owner uint32, create bool) (*Store, error) {
	d, err := openDir(dir, owner)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%s: %w", dir, ErrNoRecords)
	}
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		d.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("%s: %w", dir, ErrBusy)
		}
		return nil, fmt.Errorf("%s: lock: %w", dir, err)
	}
	st, found, err := readState(dir)
	s := &Store{dir: dir, st: st, lock: d}
	switch {
	case err != nil:
		d.Close()
		return nil, err
	case found:
	case !create:
		d.Close()
		return nil, fmt.Errorf("%s: %w", dir, ErrNoRecords)
	default:
		if err := s.Update(func(*State) error { return nil }); err != nil {
			d.Close()
			return nil, err
		}
	}
	return s, nil
}

// Read reads the state in dir without taking the lock, for a reader that
// does not write: state.json is replaced only whole, so it reads either the
// old state or the new one. A directory without state.json reads as a host
// with no records yet, and a missing directory as well. The directory is
// checked as by Open.
func Read(dir string, owner uint32) (State, error) {
	d, err := openDir(dir, owner)
	if errors.Is(err, os.ErrNotExist) {
		return State{Format: Format}, nil
	}
	if err != nil {
		return State{}, err
	}
	defer d.Close()
	st, _, err := readState(dir)
	return st, err
}

// openDir opens dir, which must be a directory, not a symbolic link, owned
// by owner and with no access for others, under directories that nobody
// but root and owner may change.
func openDir(dir string, owner uint32) (*os.File, error) {
	d, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return nil, fmt.Errorf("%s: the records must be a directory, not a symbolic link: %w", dir, err)
		}
		return nil, err
	}
	info, err := d.Stat()
	if err == nil {
		err = checkDir(dir, info, owner, true)
	}
	for p := filepath.Dir(filepath.Clean(dir)); err == nil; p = filepath.Dir(p) {
		var up os.FileInfo
		if up, err = os.Stat(p); err == nil {
			err = checkDir(p, up, owner, false)
		}
		if p == "/" || p == "." {
			break
		}
	}
	if err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// checkDir checks one directory: the records' own (self), which must be
// owner's with no access for others, or one above it, which root or owner
// must own and nobody else may change, save to add names of their own to
// a sticky directory such as /tmp.
func checkDir(path string, info os.FileInfo, owner uint32, self bool) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case !info.IsDir():
		return fmt.Errorf("%s is not a directory", path)
	case !ok:
		return fmt.Errorf("%s: no owner", path)
	case self && st.Uid != owner:
		return fmt.Errorf("%s holds the agent's records and is not owned by UID %d", path, owner)
	case self && info.Mode().Perm()&0o077 != 0:
		return fmt.Errorf("%s holds the agent's records and has mode %#o; it must be 0700", path, info.Mode().Perm())
	case !self && st.Uid != 0 && st.Uid != owner:
		return fmt.Errorf("%s, above the agent's records, is owned by UID %d", path, st.Uid)
	case !self && info.Mode().Perm()&0o022 != 0 && info.Mode()&os.ModeSticky == 0:
		return fmt.Errorf("%s, above the agent's records, may be changed by others than its owner", path)
	}
	return nil
}

// readState reads state.json in dir, a directory openDir has checked, and
// reports whether it was there. Without it the state is that of a host
// with no records.
func readState(dir string) (State, bool, error) {
	path := filepath.Join(dir, stateFile)
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return State{Format: Format}, false, nil
	}
	if err != nil {
		return State{}, false, err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil {
		return State{}, false, err
	} else if !info.Mode().IsRegular() {
		return State{}, false, fmt.Errorf("%s is not a regular file", path)
	}
	b, err := io.ReadAll(f)
	if err != nil {
		return State{}, false, err
	}
	st, err := decode(b)
	if err != nil {
		return State{}, false, fmt.Errorf("%s: %w", path, err)
	}
	return st, true, nil
}

// Close releases the lock. The store is not used after it.
func (s *Store) Close() error {
	if s.lock == nil {
		return nil
	}
	err := s.lock.Close()
	s.lock = nil
	return err
}

func decode(b []byte) (State, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var st State
	if err := dec.Decode(&st); err != nil {
		return State{}, err
	}
	if dec.More() {
		return State{}, errors.New("more than one JSON value")
	}
	if st.Format != Format {
		return State{}, fmt.Errorf("format %d, and this agent reads format %d", st.Format, Format)
	}
	return st, nil
}

// Dir returns the directory.
func (s *Store) Dir() string { return s.dir }

// State returns a copy of the state, which the caller may change freely.
func (s *Store) State() State {
	st, err := clone(s.st)
	if err != nil {
		// The state came from encoding/json or passed through it in
		// Update, so it always encodes.
		panic(err)
	}
	return st
}

func clone(st State) (State, error) {
	b, err := json.Marshal(st)
	if err != nil {
		return State{}, err
	}
	return decode(b)
}

// Update applies f to a copy of the state and writes the result as one
// atomic, durable step. If f fails, or the write fails before the new
// state.json replaces the old one, nothing changes. If the directory cannot
// be flushed after that, the error is returned and the store holds the new
// state all the same, as the file does: were it to keep the old one, its
// next write would put the old state back on disk, and roll back a commit.
func (s *Store) Update(f func(*State) error) error {
	st := s.State()
	if err := f(&st); err != nil {
		return err
	}
	st.Format = Format
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	// Reading back what is written keeps the copy in memory the same as
	// the file, including what JSON does to empty lists.
	next, err := decode(b)
	if err != nil {
		return err
	}
	renamed, err := writeFile(s.dir, stateFile, append(b, '\n'))
	if renamed {
		s.st = next
	}
	return err
}

// Commit is step 12 of C2: it stores bundle as the checkpoint's bundle file
// and then applies f to the state, which must set Checkpoint, and writes it.
// Commit sets Checkpoint.Bundle itself. Bundle files that are no longer the
// checkpoint's are removed afterwards; a failure to remove one does not undo
// the commit and is returned with it.
func (s *Store) Commit(bundle []byte, f func(*State) error) error {
	sum := sha256.Sum256(bundle)
	name := bundlePrefix + hex.EncodeToString(sum[:]) + bundleSuffix
	if _, err := writeFile(s.dir, name, bundle); err != nil {
		return err
	}
	err := s.Update(func(st *State) error {
		if err := f(st); err != nil {
			return err
		}
		if st.Checkpoint == nil {
			return errors.New("state: a commit that sets no checkpoint")
		}
		st.Checkpoint.Bundle = name
		return nil
	})
	if err != nil {
		return err
	}
	return s.removeStaleBundles()
}

// removeStaleBundles removes every bundle file but the checkpoint's.
func (s *Store) removeStaleBundles() error {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	keep := ""
	if s.st.Checkpoint != nil {
		keep = s.st.Checkpoint.Bundle
	}
	var errs []error
	for _, e := range entries {
		name := e.Name()
		if name == keep || !strings.HasPrefix(name, bundlePrefix) || !strings.HasSuffix(name, bundleSuffix) {
			continue
		}
		if err := os.Remove(filepath.Join(s.dir, name)); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Bundle returns the checkpoint's bundle, checked against the hash in its
// name.
func (s *Store) Bundle() ([]byte, error) {
	if s.st.Checkpoint == nil {
		return nil, errors.New("state: no checkpoint")
	}
	name := s.st.Checkpoint.Bundle
	b, err := os.ReadFile(filepath.Join(s.dir, name))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	if name != bundlePrefix+hex.EncodeToString(sum[:])+bundleSuffix {
		return nil, fmt.Errorf("state: %s does not hash to its name", name)
	}
	return b, nil
}

// syncDir flushes a directory. Tests make it fail.
var syncDir = (*os.File).Sync

// writeFile replaces name in dir with content, mode 0600: a file whose name
// starts with a dot, flushed, renamed over the old one, and the directory
// flushed. renamed reports whether the new file has replaced the old one,
// which it has even when the flush of the directory then fails.
func writeFile(dir, name string, content []byte) (renamed bool, err error) {
	tmp, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return false, err
	}
	defer func() {
		if !renamed {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(content); err != nil {
		return false, err
	}
	if err = tmp.Chmod(0o600); err != nil {
		return false, err
	}
	if err = tmp.Sync(); err != nil {
		return false, err
	}
	if err = tmp.Close(); err != nil {
		return false, err
	}
	if err = os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		return false, err
	}
	d, err := os.Open(dir)
	if err != nil {
		return true, err
	}
	err = syncDir(d)
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return true, err
}
