package verify

import (
	"fmt"

	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/signing"
)

// Kind is the kind of a tag, and so of a host. C2, Terms: "Protected,
// delegated: the two kinds of tag (C1)."
type Kind string

// The two kinds.
const (
	Protected Kind = "protected"
	Delegated Kind = "delegated"
)

// Snapshot is what a host takes from a verified privileged snapshot: the
// members of the table under "Privileged snapshot" in C2 that resolution and
// the outer payload's cross-checks read. A SnapshotVerifier returns it only
// for a snapshot that passed step 8.
//
// The JSON names are those of the snapshot's own members, because the state
// store keeps a Snapshot with the checkpoint.
type Snapshot struct {
	// Hash is the snapshot's hash, the SHA-256 of its payload bytes, as a
	// payload writes a hash: "sha256:" and 64 lowercase hex digits.
	Hash string `json:"hash"`

	PolicySerial int64 `json:"policy_serial"`

	// SignedAt is when it was signed. Hosts only display it.
	SignedAt int64 `json:"signed_at"`

	Hosts            []Host         `json:"hosts"`
	Tags             []Tag          `json:"tags"`
	AdminAccounts    []AdminAccount `json:"admin_accounts"`
	Secrets          []Secret       `json:"secrets"`
	RevokedApprovals []string       `json:"revoked_approvals"`
}

// Host is one entry of the snapshot's hosts.
type Host struct {
	Name string `json:"name"`

	// HostKey is the host key as the snapshot writes it: "ed25519:" and an
	// Ed25519 key.
	HostKey string `json:"host_key"`

	// Tags holds 1 to 16 tag names, sorted, all of one kind.
	Tags []string `json:"tags"`
}

// Tag is one entry of the snapshot's tags. The members after Kind are those
// of a protected tag; a delegated tag "carries nothing but its name and
// kind".
type Tag struct {
	Name               string   `json:"name"`
	Kind               Kind     `json:"kind"`
	AdminOnly          bool     `json:"admin_only,omitempty"`
	StandingAdmins     []string `json:"standing_admins,omitempty"`
	AllowedLocalGroups []string `json:"allowed_local_groups,omitempty"`
	Addons             []string `json:"addons,omitempty"`

	// SharedFolders are the tag's shared folders, sorted by path: C3,
	// "Shared folders".
	SharedFolders []SharedFolder `json:"shared_folders,omitempty"`

	// NFSExports and NFSMounts are the tag's NFS exports and mounts: C3,
	// "NFS exports and mounts".
	NFSExports []NFSExport `json:"nfs_exports,omitempty"`
	NFSMounts  []NFSMount  `json:"nfs_mounts,omitempty"`
}

// NFSExport is one entry of a tag's nfs_exports.
type NFSExport struct {
	Name    string   `json:"name"`
	Path    string   `json:"path"`
	Network []string `json:"network"`
	Address string   `json:"address,omitempty"`
	Homes   bool     `json:"homes,omitempty"`
}

// NFSMount is one entry of a tag's nfs_mounts.
type NFSMount struct {
	From   string `json:"from"`
	Export string `json:"export"`
	Path   string `json:"path"`
}

// Exports returns what verify keeps of NFS exports that signing or an
// outer payload holds.
func Exports(list []signing.NFSExport) []NFSExport {
	var out []NFSExport
	for _, e := range list {
		out = append(out, NFSExport{Name: e.Name, Path: e.Path, Network: e.Network, Address: e.Address, Homes: e.Homes})
	}
	return out
}

// Mounts returns what verify keeps of NFS mounts that signing or an outer
// payload holds.
func Mounts(list []signing.NFSMount) []NFSMount {
	var out []NFSMount
	for _, m := range list {
		out = append(out, NFSMount(m))
	}
	return out
}

// SharedFolder is one entry of a tag's shared_folders. In a snapshot both
// GIDs are signed; in an outer payload they are 0 and the host takes them
// from the payload's groups.
type SharedFolder struct {
	Path        string `json:"path"`
	Group       string `json:"group"`
	GID         int64  `json:"gid,omitempty"`
	NeedsMount  string `json:"needs_mount,omitempty"`
	ReadOnlyFor string `json:"read_only_for,omitempty"`
	ReadOnlyGID int64  `json:"read_only_gid,omitempty"`
}

// Folders returns what verify keeps of shared folders that signing or an
// outer payload holds.
func Folders(list []signing.SharedFolder) []SharedFolder {
	var out []SharedFolder
	for _, f := range list {
		out = append(out, SharedFolder(f))
	}
	return out
}

// AdminAccount is one entry of the snapshot's admin_accounts.
type AdminAccount struct {
	Name     string         `json:"name"`
	UID      int64          `json:"uid"`
	Since    int64          `json:"since"`
	Keys     []string       `json:"keys"`
	Dotfiles []AdminDotfile `json:"dotfiles,omitempty"`
}

// AdminDotfile is one file an admin account's entry lists for its home.
type AdminDotfile struct {
	Path string `json:"path"`
	Mode int64  `json:"mode"`
	Hash string `json:"hash"` // as a payload writes a hash
}

// Secret is one entry of the snapshot's secrets, with every member of its
// table in C2.
//
// A checkpoint that a host stored before Secret carried more than its name
// has entries with Readers "" (Legacy); the daemon derives them again from
// the checkpoint's own privileged snapshot when it loads one.
type Secret struct {
	Name       string `json:"name"`
	Generation int64  `json:"generation,omitempty"`

	// Tags holds 1 or more tag names, sorted.
	Tags []string `json:"tags,omitempty"`

	// Readers is "root" or "group" (signing.ReadersRoot, ReadersGroup).
	Readers string `json:"readers,omitempty"`

	// Group and GID name the reader group, when Readers is "group".
	Group string `json:"group,omitempty"`
	GID   int64  `json:"gid,omitempty"`

	// EnvVar and HomeLink are optional, and only when Readers is "group".
	EnvVar   string `json:"env_var,omitempty"`
	HomeLink string `json:"home_link,omitempty"`

	// Services holds unit names, sorted.
	Services []string `json:"services,omitempty"`

	// Restart is "manual" or "auto".
	Restart string `json:"restart,omitempty"`
}

// Legacy reports whether s was stored with its name only: every secret of a
// verified snapshot has readers.
func (s *Snapshot) Legacy() bool {
	for _, sec := range s.Secrets {
		if sec.Readers == "" {
			return true
		}
	}
	return false
}

// HostByKey returns the entry of hosts whose host_key is key, the host's own
// host key in the form the snapshot writes it. C3, R5: "A host looks for the
// entry in hosts whose host_key is its own."
func (s *Snapshot) HostByKey(key string) (Host, bool) {
	for _, h := range s.Hosts {
		if h.HostKey == key {
			return h, true
		}
	}
	return Host{}, false
}

// Tag returns the snapshot's entry for the tag name.
func (s *Snapshot) Tag(name string) (Tag, bool) {
	for _, t := range s.Tags {
		if t.Name == name {
			return t, true
		}
	}
	return Tag{}, false
}

// Held is the snapshot a host holds, which a new one must be or be built on
// (step 8). Before the first bundle it is the anchor's snapshot. C2, "Where
// trust starts": an anchor names "a policy_serial, and the 64 hex digits of
// the hash of the snapshot with that number".
type Held struct {
	Hash         signing.Hash
	PolicySerial int64

	// Run is the held run, which step 8 needs to tell an older snapshot
	// from a policy fork: "The held run is the run of the held bundle,
	// worked out the same way." RunOf gives it from the checkpoint's
	// payload. It must end with the held snapshot. Empty before the first
	// bundle, and then the held snapshot alone stands for it, so that every
	// lower number is reported as older.
	Run signing.Run
}

// RunOf returns the run of a verified bundle's payload: its privileged
// snapshot and the snapshots it is built on as far as its lineage reaches,
// oldest first. For the checkpoint's payload that is the held run (Held.Run).
// orgID is the pinned org_id.
func RunOf(p *outer.Payload, orgID string) (signing.Run, error) {
	privileged, err := signing.ParseLink(p.Privileged.Payload, orgID)
	if err != nil {
		return nil, fmt.Errorf("privileged: %w", err)
	}
	return signing.ReadRun(privileged, p.Lineage, orgID)
}

// SnapshotInput is what step 8 checks a snapshot with.
type SnapshotInput struct {
	// Privileged is the outer payload's privileged member.
	Privileged signing.Envelope

	// Lineage is the outer payload's lineage, oldest first, within its
	// limits.
	Lineage []signing.LineageEntry

	// Head is the head of the admins chain, which judges the snapshot's
	// signatures with quorum.privileged.
	Head *signing.AdminsRecord

	// OrgID is the pinned org_id, and Epoch the payload's epoch. The
	// snapshot's own must equal both.
	OrgID string
	Epoch int64

	// Held is the snapshot the host holds.
	Held Held
}

// SnapshotVerifier is step 8 of "How a host verifies a bundle": "privileged
// must be a well-formed envelope. Its admins_head must equal the hash of the
// head, and it must pass as an admin-signed object under the head with
// quorum.privileged. Its org_id and epoch must equal the payload's. It must
// obey its table. It must be the held snapshot, or built on it through
// lineage."
//
// A snapshot that fails rejects the bundle. When it fails because it is
// neither the held snapshot nor built on it, the error wraps ErrOlder,
// ErrBehindLineage or ErrPolicyFork, as step 8 tells the three apart, so that
// the host can report which.
type SnapshotVerifier interface {
	VerifySnapshot(in SnapshotInput) (*Snapshot, error)
}

// The three outcomes of step 8 that a host reports apart from an ordinary
// rejection. They are signing's, so that errors.Is finds them in what
// signing.SnapshotCheck returns.
var (
	// ErrOlder: "the hash and policy_serial of privileged are one pair of
	// the held run, so the held snapshot is built on it", or privileged is
	// numbered below the held run's first.
	ErrOlder = signing.ErrOlder

	// ErrBehindLineage: "the held snapshot's policy_serial is below the
	// first number of the run".
	ErrBehindLineage = signing.ErrBehindLineage

	// ErrPolicyFork: "every other case" of a snapshot that is neither the
	// held one nor built on it.
	ErrPolicyFork = signing.ErrPolicyFork
)

// TicketInput is what step 9 checks the tickets with.
type TicketInput struct {
	// Approvals is the outer payload's approvals, which outer.Parse has
	// checked are envelopes within their limits, in strictly increasing
	// order of approval_id.
	Approvals []signing.Envelope

	Head  *signing.AdminsRecord
	OrgID string
	Epoch int64
}

// TicketVerifier is step 9: "Every element of approvals must be a
// well-formed ticket". An element that is not rejects the bundle, and the
// error says so. It returns the tickets that pass rules 1 and 2 of "Approval
// ticket", and why each other one was dropped.
//
// A delegated host honours no ticket (C3, R7), but runs step 9 all the same.
type TicketVerifier interface {
	VerifyTickets(in TicketInput) (TicketResult, error)
}
