package outer

import "bunkhouse.io/internal/signing"

// Format is the only value of the payload's format member. C2, Outer bundle:
// "format: 1".
const Format = 1

// Payload is the outer payload, once decoded. Its members are those of the
// table under "Outer bundle" in C2, less format, which is always Format.
//
// Parse returns nil for every empty list and every empty byte string, so a
// Payload made in Go compares equal to its parse when it does the same.
type Payload struct {
	// OrgID is the org id, which a host compares with the pinned one.
	OrgID string

	// Epoch is the epoch, which a host compares with the head's.
	Epoch int64

	// Serial is the bundle's serial within its epoch, at least 1.
	Serial int64

	// IssuedAt is when the bundle was built, in Unix seconds.
	IssuedAt int64

	// SourceID names the state of the policy directory the bundle was built
	// from. Hosts do not interpret it.
	SourceID string

	// AdminsHead is the hash of the last record in the envelope's
	// admins_chain.
	AdminsHead signing.Hash

	// Privileged is the snapshot's envelope. Its payload is within
	// signing.MaxSnapshot and is not parsed here.
	Privileged signing.Envelope

	// Lineage holds the snapshots that Privileged is built on, oldest first,
	// at most signing.MaxLineage. Each payload is within signing.MaxSnapshot
	// and is not parsed here: the links are step 8's (signing.ReadRun).
	Lineage []signing.LineageEntry

	// Approvals holds the tickets' envelopes, sorted by the approval_id in
	// each payload, at most MaxApprovals. Each payload is within
	// signing.MaxTicket. Only its approval_id is read here.
	Approvals []signing.Envelope

	// Accounts holds the normal accounts, sorted by username.
	Accounts []Account

	// Groups holds the managed groups, sorted by name.
	Groups []Group

	// Tags holds what the unsigned layer says about each tag, sorted by name.
	Tags []Tag

	// Secrets holds the encrypted secrets, sorted by name.
	Secrets []Secret

	// Dotfiles is the member files of the payload's dotfiles object: the
	// team baseline, installed in each normal account's home, sorted by
	// path.
	Dotfiles []Dotfile

	// OwnDotfiles is the member accounts of the payload's dotfiles object:
	// the own dotfiles of normal accounts, sorted by username. It is nil
	// when the payload leaves the member out, which it does when no account
	// has any.
	OwnDotfiles []AccountDotfiles

	// AdminDotfiles holds the content of the files that admin accounts list
	// by hash, sorted by hash.
	AdminDotfiles []AdminDotfile
}

// Account is one entry of accounts: a person or a service account. C2:
// "People and service accounts differ only in service".
type Account struct {
	Username string
	UID      int64

	// Service marks a service account. C2: "service: optional: true for a
	// service account, left out for a person". Per-person limits do not
	// apply to one (C3, "Per-person limits").
	Service bool

	// SubIDStart is the first of the account's 65,536 sub-IDs, or 0 when the
	// account has no block.
	SubIDStart int64

	Gecos  string
	Shell  string
	Status Status

	// Keys holds the login keys, sorted, each in the form C2 gives a key in a
	// payload. It is empty when Status is Removed.
	Keys []string

	// Dotfiles is the account's own dotfiles repository, or nil.
	Dotfiles *Repo
}

// Status is an account's status.
type Status string

// The two statuses. C2: "status: active or removed".
const (
	Active  Status = "active"
	Removed Status = "removed"
)

// Repo is where an account keeps its own dotfiles, and how they are applied.
type Repo struct {
	// URL is an https URL of at most 200 characters.
	URL string

	// Method is one of the Method constants.
	Method string
}

// The ways a personal dotfiles repository is applied. C2: "method (chezmoi,
// yadm, stow or install.sh)".
const (
	MethodChezmoi   = "chezmoi"
	MethodYadm      = "yadm"
	MethodStow      = "stow"
	MethodInstallSh = "install.sh"
)

// Group is one managed group, with its members already flattened.
type Group struct {
	Name string
	GID  int64

	// Members holds usernames from Accounts, sorted.
	Members []string
}

// Tag is what the unsigned layer says about one tag.
type Tag struct {
	Name string

	// Login holds the usernames that may log in, sorted.
	Login []string

	// LocalGroups holds the memberships of existing local groups, sorted by
	// group.
	LocalGroups []LocalGroup

	// Delegated holds the members that a delegated tag has and a protected
	// tag does not: sudo and addons. It is nil when the payload has neither.
	// C2 requires both on a tag the snapshot calls delegated and neither on
	// one it calls protected, so a tag with one and not the other is
	// rejected here, before the snapshot is known.
	Delegated *Delegated

	// UserLimits is what each person's own account may use on the tag's
	// machines, or nil when the tag sets no limit (C3, "Per-person
	// limits").
	UserLimits *UserLimits
}

// UserLimits is a tag's user_limits in the outer payload. A limit that is
// not set is 0. C2: "at least one of memory_max (bytes), cpu_quota (percent
// of one CPU) and tasks_max".
type UserLimits struct {
	MemoryMax int64
	CPUQuota  int64
	TasksMax  int64
}

// Delegated is the sudo and addons members of a delegated tag.
type Delegated struct {
	// Sudo holds the usernames that get sudo, sorted.
	Sudo []string

	// Addons holds add-on names, sorted.
	Addons []string

	// SharedFolders holds the tag's shared folders, sorted by path. Their
	// groups are names from Groups, and the GIDs are left 0: a host takes
	// them from Groups.
	SharedFolders []signing.SharedFolder

	// NFSExports holds the tag's NFS exports, sorted by name, and
	// NFSMounts its NFS mounts, sorted by path. A mount's From is a
	// delegated tag of the same payload.
	NFSExports []signing.NFSExport
	NFSMounts  []signing.NFSMount
}

// LocalGroup is one entry of a tag's local_groups.
type LocalGroup struct {
	// Group names a group that already exists on the machine.
	Group string

	// Members holds usernames from Accounts, sorted.
	Members []string
}

// The add-ons that Bunkhouse ships. C3, Add-ons: "Bunkhouse ships
// postgres-roles and mysql-roles". A payload may name others (checkAddon).
const (
	AddonMySQLRoles    = "mysql-roles"
	AddonPostgresRoles = "postgres-roles"
)

// Secret is one encrypted secret.
type Secret struct {
	Name string

	// SOPS is the secret's SOPS file, at most MaxSecretFile bytes. Whether it
	// obeys the SOPS profile is a delivery rule, not checked here.
	SOPS []byte
}

// AccountDotfiles is one entry of dotfiles.accounts: the own dotfiles of
// one normal account.
type AccountDotfiles struct {
	// Username is that of an entry of accounts whose status is active.
	Username string

	// Files holds 1 to MaxOwnDotfiles files, sorted by path.
	Files []Dotfile
}

// Dotfile is one file of the payload's dotfiles.files, or of the files of an
// entry of dotfiles.accounts.
type Dotfile struct {
	// Path is relative to the home: 1 to 8 segments joined by "/".
	Path string

	// Mode is ModeFile or ModeExecutable.
	Mode int64

	Content []byte
}

// The two modes a dotfile may have. C2: "mode is 420 or 493".
const (
	ModeFile       = 0o644
	ModeExecutable = 0o755
)

// AdminDotfile is one entry of admin_dotfiles.
type AdminDotfile struct {
	// Hash is the SHA-256 of Content.
	Hash signing.Hash

	// Content is at most MaxAdminDotfile bytes.
	Content []byte
}

// The limits on what the outer payload holds, from the tables under "Limits"
// and "Outer bundle" in C2. The limits on the payload's size, nesting and
// number of values are signing's.
const (
	MaxApprovals         = 256     // tickets in approvals
	MaxKeys              = 16      // keys of one account
	MaxSecretFile        = 1 << 20 // one secret's SOPS file, in bytes
	MaxDotfiles          = 1000    // entries of dotfiles.files
	MaxDotfilesTotal     = 4 << 20 // all dotfiles.files contents together, in bytes
	MaxOwnDotfiles       = 64      // files of one entry of dotfiles.accounts
	MaxOwnDotfile        = 64 << 10
	MaxAllDotfilesTotal  = 8 << 20 // dotfiles.files and every dotfiles.accounts[].files together, in bytes
	MaxAdminDotfile      = 64 << 10
	MaxAdminDotfileTotal = 4 << 20 // all admin_dotfiles contents together, in bytes
)
