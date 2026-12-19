package load

import (
	"crypto/ed25519"
	"strconv"
	"time"
	"unicode/utf8"

	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/sopsfile"
)

// Policy is a state of the policy directory as typed values. Load fills in
// what it could read. A file that is missing is empty, as C1 says ("a
// missing one means empty"), and so is a file that did not load: its
// findings say why. Lists keep the order of the file.
type Policy struct {
	// Files are the regular files the walk found under the named files and
	// the six directories, as paths from the root, sorted.
	Files []string

	Admins     *Admins // nil if admins.yaml is missing or did not load
	RetiredIDs []RetiredLine
	People     []Person

	// ServiceAccounts are the entries of people/service-accounts.yaml.
	ServiceAccounts []ServiceAccount

	Groups     []Group
	Extras     []Extra
	Keys       []KeyFile
	Recipients []RecipientFile
	Tags       []Tag
	Hosts      []Host

	// AdminKeyFiles are the usernames that have a file in
	// people/admin-keys/, whether or not it loaded: the file's existence
	// registers an admin account (C1, "people/admin-keys/").
	AdminKeyFiles []string

	// AdminKeys are the files of people/admin-keys/ that loaded, each
	// people/admin-keys/<username>.pub with 1 to 8 keys.
	AdminKeys []KeyFile

	// Tickets are the files approvals/<approval_id>.json, each whether or
	// not it parsed.
	Tickets []TicketFile

	// Requests are the files requests/<request_id>.yaml, each as far as
	// it was read. A request grants nothing: no check but their form, and
	// no derivation, reads them (C1, "requests/").
	Requests []Request

	// Revoked is approvals/revoked: one approval id per line, sorted, with
	// no duplicates. A line that breaks that is left out, and has its
	// finding.
	Revoked []Value[string]

	// SecretAccess is secrets/access.yaml, or nil when it is missing or has
	// a blocking finding other than its fixed form.
	SecretAccess *SecretAccess

	// SecretFiles are the files secrets/<name>.sops.yaml, sorted by name,
	// as bytes, each parsed under the SOPS profile where it obeys it.
	SecretFiles []SecretFile

	// Dotfiles is the team baseline, the files under dotfiles/, sorted by
	// path.
	Dotfiles []FileEntry

	// OwnDotfiles holds the own dotfiles of normal accounts, the files
	// under people/dotfiles/<username>/, by username, each list sorted by
	// path. A directory with no file in it has its key and no entries.
	OwnDotfiles map[string][]FileEntry

	// AdminDotfiles holds the files under people/admin-dotfiles/<username>/,
	// by username (without -admin), each list sorted by path. A directory
	// with no file in it has its key and no entries.
	AdminDotfiles map[string][]FileEntry

	// Sync is sync.yaml, or nil when it is missing or did not load.
	Sync *Sync

	// UsernamesSource is the bytes of usernames.go, which check 7 compiles.
	UsernamesSource []byte

	// These files are present: sync.yaml, usernames.go and
	// people/idp-groups.yaml.
	SyncYAML, UsernamesGo, IDPGroups bool
}

// SecretAccess is secrets/access.yaml.
type SecretAccess struct {
	Pos

	// Secrets holds the entries in the order of the file.
	Secrets []SecretEntry
}

// SecretEntry is one entry of secrets/access.yaml: where a secret goes and
// who reads it.
type SecretEntry struct {
	Pos
	Name       string
	Generation Value[int64]

	// Machines holds the tag: references, 1 or more.
	Machines []Ref

	// ReaderGroup is the group: reference, or nil for a secret that root
	// alone reads.
	ReaderGroup *Ref

	// EnvVar and HomeLink have Line 0 when absent.
	EnvVar, HomeLink Value[string]

	Services []Value[string]

	// Restart is "manual" or "auto" as written, with V "" and Line 0 when
	// the key is absent, which means manual.
	Restart Value[string]

	// Removed is status: "removed".
	Removed bool
}

// SecretFile is one file secrets/<name>.sops.yaml.
type SecretFile struct {
	Pos
	Name string // from the file name
	Data []byte

	// Parsed is the file as the SOPS profile reads it without a key, or
	// nil when it breaks the profile, which is a blocking finding.
	Parsed *sopsfile.File
}

// FileEntry is one file of a dotfiles tree: dotfiles/,
// people/dotfiles/<username>/ or people/admin-dotfiles/<username>/. Pos
// names the file in the policy directory.
type FileEntry struct {
	Pos

	// Path is relative to the tree's root, segments joined by "/".
	Path string

	// Mode is 493 (0755) when the file is executable in the policy
	// directory and 420 (0644) otherwise. C1: "A file travels with mode
	// 0755 if it is executable in the policy directory and 0644 otherwise."
	Mode int64

	// Data is the file's bytes, which may be empty.
	Data []byte
}

// The two modes a dotfile travels with.
const (
	ModeFile       = 0o644
	ModeExecutable = 0o755
)

// Has reports whether the walk found the regular file at path.
func (p *Policy) Has(path string) bool {
	for _, f := range p.Files {
		if f == path {
			return true
		}
	}
	return false
}

// Admins is admins.yaml.
type Admins struct {
	Pos
	OrgID  Value[string]
	Epoch  Value[int64]
	Quorum struct {
		Pos
		Admins, Privileged, Approval Value[int64]
	}
	TTL struct {
		Pos
		// In seconds.
		Login, Privileged Value[int64]
	}
	// RequireSecurityKeys is true when the file says so; C1 allows only
	// true or leaving the key out.
	RequireSecurityKeys bool
	AdminsPos           Pos // the admins key
	Admins              []Admin
	BundleKeysPos       Pos // the bundle_keys key
	BundleKeys          []BundleKey
}

// Value is a field's value and where it is.
type Value[T any] struct {
	Pos
	V T
}

// Admin is one entry under admins: a label and its signing keys.
type Admin struct {
	Pos
	Name string
	Keys []SSHKey
}

// SSHKey is a key from a key line, parsed. The comment is dropped, as C1
// says ("The comment is dropped").
type SSHKey struct {
	Pos
	Type string
	// Blob is the key's binary form.
	Blob []byte
}

// String writes the key the one way C2 accepts: the type, one space and the
// base64 of the binary form.
func (k SSHKey) String() string { return k.Type + " " + encodeBase64(k.Blob) }

// BundleKey is one entry under bundle_keys.
type BundleKey struct {
	Pos
	Name     string
	Ed25519  Value[ed25519.PublicKey]
	NotAfter Value[time.Time]
}

// RetiredLine is one line of retired-ids.
type RetiredLine struct {
	Pos
	// Kind is the first field: uid, subid, gid, host_key, age_recipient or
	// tag.
	Kind string
	// Value is the second field as written: the ID, the host key, the
	// recipient or the tag name.
	Value string
	// ID is the second field of a uid, subid or gid line.
	ID int64
	// Name is the third field: a username, a group, a host name, or a tag's
	// kind.
	Name string
	// Date is the fourth field.
	Date time.Time
}

// Person is one entry of people/people.yaml.
type Person struct {
	Pos
	Username   string
	UID        Value[int64]
	SubIDStart Value[int64]
	Name       string
	Email      Value[string] // Line 0 when absent
	IDPID      Value[string] // Line 0 when absent
	Status     string
	RemovedAt  time.Time // zero when absent
}

// Active reports whether the person's status is active.
func (p Person) Active() bool { return p.Status == "active" }

// Group is one entry of groups.yaml, or of people/idp-groups.yaml when
// Mirrored is set.
type Group struct {
	Pos
	Name    string
	GID     Value[int64]
	Members []Ref

	// Mirrored marks a group of people/idp-groups.yaml, which has the
	// fields below. IDPEmail has Line 0 when absent.
	Mirrored        bool
	IDPID, IDPEmail Value[string]
	Status          string
}

// Active reports whether a group is in use: every group of groups.yaml,
// and a mirrored group whose status is active.
func (g Group) Active() bool { return !g.Mirrored || g.Status == "active" }

// Ref is a reference: a prefix and a name, as in user:sarah. C1,
// "References".
type Ref struct {
	Pos
	Prefix string // user, group or tag
	Name   string
}

// String writes the reference as the file does.
func (r Ref) String() string { return r.Prefix + ":" + r.Name }

// Extra is one entry of people/extras.yaml.
type Extra struct {
	Pos
	Username string
	Shell    Value[string] // Line 0 when absent
	Dotfiles *Dotfiles
}

// Dotfiles is the dotfiles key of an entry in people/extras.yaml.
type Dotfiles struct {
	Pos
	Repo, Method string
}

// KeyFile is people/keys/<username>.pub.
type KeyFile struct {
	Pos
	Username string
	Keys     []SSHKey
}

// TicketFile is approvals/<approval_id>.json. C1, "approvals/": "one signed
// ticket per file (C2). The file's name is the ticket's approval_id".
type TicketFile struct {
	Pos
	ID       string           // from the file name
	Data     []byte           // the file's bytes, for check 14's comparison with the base
	Envelope signing.Envelope // nil Payload when the file did not parse
	Ticket   *signing.Ticket  // nil when the payload did not parse
}

// RecipientFile is people/keys/<username>.age.
type RecipientFile struct {
	Pos
	Username   string
	Recipients []Value[string]
}

// Tag is machines/<tag>.yaml.
type Tag struct {
	Pos
	Name string
	// Kind is protected or delegated. A file without the key is protected.
	Kind string
	// Keys holds each top-level key the file has, with its place, so that
	// a key on the wrong kind of tag can be found even when its value is
	// empty or false.
	Keys               map[string]Pos
	Login              []Ref
	AdminOnly          bool
	StandingAdmins     []Ref
	AllowedLocalGroups []Value[string]
	Sudo               []Ref
	LocalGroups        []LocalGroup
	Addons             []Value[string]
	SharedFolders      []SharedFolder
	NFSExports         []NFSExport
	NFSMounts          []NFSMount

	// UserLimits is nil when the file has no user_limits.
	UserLimits *UserLimits
}

// UserLimits is a tag's user_limits: what each person's own account may
// use on the tag's machines. A limit the file does not set has Line 0 and
// V 0.
type UserLimits struct {
	Pos

	// Memory is in bytes, CPUs in hundredths of a CPU.
	Memory, CPUs, Tasks Value[int64]
}

// Empty reports whether u sets no limit.
func (u *UserLimits) Empty() bool {
	return u == nil || u.Memory.Line == 0 && u.CPUs.Line == 0 && u.Tasks.Line == 0
}

// SharedFolder is one entry of a tag's shared_folders. NeedsMount is empty
// and ReadOnlyFor nil when the entry does not have them.
type SharedFolder struct {
	Pos
	Path        Value[string]
	Group       Ref
	NeedsMount  Value[string]
	ReadOnlyFor *Ref
}

// LocalGroup is one entry of a tag's local_groups.
type LocalGroup struct {
	Pos
	Name    string
	Members []Ref
}

// Host is one entry of machines/enrolled.yaml.
type Host struct {
	Pos
	Name         string
	HostKey      Value[string]
	AgeRecipient Value[string]
	Tags         []Ref
	TagsPos      Pos
	EnrolledAt   time.Time

	// FetchKey is the key the host fetches the bundle with, when it has
	// one; it is not part of the snapshot.
	FetchKey Value[string]
}

// Quote returns text from a file in the form it takes in a message: in
// double quotes, escaped to printable ASCII, and cut short after 64 bytes,
// so that a file cannot put a line of its own into a report.
func Quote(s string) string {
	const most = 64
	if len(s) <= most {
		return strconv.QuoteToASCII(s)
	}
	cut := most
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strconv.QuoteToASCII(s[:cut]) + "..."
}
