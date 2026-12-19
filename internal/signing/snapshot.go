package signing

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"bunkhouse.io/internal/names"
	"bunkhouse.io/internal/signing/sshsig"
)

// SnapshotDomain is the domain of the privileged snapshot: the value of its
// domain member and the namespace of the signatures on it. C2, Privileged
// snapshot: "Domain bunkhouse-privileged-policy-v1."
const SnapshotDomain = "bunkhouse-privileged-policy-v1"

// The numbers in the table under "Privileged snapshot" in C2.
const (
	MaxHostTags           = 16    // hosts[].tags: "1 to 16 tag names"
	MaxAllowedLocalGroups = 16    // tags[].allowed_local_groups: "at most 16"
	MaxAdminAccountKeys   = 8     // admin_accounts[].keys: "1 to 8 SSH keys"
	MaxSignedDotfiles     = 32    // admin_accounts[].dotfiles: "at most 32 entries"
	MaxSecretServices     = 16    // secrets[].services: "at most 16"
	MinAdminUID           = 25000 // admin_accounts[].uid: "integer in 25000-39999"
	MaxAdminUID           = 39999
	MinReaderGID          = 40100 // secrets[].gid: "an integer in 40100-59999"
	MaxReaderGID          = 59999
)

// The ways ParseSnapshot refuses a payload, one for each member of the table
// under "Privileged snapshot" in C2 and one for each rule of its header. The
// value rules and the shape of objects give the errors that ParseAdminsRecord
// gives for them: ErrPayload, ErrMembers, ErrValueKind, ErrDomain, ErrOrgID
// and ErrEpoch. Test for them with errors.Is; the message says which rule.
var (
	// ErrPolicySerial: policy_serial is 0. "integer, at least 1".
	ErrPolicySerial = errors.New("signing: policy_serial is not 1 or more")
	// ErrSnapshotPrev: prev is not "Null in the first snapshot, numbered 1,
	// and a hash in every other."
	ErrSnapshotPrev = errors.New("signing: prev is not null in the snapshot numbered 1 and a hash in every other")
	// ErrAdminsHead: admins_head is not a hash.
	ErrAdminsHead = errors.New("signing: admins_head is not a hash")
	// ErrSnapshotHosts: a rule of hosts or of hosts[].
	ErrSnapshotHosts = errors.New("signing: hosts breaks its table")
	// ErrSnapshotTags: a rule of tags or of tags[].
	ErrSnapshotTags = errors.New("signing: tags breaks its table")
	// ErrAdminAccounts: a rule of admin_accounts or of admin_accounts[].
	ErrAdminAccounts = errors.New("signing: admin_accounts breaks its table")
	// ErrSnapshotSecrets: a rule of secrets or of secrets[].
	ErrSnapshotSecrets = errors.New("signing: secrets breaks its table")
	// ErrRevokedApprovals: revoked_approvals is not "approval ids, sorted, no
	// duplicates".
	ErrRevokedApprovals = errors.New("signing: revoked_approvals breaks its table")
)

// Snapshot is the privileged snapshot: the part of the policy that admins
// sign. ParseSnapshot returns only snapshots that obey the table under
// "Privileged snapshot" in C2. That says nothing about who signed it, or
// whether it is built on any other snapshot.
//
// ParseSnapshot returns nil for every empty list, so a Snapshot made in Go
// compares equal to its parse when it does the same.
type Snapshot struct {
	// Hash is the hash of the snapshot: the SHA-256 of the payload it was
	// parsed from. C2: "The hash of a snapshot is the SHA-256 of its payload
	// bytes ... Signatures are not part of it. prev holds that hash, an
	// anchor holds its hex digits, and a host's checkpoint keeps it."
	// ParseSnapshot sets it; Payload does not read it.
	Hash Hash

	OrgID string
	Epoch int64 // at least 1

	// AdminsHead is the hash of the admins record the snapshot was signed
	// under.
	AdminsHead Hash

	PolicySerial int64 // at least 1

	// Prev is the hash of the snapshot this one replaces. The snapshot
	// numbered 1 has none, and there Prev is the zero Hash; its payload
	// holds a null.
	Prev Hash

	SignedAt int64 // Unix seconds; hosts only display it

	Hosts            []SnapshotHost   // sorted by Name
	Tags             []SnapshotTag    // sorted by Name
	AdminAccounts    []AdminAccount   // sorted by Name
	Secrets          []SnapshotSecret // sorted by Name
	RevokedApprovals []string         // approval ids, sorted
}

// Ref returns the number and hash of s.
func (s *Snapshot) Ref() SnapshotRef {
	return SnapshotRef{PolicySerial: s.PolicySerial, Hash: s.Hash}
}

// SnapshotRef names one snapshot by its number and its hash: what a host's
// checkpoint keeps of the snapshot it holds, and the snapshot half of an
// anchor. C3, What the host remembers: the checkpoint keeps "policy_serial,
// the snapshot's hash". C2, Where trust starts: "a policy_serial, and the 64
// hex digits of the hash of the snapshot with that number".
type SnapshotRef struct {
	PolicySerial int64
	Hash         Hash
}

// SnapshotHost is one entry of hosts: an enrolled machine.
type SnapshotHost struct {
	Name string

	// HostKey is the Ed25519 key of the host's identity key, which the
	// payload writes "ed25519:" and its base64.
	HostKey ed25519.PublicKey

	AgeRecipient string

	// Tags holds 1 to MaxHostTags tag names, sorted, each in the snapshot's
	// Tags and all of one kind.
	Tags []string

	EnrolledAt int64 // Unix seconds
}

// TagKind is the kind of a tag.
type TagKind string

// The two kinds. C2: "kind: protected or delegated".
const (
	Protected TagKind = "protected"
	Delegated TagKind = "delegated"
)

// SnapshotTag is one entry of tags. A delegated tag carries nothing but its
// name and kind, so the other fields are zero on one.
type SnapshotTag struct {
	Name string
	Kind TagKind

	AdminOnly bool

	// StandingAdmins holds admin account names, sorted, each in the
	// snapshot's AdminAccounts.
	StandingAdmins []string

	// AllowedLocalGroups holds local group names, sorted, at most
	// MaxAllowedLocalGroups, none refused, and none when AdminOnly.
	AllowedLocalGroups []string

	// Addons holds add-on names, sorted.
	Addons []string

	// SharedFolders holds the tag's shared folders, sorted by path, none
	// when AdminOnly.
	SharedFolders []SharedFolder

	// NFSExports holds the tag's NFS exports, sorted by name, and
	// NFSMounts its NFS mounts, sorted by path. Neither when AdminOnly.
	NFSExports []NFSExport
	NFSMounts  []NFSMount
}

// SharedFolder is one entry of a protected tag's shared_folders: a folder
// on each of the tag's hosts, owned by root and the group Group, which
// ReadOnlyFor, when set, may read and not write. NeedsMount, when set, is a
// path that must be a mount point before the folder is made. C3, "Shared
// folders".
type SharedFolder struct {
	Path        string
	Group       string
	GID         int64
	NeedsMount  string
	ReadOnlyFor string
	ReadOnlyGID int64
}

// AdminAccount is one entry of admin_accounts. Everything else about the
// account follows from its name and UID (C2, "Identity").
type AdminAccount struct {
	Name string // a username followed by -admin
	UID  int64  // in MinAdminUID to MaxAdminUID

	// Since is the policy_serial of the snapshot that added the account or
	// last reinstated it, from 1 to the snapshot's own.
	Since int64

	// Keys holds 1 to MaxAdminAccountKeys login keys, sorted as the strings
	// a payload holds them as. No key is under two accounts.
	Keys []*sshsig.PublicKey

	// Dotfiles holds the files of the account's home, sorted by Path.
	Dotfiles []SignedDotfile
}

// SignedDotfile is one file an admin account lists for its home (C2,
// "Signed dotfiles").
type SignedDotfile struct {
	Path string // relative: 1 to 8 segments joined by "/"
	Mode int64  // 420 (0644) or 493 (0755)
	Hash Hash   // of the file's bytes
}

// Readers says who reads a secret.
type Readers string

// The two values. C2: "readers: root or group. A third value, signed, is
// reserved for signed reader lists after v1.0. Until it is defined, a
// snapshot that uses it is rejected."
const (
	ReadersRoot  Readers = "root"
	ReadersGroup Readers = "group"
)

// Restart says what a host does to a secret's services when it changes.
type Restart string

// The two values. C2: "restart: manual or auto".
const (
	RestartManual Restart = "manual"
	RestartAuto   Restart = "auto"
)

// SnapshotSecret is one entry of secrets.
type SnapshotSecret struct {
	Name       string
	Generation int64 // at least 1

	// Tags holds 1 or more tag names, sorted, each in the snapshot's Tags.
	Tags []string

	Readers Readers

	// Group and GID name the reader group. Both are set when Readers is
	// ReadersGroup, and neither otherwise.
	Group string
	GID   int64

	// EnvVar and HomeLink are optional, and only when Readers is
	// ReadersGroup.
	EnvVar   string
	HomeLink string

	// Services holds unit names, sorted, at most MaxSecretServices.
	Services []string

	Restart Restart
}

// snapshotRules is how a snapshot payload is decoded: within its size limit,
// printable ASCII only, and a null only as prev. C2, Value rules: "No nulls,
// with one exception: prev in the first snapshot".
var snapshotRules = Rules{MaxBytes: MaxSnapshot, NullMembers: []string{"prev"}}

// The members of each object of the snapshot, from its table.
var (
	snapshotMembers = []string{"domain", "org_id", "epoch", "admins_head", "policy_serial", "prev", "signed_at",
		"hosts", "tags", "admin_accounts", "secrets", "revoked_approvals"}
	hostMembers          = []string{"name", "host_key", "age_recipient", "tags", "enrolled_at"}
	delegatedTagMembers  = []string{"name", "kind"}
	protectedTagMembers  = []string{"name", "kind", "admin_only", "standing_admins", "allowed_local_groups", "addons"}
	protectedTagOptional = []string{"shared_folders", "nfs_exports", "nfs_mounts"}
	sharedFolderMembers  = []string{"path", "group", "gid"}
	sharedFolderOptional = []string{"needs_mount", "read_only_for", "read_only_gid"}
	adminAccountMembers  = []string{"name", "uid", "since", "keys", "dotfiles"}
	signedDotfileMembers = []string{"path", "mode", "hash"}
	secretMembers        = []string{"name", "generation", "tags", "readers", "services", "restart"}
	secretOptional       = []string{"group", "gid", "env_var", "home_link"}
)

// ParseSnapshot reads the payload of a privileged snapshot and checks it
// against every row of the table under "Privileged snapshot" in C2: step 8's
// "It must obey its table".
//
// It enforces the size limit and the value rules, with printable ASCII only
// and a null only as prev, and then the table, row by row. The rules that
// compare the snapshot with something else, its org_id with the pinned one,
// its epoch and admins_head with the head, and its prev and policy_serial
// with the snapshot before it, are the callers' (see SnapshotCheck).
//
// A host does not require canonical form, so neither does this (C2, Value
// rules). The snapshot's Hash is of the bytes as they were given.
func ParseSnapshot(payload []byte) (*Snapshot, error) {
	obj, err := Decode(payload, snapshotRules)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPayload, err)
	}
	s, err := snapshotFrom(obj)
	if err != nil {
		return nil, err
	}
	s.Hash = HashOf(payload)
	return s, nil
}

// snapshotFrom reads the table from a payload that Decode accepted. The
// header is read in the order of the table. The lists are read so that each
// list another refers to is known first: admin_accounts before tags, and tags
// before hosts and secrets.
func snapshotFrom(obj Object) (*Snapshot, error) {
	if err := obj.CheckMembers(snapshotMembers, nil); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMembers, err)
	}
	s := new(Snapshot)

	// domain: "bunkhouse-privileged-policy-v1".
	domain, err := tableString(obj, "domain")
	if err != nil {
		return nil, err
	}
	if domain != SnapshotDomain {
		return nil, fmt.Errorf("%w: it is %s, and a snapshot has %s", ErrDomain, quote(domain), SnapshotDomain)
	}

	// org_id: "org id, equal to the pinned one". The comparison is the
	// caller's.
	if s.OrgID, err = tableString(obj, "org_id"); err != nil {
		return nil, err
	}
	if !isOrgID(s.OrgID) {
		return nil, fmt.Errorf("%w: %s does not match ^org-[a-z0-9]{10}$", ErrOrgID, quote(s.OrgID))
	}

	// epoch: "integer, equal to the head's". The head's epoch is at least
	// 1, so 0 can equal no head's and is refused here already.
	if s.Epoch, err = tableInt(obj, "epoch"); err != nil {
		return nil, err
	}
	if s.Epoch < 1 {
		return nil, fmt.Errorf("%w: it is %d", ErrEpoch, s.Epoch)
	}

	// admins_head: "hash of the admins record the snapshot was signed
	// under". That it is the head's is the caller's to check.
	head, err := tableString(obj, "admins_head")
	if err != nil {
		return nil, err
	}
	if s.AdminsHead, err = ParseHash(head); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrAdminsHead, quote(head), err)
	}

	// policy_serial: "integer, at least 1".
	if s.PolicySerial, err = tableInt(obj, "policy_serial"); err != nil {
		return nil, err
	}
	if s.PolicySerial < 1 {
		return nil, fmt.Errorf("%w: it is %d", ErrPolicySerial, s.PolicySerial)
	}

	// prev: "Null in the first snapshot, numbered 1, and a hash in every
	// other." The first snapshot is the one numbered 1, so a null goes with
	// 1 and a hash with every other number.
	if s.Prev, err = prevOf(obj, s.PolicySerial); err != nil {
		return nil, err
	}

	// signed_at: "Unix seconds when it was signed. Hosts only display it."
	if s.SignedAt, err = tableInt(obj, "signed_at"); err != nil {
		return nil, err
	}

	if s.AdminAccounts, err = adminAccountsFrom(obj, s.PolicySerial); err != nil {
		return nil, err
	}
	if s.Tags, err = snapshotTagsFrom(obj, s.AdminAccounts); err != nil {
		return nil, err
	}
	kinds := make(map[string]TagKind, len(s.Tags))
	for _, tag := range s.Tags {
		kinds[tag.Name] = tag.Kind
	}
	if s.Hosts, err = snapshotHostsFrom(obj, kinds); err != nil {
		return nil, err
	}
	if s.Secrets, err = snapshotSecretsFrom(obj, kinds); err != nil {
		return nil, err
	}

	// revoked_approvals: "approval ids, sorted, no duplicates".
	revoked, err := tableArray(obj, "revoked_approvals")
	if err != nil {
		return nil, err
	}
	if s.RevokedApprovals, err = sortedStrings(revoked, "revoked_approvals", checkApprovalID); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRevokedApprovals, err)
	}
	return s, nil
}

// prevOf reads prev for a snapshot numbered serial: null when serial is 1,
// and a hash otherwise. It returns the zero Hash for the null.
func prevOf(obj Object, serial int64) (Hash, error) {
	v, _ := obj.Get("prev")
	switch v := v.(type) {
	case Null:
		if serial != 1 {
			return Hash{}, fmt.Errorf("%w: prev is null and policy_serial is %d", ErrSnapshotPrev, serial)
		}
		return Hash{}, nil
	case String:
		if serial == 1 {
			return Hash{}, fmt.Errorf("%w: the snapshot numbered 1 has a prev", ErrSnapshotPrev)
		}
		h, err := ParseHash(string(v))
		if err != nil {
			return Hash{}, fmt.Errorf("%w: %s: %v", ErrSnapshotPrev, quote(string(v)), err)
		}
		return h, nil
	}
	return Hash{}, fmt.Errorf("%w: prev: want a string or a null, and this is %s", ErrValueKind, kindOf(v))
}

// adminAccountsFrom reads admin_accounts and its rows. serial is the
// snapshot's policy_serial, which bounds since.
func adminAccountsFrom(obj Object, serial int64) ([]AdminAccount, error) {
	// admin_accounts: "sorted by name. No two share a uid."
	entries, err := tableArray(obj, "admin_accounts")
	if err != nil {
		return nil, err
	}
	var accounts []AdminAccount
	uids := make(map[int64]string, len(entries))
	keys := make(map[string]string) // each key as a payload holds it, and its account
	for i, entry := range entries {
		at := "admin_accounts[" + strconv.Itoa(i) + "]"
		member, err := tableElement(entry, at, adminAccountMembers...)
		if err != nil {
			return nil, err
		}
		var a AdminAccount

		// admin_accounts[].name: "admin account name".
		if a.Name, err = tableString(member, "name"); err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		if err := checkAdminAccount(a.Name); err != nil {
			return nil, fmt.Errorf("%w: %s.name is %s: %v", ErrAdminAccounts, at, quote(a.Name), err)
		}
		if i > 0 && a.Name <= accounts[i-1].Name {
			return nil, fmt.Errorf("%w: %s.name is %s, after %s: admin_accounts is sorted by name", ErrAdminAccounts, at, quote(a.Name), quote(accounts[i-1].Name))
		}

		// admin_accounts[].uid: "integer in 25000-39999". "No two share a
		// uid."
		if a.UID, err = tableInt(member, "uid"); err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		if a.UID < MinAdminUID || a.UID > MaxAdminUID {
			return nil, fmt.Errorf("%w: %s.uid is %d, outside 25000-39999", ErrAdminAccounts, at, a.UID)
		}
		if other, twice := uids[a.UID]; twice {
			return nil, fmt.Errorf("%w: %s.uid is %d, which is also the uid of %s", ErrAdminAccounts, at, a.UID, quote(other))
		}
		uids[a.UID] = a.Name

		// admin_accounts[].since: "integer from 1 to the snapshot's
		// policy_serial".
		if a.Since, err = tableInt(member, "since"); err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		if a.Since < 1 || a.Since > serial {
			return nil, fmt.Errorf("%w: %s.since is %d, outside 1 to the policy_serial %d", ErrAdminAccounts, at, a.Since, serial)
		}

		// admin_accounts[].keys: "1 to 8 SSH keys of the login types,
		// sorted. A key appears under one account only."
		texts, err := tableArray(member, "keys")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		if len(texts) < 1 || len(texts) > MaxAdminAccountKeys {
			return nil, fmt.Errorf("%w: %s.keys holds %d, and an admin account has 1 to %d", ErrAdminAccounts, at, len(texts), MaxAdminAccountKeys)
		}
		for j, v := range texts {
			at := at + ".keys[" + strconv.Itoa(j) + "]"
			text, ok := v.(String)
			if !ok {
				return nil, fmt.Errorf("%w: %s: want a string, and this is %s", ErrValueKind, at, kindOf(v))
			}
			key, err := parseLoginKey(string(text))
			if err != nil {
				return nil, fmt.Errorf("%w: %s: %w", ErrAdminAccounts, at, err)
			}
			if j > 0 && string(text) <= a.Keys[j-1].String() {
				return nil, fmt.Errorf("%w: %s (%s) does not come after the key before it: keys are sorted", ErrAdminAccounts, at, key.Fingerprint())
			}
			if holder, twice := keys[string(text)]; twice {
				return nil, fmt.Errorf("%w: %s (%s) is also a key of %s: a key appears under one account only", ErrAdminAccounts, at, key.Fingerprint(), quote(holder))
			}
			keys[string(text)] = a.Name
			a.Keys = append(a.Keys, key)
		}

		if a.Dotfiles, err = signedDotfilesFrom(member, at); err != nil {
			return nil, err
		}
		accounts = append(accounts, a)
	}
	return accounts, nil
}

// refusedDotfiles are the paths an admin account's dotfiles may not have. C2,
// admin_accounts[].dotfiles: "neither .ssh/authorized_keys nor
// .ssh/authorized_keys2". The account accepts policy keys only.
var refusedDotfiles = []string{".ssh/authorized_keys", ".ssh/authorized_keys2"}

// signedDotfilesFrom reads the row admin_accounts[].dotfiles of the account
// at at: "sorted by path, at most 32 entries, may be empty. Each entry has
// path (under the rule for dotfiles.files in the outer payload, and neither
// .ssh/authorized_keys nor .ssh/authorized_keys2), mode (420 or 493) and hash
// (the hash of the file's bytes)."
func signedDotfilesFrom(account Object, at string) ([]SignedDotfile, error) {
	entries, err := tableArray(account, "dotfiles")
	if err != nil {
		return nil, fmt.Errorf("%s: %w", at, err)
	}
	if len(entries) > MaxSignedDotfiles {
		return nil, fmt.Errorf("%w: %s.dotfiles holds %d, over the limit of %d", ErrAdminAccounts, at, len(entries), MaxSignedDotfiles)
	}
	var files []SignedDotfile
	for i, entry := range entries {
		at := at + ".dotfiles[" + strconv.Itoa(i) + "]"
		member, err := tableElement(entry, at, signedDotfileMembers...)
		if err != nil {
			return nil, err
		}
		var f SignedDotfile
		if f.Path, err = tableString(member, "path"); err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		if err := checkRelativePath(f.Path, 8); err != nil {
			return nil, fmt.Errorf("%w: %s.path: %v", ErrAdminAccounts, at, err)
		}
		if slices.Contains(refusedDotfiles, f.Path) {
			return nil, fmt.Errorf("%w: %s.path is %s, which an admin account's dotfiles may not be: the account accepts policy keys only", ErrAdminAccounts, at, quote(f.Path))
		}
		if i > 0 && f.Path <= files[i-1].Path {
			return nil, fmt.Errorf("%w: %s.path is %s, after %s: dotfiles is sorted by path", ErrAdminAccounts, at, quote(f.Path), quote(files[i-1].Path))
		}
		if f.Mode, err = tableInt(member, "mode"); err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		if f.Mode != 0o644 && f.Mode != 0o755 {
			return nil, fmt.Errorf("%w: %s.mode is %d, and a mode is 420 or 493", ErrAdminAccounts, at, f.Mode)
		}
		text, err := tableString(member, "hash")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		if f.Hash, err = ParseHash(text); err != nil {
			return nil, fmt.Errorf("%w: %s.hash is %s: %v", ErrAdminAccounts, at, quote(text), err)
		}
		files = append(files, f)
	}
	return files, nil
}

// snapshotTagsFrom reads tags and its rows. accounts are the snapshot's admin
// accounts, which standing_admins refers to.
func snapshotTagsFrom(obj Object, accounts []AdminAccount) ([]SnapshotTag, error) {
	// tags: "sorted by name".
	entries, err := tableArray(obj, "tags")
	if err != nil {
		return nil, err
	}
	isAccount := make(map[string]bool, len(accounts))
	for _, a := range accounts {
		isAccount[a.Name] = true
	}
	var tags []SnapshotTag
	for i, entry := range entries {
		at := "tags[" + strconv.Itoa(i) + "]"
		member, ok := entry.(Object)
		if !ok {
			return nil, fmt.Errorf("%w: %s: want an object, and this is %s", ErrValueKind, at, kindOf(entry))
		}
		// The members depend on kind, so kind is read first. A tag without
		// kind fails CheckMembers below, and one whose kind is not a string
		// fails as the wrong kind of value.
		var t SnapshotTag
		v, _ := member.Get("kind")
		if kind, ok := v.(String); ok {
			// tags[].kind: "protected or delegated".
			t.Kind = TagKind(kind)
			if t.Kind != Protected && t.Kind != Delegated {
				return nil, fmt.Errorf("%w: %s.kind is %s, and a kind is protected or delegated", ErrSnapshotTags, at, quote(string(kind)))
			}
		}
		// tags[].admin_only and the three lists: "Required on a protected
		// tag, absent on a delegated one."
		want, optional := protectedTagMembers, protectedTagOptional
		if t.Kind == Delegated {
			want, optional = delegatedTagMembers, nil
		}
		if err := member.CheckMembers(want, optional); err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrMembers, at, err)
		}
		if _, err := tableString(member, "kind"); err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}

		// tags[].name: "tag name".
		if t.Name, err = tableString(member, "name"); err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		if err := names.TagHostSecret(t.Name); err != nil {
			return nil, fmt.Errorf("%w: %s.name is %s: %v", ErrSnapshotTags, at, quote(t.Name), err)
		}
		if i > 0 && t.Name <= tags[i-1].Name {
			return nil, fmt.Errorf("%w: %s.name is %s, after %s: tags is sorted by name", ErrSnapshotTags, at, quote(t.Name), quote(tags[i-1].Name))
		}

		if t.Kind == Protected {
			if err := protectedTagFrom(member, at, &t, isAccount); err != nil {
				return nil, err
			}
		}
		tags = append(tags, t)
	}
	// tags[].nfs_mounts: "from names a tag in tags of the same kind that
	// has an export of that name."
	mounts, exports, kinds := map[string][]NFSMount{}, map[string][]NFSExport{}, map[string]TagKind{}
	for _, t := range tags {
		mounts[t.Name], exports[t.Name], kinds[t.Name] = t.NFSMounts, t.NFSExports, t.Kind
	}
	if err := CheckNFSMounts(mounts, exports, kinds); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSnapshotTags, err)
	}
	return tags, nil
}

// protectedTagFrom reads the members that only a protected tag has.
func protectedTagFrom(member Object, at string, t *SnapshotTag, isAccount map[string]bool) error {
	// tags[].admin_only: "boolean".
	v, _ := member.Get("admin_only")
	adminOnly, ok := v.(Bool)
	if !ok {
		return fmt.Errorf("%w: %s.admin_only: want a boolean, and this is %s", ErrValueKind, at, kindOf(v))
	}
	t.AdminOnly = bool(adminOnly)

	// tags[].standing_admins: "admin account names, sorted, each in
	// admin_accounts. May be empty."
	list, err := tableArray(member, "standing_admins")
	if err != nil {
		return fmt.Errorf("%s: %w", at, err)
	}
	if t.StandingAdmins, err = sortedStrings(list, at+".standing_admins", func(s string) error {
		if !isAccount[s] {
			return errors.New("is not in admin_accounts")
		}
		return nil
	}); err != nil {
		return fmt.Errorf("%w: %w", ErrSnapshotTags, err)
	}

	// tags[].allowed_local_groups: "local group names, sorted, at most 16.
	// None is a refused local group. Empty when admin_only is true."
	if list, err = tableArray(member, "allowed_local_groups"); err != nil {
		return fmt.Errorf("%s: %w", at, err)
	}
	if len(list) > MaxAllowedLocalGroups {
		return fmt.Errorf("%w: %s.allowed_local_groups holds %d, over the limit of %d", ErrSnapshotTags, at, len(list), MaxAllowedLocalGroups)
	}
	if t.AdminOnly && len(list) > 0 {
		return fmt.Errorf("%w: %s.allowed_local_groups is not empty, and the tag is admin_only", ErrSnapshotTags, at)
	}
	if t.AllowedLocalGroups, err = sortedStrings(list, at+".allowed_local_groups", func(s string) error {
		if err := names.LocalGroup(s); err != nil {
			return err
		}
		if names.RefusedLocalGroup(s) {
			return errors.New("is a refused local group (C1, Names)")
		}
		return nil
	}); err != nil {
		return fmt.Errorf("%w: %w", ErrSnapshotTags, err)
	}

	// tags[].addons: "add-on names, sorted. May be empty."
	if list, err = tableArray(member, "addons"); err != nil {
		return fmt.Errorf("%s: %w", at, err)
	}
	if t.Addons, err = sortedStrings(list, at+".addons", checkAddon); err != nil {
		return fmt.Errorf("%w: %w", ErrSnapshotTags, err)
	}

	// tags[].nfs_exports and tags[].nfs_mounts: "optional ... left out
	// when the tag has none. Absent when admin_only is true."
	for _, key := range []string{"nfs_exports", "nfs_mounts"} {
		v, ok := member.Get(key)
		if !ok {
			continue
		}
		if t.AdminOnly {
			return fmt.Errorf("%w: %s has %s, and the tag is admin_only", ErrSnapshotTags, at, key)
		}
		if key == "nfs_exports" {
			t.NFSExports, err = ParseNFSExports(v, at+"."+key)
		} else {
			t.NFSMounts, err = ParseNFSMounts(v, at+"."+key)
		}
		if err != nil {
			return fmt.Errorf("%w: %w", ErrSnapshotTags, err)
		}
	}

	// tags[].shared_folders: "optional: sorted by path, 1 to 16 entries,
	// left out when the tag has none. Absent when admin_only is true."
	if _, ok := member.Get("shared_folders"); !ok {
		return nil
	}
	if list, err = tableArray(member, "shared_folders"); err != nil {
		return fmt.Errorf("%s: %w", at, err)
	}
	if len(list) < 1 || len(list) > names.MaxSharedFolders {
		return fmt.Errorf("%w: %s.shared_folders holds %d, and it holds 1 to %d, left out when the tag has none", ErrSnapshotTags, at, len(list), names.MaxSharedFolders)
	}
	if t.AdminOnly {
		return fmt.Errorf("%w: %s has shared_folders, and the tag is admin_only", ErrSnapshotTags, at)
	}
	for i, v := range list {
		fat := at + ".shared_folders[" + strconv.Itoa(i) + "]"
		sf, err := sharedFolderFrom(v, fat)
		if err != nil {
			return err
		}
		if i > 0 {
			prev := t.SharedFolders[i-1].Path
			if sf.Path <= prev {
				return fmt.Errorf("%w: %s.path is %s, after %s: shared_folders is sorted by path", ErrSnapshotTags, fat, quote(sf.Path), quote(prev))
			}
		}
		// "No path is another's or inside another's." Sorted, a path that
		// another is inside is one of those before it.
		for _, other := range t.SharedFolders {
			if strings.HasPrefix(sf.Path, other.Path+"/") {
				return fmt.Errorf("%w: %s.path is %s, inside %s", ErrSnapshotTags, fat, quote(sf.Path), quote(other.Path))
			}
		}
		t.SharedFolders = append(t.SharedFolders, sf)
	}
	return nil
}

// sharedFolderFrom reads one entry of a tag's shared_folders. C2: "path (a
// shared folder path, C1), group and gid (a group name and an integer in
// 40100-59999), needs_mount (optional: a path that is the folder or a
// directory above it), read_only_for and read_only_gid (optional, both or
// neither: another group and its GID)".
func sharedFolderFrom(v Value, at string) (SharedFolder, error) {
	member, ok := v.(Object)
	if !ok {
		return SharedFolder{}, fmt.Errorf("%w: %s: want an object, and this is %s", ErrValueKind, at, kindOf(v))
	}
	if err := member.CheckMembers(sharedFolderMembers, sharedFolderOptional); err != nil {
		return SharedFolder{}, fmt.Errorf("%w: %s: %v", ErrMembers, at, err)
	}
	var sf SharedFolder
	var err error
	if sf.Path, err = tableString(member, "path"); err != nil {
		return sf, fmt.Errorf("%s: %w", at, err)
	}
	if err := names.SharedFolder(sf.Path); err != nil {
		return sf, fmt.Errorf("%w: %s.path is %s: %v", ErrSnapshotTags, at, quote(sf.Path), err)
	}
	if sf.Group, sf.GID, err = folderGroup(member, at, "group", "gid"); err != nil {
		return sf, err
	}
	if _, ok := member.Get("needs_mount"); ok {
		if sf.NeedsMount, err = tableString(member, "needs_mount"); err != nil {
			return sf, fmt.Errorf("%s: %w", at, err)
		}
		if err := names.NeedsMount(sf.NeedsMount, sf.Path); err != nil {
			return sf, fmt.Errorf("%w: %s.needs_mount is %s: %v", ErrSnapshotTags, at, quote(sf.NeedsMount), err)
		}
	}
	_, hasRO := member.Get("read_only_for")
	_, hasROGID := member.Get("read_only_gid")
	if hasRO != hasROGID {
		return sf, fmt.Errorf("%w: %s has one of read_only_for and read_only_gid, which come both or neither", ErrSnapshotTags, at)
	}
	if hasRO {
		if sf.ReadOnlyFor, sf.ReadOnlyGID, err = folderGroup(member, at, "read_only_for", "read_only_gid"); err != nil {
			return sf, err
		}
		if sf.ReadOnlyFor == sf.Group || sf.ReadOnlyGID == sf.GID {
			return sf, fmt.Errorf("%w: %s: read_only_for is the folder's own group", ErrSnapshotTags, at)
		}
	}
	return sf, nil
}

// folderGroup reads a group name and its GID from the members name and gid.
func folderGroup(member Object, at, name, gid string) (string, int64, error) {
	group, err := tableString(member, name)
	if err != nil {
		return "", 0, fmt.Errorf("%s: %w", at, err)
	}
	if err := names.Group(group); err != nil {
		return "", 0, fmt.Errorf("%w: %s.%s is %s: %v", ErrSnapshotTags, at, name, quote(group), err)
	}
	id, err := tableInt(member, gid)
	if err != nil {
		return "", 0, fmt.Errorf("%s: %w", at, err)
	}
	if id < MinReaderGID || id > MaxReaderGID {
		return "", 0, fmt.Errorf("%w: %s.%s is %d, outside 40100-59999", ErrSnapshotTags, at, gid, id)
	}
	return group, id, nil
}

// snapshotHostsFrom reads hosts and its rows. kinds holds the kind of each tag
// of the snapshot.
func snapshotHostsFrom(obj Object, kinds map[string]TagKind) ([]SnapshotHost, error) {
	// hosts: "sorted by name. No two share a host_key or an age_recipient."
	entries, err := tableArray(obj, "hosts")
	if err != nil {
		return nil, err
	}
	var hosts []SnapshotHost
	keys := make(map[string]string, len(entries))       // the 32 bytes, and the host
	recipients := make(map[string]string, len(entries)) // the recipient, and the host
	for i, entry := range entries {
		at := "hosts[" + strconv.Itoa(i) + "]"
		member, err := tableElement(entry, at, hostMembers...)
		if err != nil {
			return nil, err
		}
		var h SnapshotHost

		// hosts[].name: "host name".
		if h.Name, err = tableString(member, "name"); err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		if err := names.TagHostSecret(h.Name); err != nil {
			return nil, fmt.Errorf("%w: %s.name is %s: %v", ErrSnapshotHosts, at, quote(h.Name), err)
		}
		if i > 0 && h.Name <= hosts[i-1].Name {
			return nil, fmt.Errorf("%w: %s.name is %s, after %s: hosts is sorted by name", ErrSnapshotHosts, at, quote(h.Name), quote(hosts[i-1].Name))
		}

		// hosts[].host_key: "host key", which "is ed25519: and an Ed25519
		// key".
		text, err := tableString(member, "host_key")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		if h.HostKey, err = parseHostKey(text); err != nil {
			return nil, fmt.Errorf("%w: %s.host_key is %s: %v", ErrSnapshotHosts, at, quote(text), err)
		}
		if other, twice := keys[string(h.HostKey)]; twice {
			return nil, fmt.Errorf("%w: %s.host_key is also the host key of %s", ErrSnapshotHosts, at, quote(other))
		}
		keys[string(h.HostKey)] = h.Name

		// hosts[].age_recipient: "age recipient".
		if h.AgeRecipient, err = tableString(member, "age_recipient"); err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		if err := checkAgeRecipient(h.AgeRecipient); err != nil {
			return nil, fmt.Errorf("%w: %s.age_recipient is %s: %v", ErrSnapshotHosts, at, quote(h.AgeRecipient), err)
		}
		if other, twice := recipients[h.AgeRecipient]; twice {
			return nil, fmt.Errorf("%w: %s.age_recipient is also the age recipient of %s", ErrSnapshotHosts, at, quote(other))
		}
		recipients[h.AgeRecipient] = h.Name

		// hosts[].tags: "1 to 16 tag names, sorted. Each is in tags, and all
		// have the same kind."
		list, err := tableArray(member, "tags")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		if len(list) < 1 || len(list) > MaxHostTags {
			return nil, fmt.Errorf("%w: %s.tags holds %d, and a host has 1 to %d", ErrSnapshotHosts, at, len(list), MaxHostTags)
		}
		if h.Tags, err = sortedStrings(list, at+".tags", tagIn(kinds)); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSnapshotHosts, err)
		}
		for _, tag := range h.Tags[1:] {
			if kinds[tag] != kinds[h.Tags[0]] {
				return nil, fmt.Errorf("%w: %s.tags has %s, which is %s, and %s, which is %s: a host's tags are of one kind",
					ErrSnapshotHosts, at, quote(h.Tags[0]), kinds[h.Tags[0]], quote(tag), kinds[tag])
			}
		}

		// hosts[].enrolled_at: "Unix seconds".
		if h.EnrolledAt, err = tableInt(member, "enrolled_at"); err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		hosts = append(hosts, h)
	}
	return hosts, nil
}

// snapshotSecretsFrom reads secrets and its rows. kinds holds the kind of
// each tag of the snapshot.
func snapshotSecretsFrom(obj Object, kinds map[string]TagKind) ([]SnapshotSecret, error) {
	// secrets: "sorted by name".
	entries, err := tableArray(obj, "secrets")
	if err != nil {
		return nil, err
	}
	var secrets []SnapshotSecret
	for i, entry := range entries {
		at := "secrets[" + strconv.Itoa(i) + "]"
		member, ok := entry.(Object)
		if !ok {
			return nil, fmt.Errorf("%w: %s: want an object, and this is %s", ErrValueKind, at, kindOf(entry))
		}
		if err := member.CheckMembers(secretMembers, secretOptional); err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrMembers, at, err)
		}
		var s SnapshotSecret

		// secrets[].name: "secret name".
		if s.Name, err = tableString(member, "name"); err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		if err := names.TagHostSecret(s.Name); err != nil {
			return nil, fmt.Errorf("%w: %s.name is %s: %v", ErrSnapshotSecrets, at, quote(s.Name), err)
		}
		if i > 0 && s.Name <= secrets[i-1].Name {
			return nil, fmt.Errorf("%w: %s.name is %s, after %s: secrets is sorted by name", ErrSnapshotSecrets, at, quote(s.Name), quote(secrets[i-1].Name))
		}

		// secrets[].generation: "integer, at least 1".
		if s.Generation, err = tableInt(member, "generation"); err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		if s.Generation < 1 {
			return nil, fmt.Errorf("%w: %s.generation is %d, and it is at least 1", ErrSnapshotSecrets, at, s.Generation)
		}

		// secrets[].tags: "1 or more tag names, sorted, each in tags".
		list, err := tableArray(member, "tags")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		if len(list) < 1 {
			return nil, fmt.Errorf("%w: %s.tags is empty, and a secret has 1 or more tags", ErrSnapshotSecrets, at)
		}
		if s.Tags, err = sortedStrings(list, at+".tags", tagIn(kinds)); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSnapshotSecrets, err)
		}

		// secrets[].readers: "root or group. A third value, signed, is
		// reserved ... a snapshot that uses it is rejected."
		readers, err := tableString(member, "readers")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		s.Readers = Readers(readers)
		switch s.Readers {
		case ReadersRoot, ReadersGroup:
		case "signed":
			return nil, fmt.Errorf("%w: %s.readers is signed, which is reserved and not yet defined", ErrSnapshotSecrets, at)
		default:
			return nil, fmt.Errorf("%w: %s.readers is %s, and readers is root or group", ErrSnapshotSecrets, at, quote(readers))
		}
		if err := readerGroupFrom(member, at, &s); err != nil {
			return nil, err
		}

		// secrets[].services: "unit names, sorted, at most 16. May be empty.
		// Allowed with either value of readers."
		if list, err = tableArray(member, "services"); err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		if len(list) > MaxSecretServices {
			return nil, fmt.Errorf("%w: %s.services holds %d, over the limit of %d", ErrSnapshotSecrets, at, len(list), MaxSecretServices)
		}
		if s.Services, err = sortedStrings(list, at+".services", checkUnitName); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSnapshotSecrets, err)
		}

		// secrets[].restart: "manual or auto".
		restart, err := tableString(member, "restart")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", at, err)
		}
		s.Restart = Restart(restart)
		if s.Restart != RestartManual && s.Restart != RestartAuto {
			return nil, fmt.Errorf("%w: %s.restart is %s, and restart is manual or auto", ErrSnapshotSecrets, at, quote(restart))
		}
		secrets = append(secrets, s)
	}
	return secrets, nil
}

// readerGroupFrom reads the members of a secret that depend on readers:
// group, gid, env_var and home_link.
func readerGroupFrom(member Object, at string, s *SnapshotSecret) error {
	_, hasGroup := member.Get("group")
	_, hasGID := member.Get("gid")
	_, hasEnvVar := member.Get("env_var")
	_, hasHomeLink := member.Get("home_link")
	if s.Readers != ReadersGroup {
		// "Both required when readers is group, both absent otherwise."
		// env_var and home_link: "allowed only when readers is group".
		for _, name := range secretOptional {
			if _, present := member.Get(name); present {
				return fmt.Errorf("%w: %s has %s, and readers is %s", ErrSnapshotSecrets, at, name, s.Readers)
			}
		}
		return nil
	}
	if !hasGroup || !hasGID {
		return fmt.Errorf("%w: %s has readers group and lacks group or gid, which are both required then", ErrSnapshotSecrets, at)
	}

	// secrets[].group, secrets[].gid: "group name and an integer in
	// 40100-59999".
	var err error
	if s.Group, err = tableString(member, "group"); err != nil {
		return fmt.Errorf("%s: %w", at, err)
	}
	if err := names.Group(s.Group); err != nil {
		return fmt.Errorf("%w: %s.group is %s: %v", ErrSnapshotSecrets, at, quote(s.Group), err)
	}
	if s.GID, err = tableInt(member, "gid"); err != nil {
		return fmt.Errorf("%s: %w", at, err)
	}
	if s.GID < MinReaderGID || s.GID > MaxReaderGID {
		return fmt.Errorf("%w: %s.gid is %d, outside 40100-59999", ErrSnapshotSecrets, at, s.GID)
	}

	// secrets[].env_var, secrets[].home_link: "optional", each following
	// "the rule for that field in C1". "An optional member is left out
	// when unused. It is never present with an empty string", which both
	// rules refuse.
	if hasEnvVar {
		if s.EnvVar, err = tableString(member, "env_var"); err != nil {
			return fmt.Errorf("%s: %w", at, err)
		}
		if err := checkEnvVar(s.EnvVar); err != nil {
			return fmt.Errorf("%w: %s.env_var is %s: %v", ErrSnapshotSecrets, at, quote(s.EnvVar), err)
		}
	}
	if hasHomeLink {
		if s.HomeLink, err = tableString(member, "home_link"); err != nil {
			return fmt.Errorf("%s: %w", at, err)
		}
		if err := checkRelativePath(s.HomeLink, 4); err != nil {
			return fmt.Errorf("%w: %s.home_link: %v", ErrSnapshotSecrets, at, err)
		}
	}
	return nil
}

// Payload returns the payload of s: the canonical bytes that admins sign for
// it. It fails if s breaks the table, so that no tool signs a snapshot a host
// would refuse. C2, Value rules: "a tool refuses to sign bytes that are not
// canonical".
//
// The Hash field is not read. The hash of the snapshot is the hash of the
// bytes this returns.
func (s *Snapshot) Payload() ([]byte, error) {
	// The snapshot numbered 1 has a null prev, and every other a hash. A
	// Prev that contradicts the number is a mistake of the caller's, and is
	// not dropped or invented without a word.
	var prev Value = String(s.Prev.String())
	switch {
	case s.PolicySerial == 1 && s.Prev != Hash{}:
		return nil, fmt.Errorf("%w: the snapshot numbered 1 has a prev", ErrSnapshotPrev)
	case s.PolicySerial == 1:
		prev = Null{}
	case s.Prev == Hash{}:
		return nil, fmt.Errorf("%w: policy_serial is %d and there is no prev", ErrSnapshotPrev, s.PolicySerial)
	}

	hosts := make(Array, 0, len(s.Hosts))
	for _, h := range s.Hosts {
		hosts = append(hosts, Object{
			{Name: "age_recipient", Value: String(h.AgeRecipient)},
			{Name: "enrolled_at", Value: Int(h.EnrolledAt)},
			{Name: "host_key", Value: String(hostKeyPrefix + EncodeBase64(h.HostKey))},
			{Name: "name", Value: String(h.Name)},
			{Name: "tags", Value: stringsValue(h.Tags)},
		})
	}

	tags := make(Array, 0, len(s.Tags))
	for _, t := range s.Tags {
		obj := Object{
			{Name: "kind", Value: String(t.Kind)},
			{Name: "name", Value: String(t.Name)},
		}
		// The members of a protected tag are written whenever there is
		// anything to write, so that a delegated tag that carries them is
		// refused by the parse below rather than losing them.
		if t.Kind != Delegated || t.AdminOnly || len(t.StandingAdmins)+len(t.AllowedLocalGroups)+len(t.Addons)+len(t.SharedFolders)+len(t.NFSExports)+len(t.NFSMounts) > 0 {
			obj = append(obj,
				Member{Name: "addons", Value: stringsValue(t.Addons)},
				Member{Name: "admin_only", Value: Bool(t.AdminOnly)},
				Member{Name: "allowed_local_groups", Value: stringsValue(t.AllowedLocalGroups)},
				Member{Name: "standing_admins", Value: stringsValue(t.StandingAdmins)})
		}
		// shared_folders is left out when the tag has none.
		if len(t.SharedFolders) > 0 {
			folders := make(Array, 0, len(t.SharedFolders))
			for _, sf := range t.SharedFolders {
				f := Object{
					{Name: "gid", Value: Int(sf.GID)},
					{Name: "group", Value: String(sf.Group)},
					{Name: "path", Value: String(sf.Path)},
				}
				if sf.NeedsMount != "" {
					f = append(f, Member{Name: "needs_mount", Value: String(sf.NeedsMount)})
				}
				if sf.ReadOnlyFor != "" || sf.ReadOnlyGID != 0 {
					f = append(f, Member{Name: "read_only_for", Value: String(sf.ReadOnlyFor)}, Member{Name: "read_only_gid", Value: Int(sf.ReadOnlyGID)})
				}
				folders = append(folders, f)
			}
			obj = append(obj, Member{Name: "shared_folders", Value: folders})
		}
		// nfs_exports and nfs_mounts are left out when the tag has none.
		if len(t.NFSExports) > 0 {
			obj = append(obj, Member{Name: "nfs_exports", Value: NFSExportsValue(t.NFSExports)})
		}
		if len(t.NFSMounts) > 0 {
			obj = append(obj, Member{Name: "nfs_mounts", Value: NFSMountsValue(t.NFSMounts)})
		}
		tags = append(tags, obj)
	}

	accounts := make(Array, 0, len(s.AdminAccounts))
	for _, a := range s.AdminAccounts {
		keys := make(Array, 0, len(a.Keys))
		for _, key := range a.Keys {
			keys = append(keys, String(key.String()))
		}
		files := make(Array, 0, len(a.Dotfiles))
		for _, f := range a.Dotfiles {
			files = append(files, Object{
				{Name: "hash", Value: String(f.Hash.String())},
				{Name: "mode", Value: Int(f.Mode)},
				{Name: "path", Value: String(f.Path)},
			})
		}
		accounts = append(accounts, Object{
			{Name: "dotfiles", Value: files},
			{Name: "keys", Value: keys},
			{Name: "name", Value: String(a.Name)},
			{Name: "since", Value: Int(a.Since)},
			{Name: "uid", Value: Int(a.UID)},
		})
	}

	secrets := make(Array, 0, len(s.Secrets))
	for _, sec := range s.Secrets {
		obj := Object{
			{Name: "generation", Value: Int(sec.Generation)},
			{Name: "name", Value: String(sec.Name)},
			{Name: "readers", Value: String(sec.Readers)},
			{Name: "restart", Value: String(sec.Restart)},
			{Name: "services", Value: stringsValue(sec.Services)},
			{Name: "tags", Value: stringsValue(sec.Tags)},
		}
		// As with tags: written whenever set, so that the parse below
		// refuses what does not belong rather than dropping it.
		if sec.Readers == ReadersGroup || sec.Group != "" || sec.GID != 0 {
			obj = append(obj, Member{Name: "gid", Value: Int(sec.GID)}, Member{Name: "group", Value: String(sec.Group)})
		}
		if sec.EnvVar != "" {
			obj = append(obj, Member{Name: "env_var", Value: String(sec.EnvVar)})
		}
		if sec.HomeLink != "" {
			obj = append(obj, Member{Name: "home_link", Value: String(sec.HomeLink)})
		}
		secrets = append(secrets, obj)
	}

	payload, err := Canonical(Object{
		{Name: "admin_accounts", Value: accounts},
		{Name: "admins_head", Value: String(s.AdminsHead.String())},
		{Name: "domain", Value: String(SnapshotDomain)},
		{Name: "epoch", Value: Int(s.Epoch)},
		{Name: "hosts", Value: hosts},
		{Name: "org_id", Value: String(s.OrgID)},
		{Name: "policy_serial", Value: Int(s.PolicySerial)},
		{Name: "prev", Value: prev},
		{Name: "revoked_approvals", Value: stringsValue(s.RevokedApprovals)},
		{Name: "secrets", Value: secrets},
		{Name: "signed_at", Value: Int(s.SignedAt)},
		{Name: "tags", Value: tags},
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPayload, err)
	}
	if _, err := ParseSnapshot(payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// stringsValue returns a list of strings as an array value.
func stringsValue(list []string) Array {
	a := make(Array, 0, len(list))
	for _, s := range list {
		a = append(a, String(s))
	}
	return a
}

// sortedStrings reads an array that is "sorted": strictly increasing strings,
// each passing check. at names the array in errors. It returns nil for an
// empty array.
func sortedStrings(list Array, at string, check func(string) error) ([]string, error) {
	var out []string
	for i, v := range list {
		s, ok := v.(String)
		if !ok {
			return nil, fmt.Errorf("%w: %s[%d]: want a string, and this is %s", ErrValueKind, at, i, kindOf(v))
		}
		if err := check(string(s)); err != nil {
			return nil, fmt.Errorf("%s[%d] is %s: %v", at, i, quote(string(s)), err)
		}
		if i > 0 && string(s) <= out[i-1] {
			return nil, fmt.Errorf("%s[%d] is %s, after %s: the list is sorted, with no duplicates", at, i, quote(string(s)), quote(out[i-1]))
		}
		out = append(out, string(s))
	}
	return out, nil
}

// tagIn returns a check that a string is the name of a tag of kinds.
func tagIn(kinds map[string]TagKind) func(string) error {
	return func(s string) error {
		if _, ok := kinds[s]; !ok {
			return errors.New("is not in tags")
		}
		return nil
	}
}

// parseLoginKey reads an admin account's login key. C2, Encodings: an SSH
// key of one of the four login types, parsed and written out again to the
// same string, and never an Ed25519 point of small order: "The same holds for
// the Ed25519 key inside an SSH key of type ssh-ed25519 or
// sk-ssh-ed25519@openssh.com."
func parseLoginKey(s string) (*sshsig.PublicKey, error) {
	key, err := sshsig.ParsePublicKey(s)
	if err != nil {
		return nil, err
	}
	if point, ok := key.Ed25519(); ok && smallOrder(point) {
		return nil, fmt.Errorf("%s: %w", key.Fingerprint(), ErrAdminKeySmallOrder)
	}
	return key, nil
}

// checkAdminAccount applies the rule for an admin account name, "a person's
// username followed by -admin" (C1, Names), and the reserved prefixes. C2,
// Identity: "A host rejects a snapshot with an admin account name that starts
// with bunkhouse- or systemd-, such as systemd-admin." The rest of C1's
// reserved names are for bunkhouse sign and bunkhouse check.
func checkAdminAccount(s string) error {
	if err := names.AdminAccount(s); err != nil {
		return err
	}
	for _, prefix := range []string{"bunkhouse-", "systemd-"} {
		if strings.HasPrefix(s, prefix) {
			return fmt.Errorf("an account name does not start with %s", prefix)
		}
	}
	return nil
}

const hostKeyPrefix = "ed25519:"

// parseHostKey reads a host key. C2, Value rules: a host key "is ed25519: and
// an Ed25519 key".
func parseHostKey(s string) (ed25519.PublicKey, error) {
	rest, found := strings.CutPrefix(s, hostKeyPrefix)
	if !found {
		return nil, errors.New("a host key is ed25519: and an Ed25519 key")
	}
	return ParseEd25519Key(rest)
}

// checkAgeRecipient applies the rule for an age recipient. C2, Value rules:
// it "matches ^age1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{58}$". Only the pattern
// is checked, as the rule says, and not the checksum.
func checkAgeRecipient(s string) error {
	const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	rest, found := strings.CutPrefix(s, "age1")
	if !found || len(rest) != 58 {
		return errors.New("an age recipient is age1 and 58 characters of bech32")
	}
	for i := 0; i < len(rest); i++ {
		if strings.IndexByte(charset, rest[i]) < 0 {
			return errors.New("an age recipient is age1 and 58 characters of bech32")
		}
	}
	return nil
}

// checkApprovalID applies the rule for an approval id. C2, Value rules: it
// "matches ^apr-[0-9a-hjkmnp-tv-z]{26}$".
func checkApprovalID(s string) error {
	rest, found := strings.CutPrefix(s, "apr-")
	if !found || len(rest) != 26 {
		return errors.New("an approval id is apr- and 26 characters of Crockford's base32 in small letters")
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'z' && c != 'i' && c != 'l' && c != 'o' && c != 'u') {
			return errors.New("an approval id is apr- and 26 characters of Crockford's base32 in small letters")
		}
	}
	return nil
}

// checkAddon applies the rule for an add-on name. C2, Value rules: it
// "matches the pattern and length of a tag name in C1". Any such name is read; a
// host skips an add-on it does not have.
func checkAddon(s string) error {
	return names.Addon(s)
}

// checkUnitName applies the rule for a unit name. C2, Value rules: it
// "matches ^[A-Za-z0-9:_.@-]{1,200}\.service$".
func checkUnitName(s string) error {
	stem, found := strings.CutSuffix(s, ".service")
	if !found || len(stem) < 1 || len(stem) > 200 {
		return errors.New("a unit name is 1 to 200 characters and .service")
	}
	for i := 0; i < len(stem); i++ {
		c := stem[i]
		if !(isAlnum(c) || strings.IndexByte(":_.@-", c) >= 0) {
			return errors.New("a unit name holds letters, digits, colons, underscores, dots, at signs and hyphens before .service")
		}
	}
	return nil
}

// checkEnvVar applies the rule for env_var. C1, secrets/access.yaml:
// "env_var matches ^[A-Z_][A-Z0-9_]{0,63}$, does not start with LD_, and is
// not PATH, HOME, SHELL, USER, LOGNAME, IFS, ENV or BASH_ENV."
func checkEnvVar(s string) error {
	if len(s) < 1 || len(s) > 64 {
		return errors.New("an env_var has 1 to 64 characters")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('A' <= c && c <= 'Z' || c == '_' || i > 0 && '0' <= c && c <= '9') {
			return errors.New("an env_var is a capital letter or underscore, then capital letters, digits and underscores")
		}
	}
	if strings.HasPrefix(s, "LD_") {
		return errors.New("an env_var does not start with LD_")
	}
	switch s {
	case "PATH", "HOME", "SHELL", "USER", "LOGNAME", "IFS", "ENV", "BASH_ENV":
		return errors.New("an env_var is not PATH, HOME, SHELL, USER, LOGNAME, IFS, ENV or BASH_ENV")
	}
	return nil
}

// checkRelativePath applies the rule that a dotfile's path and a home_link
// share, with most segments: "a relative path of 1 to N segments, each
// matching ^[A-Za-z0-9._-]{1,64}$ and none equal to . or ..". N is 8 for a
// dotfile (C2, dotfiles.files) and 4 for a home_link (C1,
// secrets/access.yaml).
//
// The segments are counted before the path is split, so that a long path of
// slashes is refused without a string for each of them.
func checkRelativePath(s string, most int) error {
	if n := strings.Count(s, "/") + 1; n > most {
		return fmt.Errorf("%s has %d segments, and at most %d are allowed", quote(s), n, most)
	}
	for _, segment := range strings.Split(s, "/") {
		if len(segment) < 1 || len(segment) > 64 || segment == "." || segment == ".." {
			return fmt.Errorf("%s is not a relative path: each segment has 1 to 64 characters and none is . or .. alone", quote(s))
		}
		for i := 0; i < len(segment); i++ {
			if c := segment[i]; !(isAlnum(c) || c == '.' || c == '_' || c == '-') {
				return fmt.Errorf("%s holds a character other than letters, digits, dots, underscores and hyphens", quote(s))
			}
		}
	}
	return nil
}

func isAlnum(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
}
