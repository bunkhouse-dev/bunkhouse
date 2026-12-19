// Package derive works out the signed objects from the files of the policy
// directory: the privileged snapshot by the derivation of C2, "Privileged
// snapshot", and the content of an admins record from admins.yaml (C2,
// "Admins chain"). C2: "One algorithm, used by bunkhouse sign to produce the
// snapshot and by bunkhouse check to compare."
//
// It reads a state as package load returns it, people/admin-dotfiles/ (the
// dotfiles of admin_accounts, step 4) and secrets/access.yaml (secrets,
// step 5) included.
//
// It also derives the members of the outer payload that come from the files
// (Outer), for bunkhouse build, and checks a payload against the rules of
// the outer table that refer to the snapshot (CheckAgainst).
//
// It is CLI-only, like everything under internal/policy.
package derive

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
)

// ErrIncomplete: a file the derivation needs did not load, or a value in it
// is missing. Load reports why, as a blocking finding.
var ErrIncomplete = errors.New("derive: a file the derivation needs did not load")

// ErrSinceRule: a SinceRule that cannot be followed: one with both Signed
// and Reinstate, or a Reinstate that names an account the state does not
// have.
var ErrSinceRule = errors.New("derive: the rule for since cannot be followed")

// Record returns the admins record that admins.yaml gives, without the three
// members that are not in the file: version, prev and created_at, which
// bunkhouse sign sets. C2, Encodings: "The tools that read those files parse
// the key in the same way, drop the comment, and write the key into the
// admins record ... in the form above."
//
// The table's rules are applied when the record's payload is made
// (AdminsRecord.Payload), once those three are set.
func Record(a *load.Admins) (*signing.AdminsRecord, error) {
	if a == nil {
		return nil, fmt.Errorf("%w: admins.yaml", ErrIncomplete)
	}
	r := &signing.AdminsRecord{
		OrgID: a.OrgID.V,
		Epoch: a.Epoch.V,
		Quorum: signing.Quorum{
			Admins:     int(a.Quorum.Admins.V),
			Privileged: int(a.Quorum.Privileged.V),
			Approval:   int(a.Quorum.Approval.V),
		},
		TTL:                 signing.TTL{Login: a.TTL.Login.V, Privileged: a.TTL.Privileged.V},
		RequireSecurityKeys: a.RequireSecurityKeys,
	}
	for _, admin := range a.Admins {
		entry := signing.Admin{Name: admin.Name}
		for _, k := range admin.Keys {
			key, err := sshsig.ParsePublicKey(k.String())
			if err != nil {
				return nil, fmt.Errorf("admins.yaml: a key of %s: %w", load.Quote(admin.Name), err)
			}
			entry.Keys = append(entry.Keys, key)
		}
		// admins[].keys: "sorted".
		slices.SortFunc(entry.Keys, func(x, y *sshsig.PublicKey) int { return strings.Compare(x.String(), y.String()) })
		r.Admins = append(r.Admins, entry)
	}
	// admins: "sorted by name".
	slices.SortFunc(r.Admins, func(x, y signing.Admin) int { return strings.Compare(x.Name, y.Name) })
	for _, k := range a.BundleKeys {
		if k.Ed25519.V == nil || k.NotAfter.V.IsZero() {
			return nil, fmt.Errorf("%w: admins.yaml: the bundle key %s", ErrIncomplete, load.Quote(k.Name))
		}
		r.BundleKeys = append(r.BundleKeys, signing.BundleKey{ID: k.Name, Key: k.Ed25519.V, NotAfter: k.NotAfter.V.Unix()})
	}
	// bundle_keys: "sorted by id".
	slices.SortFunc(r.BundleKeys, func(x, y signing.BundleKey) int { return strings.Compare(x.ID, y.ID) })
	return r, nil
}

// SameRecord reports whether two admins records say the same thing, apart
// from version, prev and created_at: whether admins.yaml "matches the last
// record" (C1, check 8).
func SameRecord(a, b *signing.AdminsRecord) bool {
	if a.OrgID != b.OrgID || a.Epoch != b.Epoch || a.Quorum != b.Quorum || a.TTL != b.TTL ||
		a.RequireSecurityKeys != b.RequireSecurityKeys {
		return false
	}
	sameAdmin := func(x, y signing.Admin) bool {
		return x.Name == y.Name && slices.EqualFunc(x.Keys, y.Keys, func(k, l *sshsig.PublicKey) bool { return k.String() == l.String() })
	}
	sameKey := func(x, y signing.BundleKey) bool {
		return x.ID == y.ID && x.Key.Equal(y.Key) && x.NotAfter == y.NotAfter
	}
	return slices.EqualFunc(a.Admins, b.Admins, sameAdmin) && slices.EqualFunc(a.BundleKeys, b.BundleKeys, sameKey)
}

// SinceRule says where each admin account's since comes from. C2, step 4:
// "since has no source file. For an account that the snapshot named by prev
// already has, it is copied from there. For an account that it does not
// have, and for an account that is being reinstated, it is the
// policy_serial of the snapshot being written."
//
// The zero SinceRule is authoring with no reinstatement: since is copied
// from base for every account base has, and is the new policy_serial for
// every other.
type SinceRule struct {
	// Signed, in check mode, is the signed snapshot that the derivation is
	// compared with. C2: bunkhouse check "takes policy_serial, prev,
	// signed_at and each account's since from the signed file, and checks
	// them against the base (C1)". since is copied from it for every
	// account it has, and is the new policy_serial for one it lacks.
	Signed *signing.Snapshot

	// Reinstate, in authoring, names admin accounts (<username>-admin)
	// that get the new policy_serial as since. C2: "A reinstatement is
	// authoring that sets since to the new policy_serial for the accounts
	// the admin names". Each must be an account of the state.
	Reinstate []string
}

// Snapshot derives the snapshot of p by steps 1 to 7 of C2's derivation, with
// each admin account's since copied from base (the zero SinceRule). It is
// SnapshotWith(p, adminsHead, base, SinceRule{}).
func Snapshot(p *load.Policy, adminsHead signing.Hash, base *signing.Snapshot) (*signing.Snapshot, error) {
	return SnapshotWith(p, adminsHead, base, SinceRule{})
}

// SnapshotWith derives the snapshot of p by steps 1 to 7 of C2's derivation,
// with each admin account's since by r.
//
// adminsHead is the hash of the last record of the chain, after the record
// that bunkhouse sign adds when admins.yaml changed (step 1). base is the
// snapshot at the base, which the new one replaces, or nil for the first
// snapshot of an organisation. C1: "prev is the hash of the base's snapshot,
// and policy_serial is that snapshot's plus one, always." The first has
// policy_serial 1 and no prev.
//
// signed_at is left 0 for the caller to set. The table's rules are applied
// when the payload is made (Snapshot.Payload).
func SnapshotWith(p *load.Policy, adminsHead signing.Hash, base *signing.Snapshot, r SinceRule) (*signing.Snapshot, error) {
	if r.Signed != nil && len(r.Reinstate) > 0 {
		return nil, fmt.Errorf("%w: a check takes since from the signed snapshot and reinstates nothing", ErrSinceRule)
	}
	a := p.Admins
	if a == nil {
		return nil, fmt.Errorf("%w: admins.yaml", ErrIncomplete)
	}
	// Step 1: "org_id and epoch from admins.yaml. admins_head is the hash
	// of the last record in admins.chain.json."
	s := &signing.Snapshot{OrgID: a.OrgID.V, Epoch: a.Epoch.V, AdminsHead: adminsHead, PolicySerial: 1}
	if base != nil {
		s.PolicySerial = base.PolicySerial + 1
		s.Prev = base.Hash
	}

	// Step 2: "one entry per host in machines/enrolled.yaml, with the tag:
	// prefix taken off each tag and enrolled_at as Unix seconds."
	for _, h := range p.Hosts {
		encoded, ok := strings.CutPrefix(h.HostKey.V, "ed25519:")
		key, err := signing.ParseEd25519Key(encoded)
		if !ok || err != nil || h.AgeRecipient.V == "" || h.EnrolledAt.IsZero() {
			return nil, fmt.Errorf("%w: machines/enrolled.yaml: the host %s", ErrIncomplete, load.Quote(h.Name))
		}
		host := signing.SnapshotHost{Name: h.Name, HostKey: key, AgeRecipient: h.AgeRecipient.V, EnrolledAt: h.EnrolledAt.Unix()}
		for _, ref := range h.Tags {
			host.Tags = append(host.Tags, ref.Name)
		}
		slices.Sort(host.Tags)
		s.Hosts = append(s.Hosts, host)
	}

	// Step 3: "one entry per machines/<tag>.yaml. A file without kind is
	// protected. For a protected tag, admin_only defaults to false, each
	// user:<name> in standing_admins becomes <name>-admin, and
	// allowed_local_groups and addons default to empty. shared_folders is
	// left out when the file has none." So are nfs_exports and nfs_mounts.
	for _, t := range p.Tags {
		tag := signing.SnapshotTag{Name: t.Name, Kind: signing.TagKind(t.Kind)}
		switch tag.Kind {
		case signing.Delegated:
		case signing.Protected:
			tag.AdminOnly = t.AdminOnly
			for _, ref := range t.StandingAdmins {
				tag.StandingAdmins = append(tag.StandingAdmins, ref.Name+"-admin")
			}
			for _, g := range t.AllowedLocalGroups {
				tag.AllowedLocalGroups = append(tag.AllowedLocalGroups, g.V)
			}
			for _, addon := range t.Addons {
				tag.Addons = append(tag.Addons, addon.V)
			}
			slices.Sort(tag.StandingAdmins)
			slices.Sort(tag.AllowedLocalGroups)
			slices.Sort(tag.Addons)
			folders, err := snapshotFolders(p, t)
			if err != nil {
				return nil, err
			}
			tag.SharedFolders = folders
			tag.NFSExports, tag.NFSMounts = NFSEntries(&t)
		default:
			return nil, fmt.Errorf("%w: %s: the kind of the tag", ErrIncomplete, t.File)
		}
		s.Tags = append(s.Tags, tag)
	}

	// Step 4: admin_accounts.
	var err error
	if s.AdminAccounts, err = adminAccounts(p, s.PolicySerial, base, r); err != nil {
		return nil, err
	}

	// Step 5: secrets.
	if s.Secrets, err = secrets(p); err != nil {
		return nil, err
	}

	// Step 6: "revoked_approvals: one entry per line of approvals/revoked."
	for _, line := range p.Revoked {
		s.RevokedApprovals = append(s.RevokedApprovals, line.V)
	}

	// Step 7: "Sort every array as the table says."
	slices.SortFunc(s.Hosts, func(x, y signing.SnapshotHost) int { return cmp.Compare(x.Name, y.Name) })
	slices.SortFunc(s.Tags, func(x, y signing.SnapshotTag) int { return cmp.Compare(x.Name, y.Name) })
	slices.SortFunc(s.Secrets, func(x, y signing.SnapshotSecret) int { return cmp.Compare(x.Name, y.Name) })
	slices.Sort(s.RevokedApprovals)
	return s, nil
}

// adminAccounts is step 4 of C2's derivation: "one entry per
// people/admin-keys/<username>.pub. The name is <username>-admin, the UID is
// that person's uid in people/people.yaml plus 15000, and the keys are the
// file's keys, parsed and re-rendered without their comments. The person's
// status is not looked at." since follows r (SinceRule), with serial the
// policy_serial of the snapshot being written. "dotfiles has one entry per
// file under people/admin-dotfiles/<username>/: its path relative to that
// directory, mode 493 if it is executable in the policy directory and 420
// otherwise, and the hash of its bytes." The accounts come out sorted by
// name.
func adminAccounts(p *load.Policy, serial int64, base *signing.Snapshot, r SinceRule) ([]signing.AdminAccount, error) {
	uids := make(map[string]int64, len(p.People))
	for _, person := range p.People {
		uids[person.Username] = person.UID.V
	}
	from := base
	if r.Signed != nil {
		from = r.Signed
	}
	since := make(map[string]int64)
	if from != nil {
		for _, a := range from.AdminAccounts {
			since[a.Name] = a.Since
		}
	}
	reinstate := make(map[string]bool, len(r.Reinstate))
	for _, name := range r.Reinstate {
		reinstate[name] = true
	}

	// A file of people/admin-keys/ or people/admin-dotfiles/ that did not
	// load has its finding, and its account is not derived without it.
	if err := allRead(p, "people/admin-dotfiles/", p.AdminDotfiles); err != nil {
		return nil, err
	}
	loaded := make(map[string]bool, len(p.AdminKeys))
	for _, kf := range p.AdminKeys {
		loaded[kf.Username] = true
	}
	for _, user := range p.AdminKeyFiles {
		if !loaded[user] {
			return nil, fmt.Errorf("%w: people/admin-keys/%s.pub", ErrIncomplete, user)
		}
	}

	var out []signing.AdminAccount
	for _, kf := range p.AdminKeys {
		uid := uids[kf.Username]
		if uid == 0 {
			return nil, fmt.Errorf("%w: %s: %s is not a person of people/people.yaml with a uid", ErrIncomplete, kf.File, load.Quote(kf.Username))
		}
		a := signing.AdminAccount{Name: kf.Username + "-admin", UID: uid + 15000, Since: serial}
		if n, ok := since[a.Name]; ok && !reinstate[a.Name] {
			a.Since = n
		}
		delete(reinstate, a.Name)
		for _, k := range kf.Keys {
			key, err := sshsig.ParsePublicKey(k.String())
			if err != nil {
				return nil, fmt.Errorf("%s: line %d: %w", kf.File, k.Line, err)
			}
			a.Keys = append(a.Keys, key)
		}
		// admin_accounts[].keys: "sorted".
		slices.SortFunc(a.Keys, func(x, y *sshsig.PublicKey) int { return strings.Compare(x.String(), y.String()) })
		// admin_accounts[].dotfiles: "sorted by path", as load gives them.
		for _, f := range p.AdminDotfiles[kf.Username] {
			a.Dotfiles = append(a.Dotfiles, signing.SignedDotfile{Path: f.Path, Mode: f.Mode, Hash: signing.HashOf(f.Data)})
		}
		out = append(out, a)
	}
	if len(reinstate) > 0 {
		left := slices.Sorted(maps.Keys(reinstate))
		return nil, fmt.Errorf("%w: %s is not an admin account of the state, so it cannot be reinstated", ErrSinceRule, strings.Join(left, ", "))
	}
	// admin_accounts: "sorted by name".
	slices.SortFunc(out, func(x, y signing.AdminAccount) int { return cmp.Compare(x.Name, y.Name) })
	return out, nil
}

// allRead fails with ErrIncomplete when a file the walk found under prefix,
// in a tree of one account, is not among the files load read into trees:
// one over its limit, or that could not be read. Its finding says why. The
// directory of an account with no file is not a file.
func allRead(p *load.Policy, prefix string, trees map[string][]load.FileEntry) error {
	for _, path := range p.Files {
		rest, ok := strings.CutPrefix(path, prefix)
		if !ok {
			continue
		}
		user, rel, ok := strings.Cut(rest, "/")
		if !ok {
			if _, dir := trees[user]; dir {
				continue
			}
			return fmt.Errorf("%w: %s", ErrIncomplete, path)
		}
		if !slices.ContainsFunc(trees[user], func(f load.FileEntry) bool { return f.Path == rel }) {
			return fmt.Errorf("%w: %s", ErrIncomplete, path)
		}
	}
	return nil
}

// secrets is step 5 of C2's derivation: "one entry per secret in
// secrets/access.yaml that is not marked status: removed. generation is
// copied. tags comes from machines, with the tag: prefix taken off. With a
// reader_group: readers is group, with the group's name and GID, and env_var
// and home_link are copied when present. Without: readers is root. services
// is copied, and is empty when the entry has none. restart is copied, and is
// manual when the entry has none."
//
// A reader group is looked up in groups.yaml. One that is not there is
// check 5's finding, and an error here.
func secrets(p *load.Policy) ([]signing.SnapshotSecret, error) {
	if p.SecretAccess == nil {
		if p.Has("secrets/access.yaml") {
			return nil, fmt.Errorf("%w: secrets/access.yaml", ErrIncomplete)
		}
		return nil, nil
	}
	gids := make(map[string]int64, len(p.Groups))
	for _, g := range p.Groups {
		gids[g.Name] = g.GID.V
	}
	var out []signing.SnapshotSecret
	for _, e := range p.SecretAccess.Secrets {
		if e.Removed {
			continue
		}
		s := signing.SnapshotSecret{Name: e.Name, Generation: e.Generation.V, Readers: signing.ReadersRoot, Restart: signing.RestartManual}
		for _, ref := range e.Machines {
			s.Tags = append(s.Tags, ref.Name)
		}
		slices.Sort(s.Tags)
		if e.ReaderGroup != nil {
			gid, ok := gids[e.ReaderGroup.Name]
			if !ok {
				return nil, fmt.Errorf("derive: %s: the secret %s: %s names no group of groups.yaml", e.Pos, e.Name, e.ReaderGroup)
			}
			s.Readers, s.Group, s.GID = signing.ReadersGroup, e.ReaderGroup.Name, gid
			s.EnvVar, s.HomeLink = e.EnvVar.V, e.HomeLink.V
		}
		for _, u := range e.Services {
			s.Services = append(s.Services, u.V)
		}
		slices.Sort(s.Services)
		if e.Restart.V != "" {
			s.Restart = signing.Restart(e.Restart.V)
		}
		out = append(out, s)
	}
	return out, nil
}

// SameContent reports whether two snapshots have the same content: the same
// bytes apart from policy_serial, prev and signed_at. C1, check 9: a bump
// has "policy_serial higher, signed_at and prev new and nothing else
// differs". Each admin account's since is content, so a reinstatement is a
// change of content.
//
// Snapshots that do not make a payload (a broken table) are never the same.
func SameContent(a, b *signing.Snapshot) bool {
	pa, errA := contentPayload(a)
	pb, errB := contentPayload(b)
	return errA == nil && errB == nil && string(pa) == string(pb)
}

// contentPayload is the payload of s with policy_serial, prev and signed_at
// set to fixed values. policy_serial is the largest a payload holds, so that
// every since is below it.
func contentPayload(s *signing.Snapshot) ([]byte, error) {
	c := *s
	c.PolicySerial = signing.MaxInt
	c.Prev = signing.HashOf(nil)
	c.SignedAt = 0
	return c.Payload()
}

// snapshotFolders is the shared_folders of a protected tag's snapshot entry,
// step 3: "each entry of shared_folders with the group: prefix taken off its
// groups, the GID of each group from groups.yaml, sorted by path".
func snapshotFolders(p *load.Policy, t load.Tag) ([]signing.SharedFolder, error) {
	gids := make(map[string]int64, len(p.Groups))
	for _, g := range p.Groups {
		gids[g.Name] = g.GID.V
	}
	var out []signing.SharedFolder
	for _, sf := range t.SharedFolders {
		f := signing.SharedFolder{Path: sf.Path.V, Group: sf.Group.Name, GID: gids[sf.Group.Name], NeedsMount: sf.NeedsMount.V}
		if f.GID == 0 {
			return nil, fmt.Errorf("%w: %s: the shared folder %s: the group %s", ErrIncomplete, t.File, load.Quote(f.Path), load.Quote(f.Group))
		}
		if ro := sf.ReadOnlyFor; ro != nil {
			f.ReadOnlyFor, f.ReadOnlyGID = ro.Name, gids[ro.Name]
			if f.ReadOnlyGID == 0 {
				return nil, fmt.Errorf("%w: %s: the shared folder %s: the group %s", ErrIncomplete, t.File, load.Quote(f.Path), load.Quote(f.ReadOnlyFor))
			}
		}
		out = append(out, f)
	}
	slices.SortFunc(out, func(x, y signing.SharedFolder) int { return cmp.Compare(x.Path, y.Path) })
	return out, nil
}
