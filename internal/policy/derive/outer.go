package derive

import (
	"fmt"
	"slices"
	"strings"

	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/signing"
)

// DefaultShell is the shell of an account whose entry in people/extras.yaml
// sets none. C2, Outer bundle: "The builder writes /bin/bash when none is
// set."
const DefaultShell = "/bin/bash"

// Outer derives the members of the outer payload that come from the files:
// org_id, epoch, accounts, groups, tags, secrets, dotfiles and
// admin_dotfiles, for the snapshot s that the bundle carries in privileged.
// The rest of the header, privileged, lineage and the signatures are the
// build's.
//
// approvals is left empty: which tickets a bundle carries is the builder's
// to choose (C2, Outer bundle), and the builder fills it.
//
// The rules it follows are the table under "Outer bundle" in C2 and the
// sentences after it:
//
//   - accounts: one entry per person and per service account, removed ones
//     included ("People and service accounts look the same here. A removed
//     account stays in accounts with status: removed"). gecos is the
//     account's name, shell the one people/extras.yaml sets or /bin/bash,
//     subid_start the account's block, left out for a service account that
//     has none, and keys those of people/keys/<username>.pub, none when the
//     account is removed.
//   - groups: one entry per group of groups.yaml and of
//     people/idp-groups.yaml, removed mirrored groups included, its members
//     flattened
//     ("Nesting is already flattened").
//   - tags: "an entry in tags for every tag of the snapshot", with login,
//     local_groups and, on a delegated tag, sudo and addons; a list the file
//     leaves out is empty. login and local_groups are empty on a tag the
//     snapshot marks admin_only.
//   - "The builder leaves [a removed account] out of every members, login,
//     sudo and local_groups list."
//   - secrets: one entry per file secrets/<name>.sops.yaml whose name is a
//     secret of s ("Every name is in the snapshot's secrets"), its bytes as
//     they are.
//   - dotfiles.files: the files of dotfiles/. dotfiles.accounts: "an entry
//     for each account in accounts whose status is active and that has files
//     in people/dotfiles/<username>/, with all of them".
//   - admin_dotfiles: "the content of every file that an admin account's
//     entry lists, each distinct content once", from the files of
//     people/admin-dotfiles/ that hash to what s lists.
func Outer(p *load.Policy, s *signing.Snapshot) (*outer.Payload, error) {
	out := &outer.Payload{OrgID: s.OrgID, Epoch: s.Epoch}
	r := newResolver(p)

	for _, account := range p.Accounts() {
		a := outer.Account{
			Username:   account.Username,
			UID:        account.UID.V,
			SubIDStart: account.SubIDStart.V,
			Gecos:      account.Name,
			Shell:      DefaultShell,
			Status:     outer.Active,
			Service:    account.Service,
		}
		if !account.Active() {
			a.Status = outer.Removed
		}
		if x := r.extras[account.Username]; x != nil {
			if x.Shell.Line != 0 || x.Shell.V != "" {
				a.Shell = x.Shell.V
			}
			if x.Dotfiles != nil {
				a.Dotfiles = &outer.Repo{URL: x.Dotfiles.Repo, Method: x.Dotfiles.Method}
			}
		}
		if a.Status == outer.Active {
			for _, k := range r.keys[account.Username] {
				a.Keys = append(a.Keys, k.String())
			}
			slices.Sort(a.Keys)
			a.Keys = slices.Compact(a.Keys)
		}
		out.Accounts = append(out.Accounts, a)
	}
	slices.SortFunc(out.Accounts, func(x, y outer.Account) int { return strings.Compare(x.Username, y.Username) })

	for _, g := range p.Groups {
		members, err := r.flatten(g.Members)
		if err != nil {
			return nil, fmt.Errorf("derive: the group %s: %w", g.Name, err)
		}
		out.Groups = append(out.Groups, outer.Group{Name: g.Name, GID: g.GID.V, Members: members})
	}
	slices.SortFunc(out.Groups, func(x, y outer.Group) int { return strings.Compare(x.Name, y.Name) })

	files := map[string]*load.Tag{}
	for i := range p.Tags {
		files[p.Tags[i].Name] = &p.Tags[i]
	}
	for _, st := range s.Tags {
		f := files[st.Name]
		if f == nil {
			return nil, fmt.Errorf("derive: the snapshot has the tag %s, and there is no machines/%s.yaml", st.Name, st.Name)
		}
		tag := outer.Tag{Name: st.Name}
		if !st.AdminOnly {
			login, err := r.flatten(f.Login)
			if err != nil {
				return nil, fmt.Errorf("derive: machines/%s.yaml: login: %w", st.Name, err)
			}
			tag.Login = login
			for _, lg := range f.LocalGroups {
				members, err := r.flatten(lg.Members)
				if err != nil {
					return nil, fmt.Errorf("derive: machines/%s.yaml: local_groups: %s: %w", st.Name, lg.Name, err)
				}
				tag.LocalGroups = append(tag.LocalGroups, outer.LocalGroup{Group: lg.Name, Members: members})
			}
			slices.SortFunc(tag.LocalGroups, func(x, y outer.LocalGroup) int { return strings.Compare(x.Group, y.Group) })
			if u := f.UserLimits; !u.Empty() {
				tag.UserLimits = &outer.UserLimits{MemoryMax: u.Memory.V, CPUQuota: u.CPUs.V, TasksMax: u.Tasks.V}
			}
		}
		if st.Kind == signing.Delegated {
			sudo, err := r.flatten(f.Sudo)
			if err != nil {
				return nil, fmt.Errorf("derive: machines/%s.yaml: sudo: %w", st.Name, err)
			}
			tag.Delegated = &outer.Delegated{Sudo: sudo, Addons: values(f.Addons), SharedFolders: outerFolders(f)}
			tag.Delegated.NFSExports, tag.Delegated.NFSMounts = NFSEntries(f)
		}
		out.Tags = append(out.Tags, tag)
	}

	var err error
	if out.Secrets, err = outerSecrets(p, s); err != nil {
		return nil, err
	}
	if out.Dotfiles, out.OwnDotfiles, err = outerDotfiles(p); err != nil {
		return nil, err
	}
	if out.AdminDotfiles, err = outerAdminDotfiles(p, s); err != nil {
		return nil, err
	}
	return out, nil
}

// outerSecrets returns the payload's secrets: the file of each secret of s,
// sorted by name. A secret of s with no file is follow-up 3, and the bundle
// carries none for it.
func outerSecrets(p *load.Policy, s *signing.Snapshot) ([]outer.Secret, error) {
	for _, path := range p.Files {
		name, ok := strings.CutPrefix(path, "secrets/")
		if !ok || path == "secrets/access.yaml" {
			continue
		}
		name = strings.TrimSuffix(name, ".sops.yaml")
		if !slices.ContainsFunc(p.SecretFiles, func(f load.SecretFile) bool { return f.Name == name }) {
			return nil, fmt.Errorf("%w: %s", ErrIncomplete, path)
		}
	}
	var out []outer.Secret
	for _, f := range p.SecretFiles {
		if slices.ContainsFunc(s.Secrets, func(x signing.SnapshotSecret) bool { return x.Name == f.Name }) {
			out = append(out, outer.Secret{Name: f.Name, SOPS: nonEmpty(f.Data)})
		}
	}
	return out, nil
}

// outerDotfiles returns dotfiles.files and dotfiles.accounts.
func outerDotfiles(p *load.Policy) ([]outer.Dotfile, []outer.AccountDotfiles, error) {
	if err := allRead(p, "people/dotfiles/", p.OwnDotfiles); err != nil {
		return nil, nil, err
	}
	for _, path := range p.Files {
		if rel, ok := strings.CutPrefix(path, "dotfiles/"); ok && !slices.ContainsFunc(p.Dotfiles, func(f load.FileEntry) bool { return f.Path == rel }) {
			return nil, nil, fmt.Errorf("%w: %s", ErrIncomplete, path)
		}
	}
	team := dotfiles(p.Dotfiles)
	var own []outer.AccountDotfiles
	for _, a := range p.Accounts() {
		if files := p.OwnDotfiles[a.Username]; a.Active() && len(files) > 0 {
			own = append(own, outer.AccountDotfiles{Username: a.Username, Files: dotfiles(files)})
		}
	}
	slices.SortFunc(own, func(x, y outer.AccountDotfiles) int { return strings.Compare(x.Username, y.Username) })
	return team, own, nil
}

// dotfiles returns the files of a tree as the payload carries them, sorted by
// path as load gives them.
func dotfiles(files []load.FileEntry) []outer.Dotfile {
	var out []outer.Dotfile
	for _, f := range files {
		out = append(out, outer.Dotfile{Path: f.Path, Mode: f.Mode, Content: nonEmpty(f.Data)})
	}
	return out
}

// outerAdminDotfiles returns admin_dotfiles: for each file that an admin
// account of s lists, the bytes under people/admin-dotfiles/ that hash to
// it, each distinct content once, sorted by hash. A hash that no file of the
// tree has means that the tree is not the one s was derived from, which
// check 9 refuses; it is an error here.
func outerAdminDotfiles(p *load.Policy, s *signing.Snapshot) ([]outer.AdminDotfile, error) {
	content := map[signing.Hash][]byte{}
	for _, files := range p.AdminDotfiles {
		for _, f := range files {
			content[signing.HashOf(f.Data)] = f.Data
		}
	}
	seen := map[signing.Hash]bool{}
	var out []outer.AdminDotfile
	for _, a := range s.AdminAccounts {
		for _, d := range a.Dotfiles {
			if seen[d.Hash] {
				continue
			}
			data, ok := content[d.Hash]
			if !ok {
				return nil, fmt.Errorf("derive: the snapshot lists %s for %s of %s, and no file of people/admin-dotfiles/ has that content", d.Hash, d.Path, a.Name)
			}
			seen[d.Hash] = true
			out = append(out, outer.AdminDotfile{Hash: d.Hash, Content: nonEmpty(data)})
		}
	}
	slices.SortFunc(out, func(x, y outer.AdminDotfile) int { return strings.Compare(x.Hash.String(), y.Hash.String()) })
	return out, nil
}

// nonEmpty returns b, or nil when it is empty, as outer.Parse gives an empty
// byte string.
func nonEmpty(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return b
}

// resolver flattens references to usernames.
type resolver struct {
	active map[string]bool // the usernames of active accounts
	known  map[string]bool // the usernames of all accounts
	groups map[string]*load.Group
	keys   map[string][]load.SSHKey
	extras map[string]*load.Extra
}

func newResolver(p *load.Policy) *resolver {
	r := &resolver{
		active: map[string]bool{},
		known:  map[string]bool{},
		groups: map[string]*load.Group{},
		keys:   map[string][]load.SSHKey{},
		extras: map[string]*load.Extra{},
	}
	for _, a := range p.Accounts() {
		r.known[a.Username] = true
		r.active[a.Username] = a.Active()
	}
	for i := range p.Groups {
		r.groups[p.Groups[i].Name] = &p.Groups[i]
	}
	for _, kf := range p.Keys {
		r.keys[kf.Username] = append(r.keys[kf.Username], kf.Keys...)
	}
	for i := range p.Extras {
		r.extras[p.Extras[i].Username] = &p.Extras[i]
	}
	return r
}

// flatten returns the active accounts that refs name, directly or through
// groups, sorted, or nil when there are none. A reference that does not
// resolve, and a cycle of groups, are errors: check 5 refuses both before a
// build, so meeting one here is a mistake that must not be passed over.
//
// Each group is walked once: a group that is reached again through another
// path adds nothing new, so groups that share members through many paths
// cost time in the number of groups and members, not in the number of
// paths.
func (r *resolver) flatten(refs []load.Ref) ([]string, error) {
	seen := map[string]bool{}
	walked := map[string]bool{}
	var out []string
	var walk func(refs []load.Ref, path []string) error
	walk = func(refs []load.Ref, path []string) error {
		for _, ref := range refs {
			switch ref.Prefix {
			case "user":
				if !r.known[ref.Name] {
					return fmt.Errorf("%s: %s names no account", ref.Pos, ref)
				}
				if r.active[ref.Name] && !seen[ref.Name] {
					seen[ref.Name] = true
					out = append(out, ref.Name)
				}
			case "group":
				g := r.groups[ref.Name]
				if g == nil {
					return fmt.Errorf("%s: %s names no group", ref.Pos, ref)
				}
				if slices.Contains(path, ref.Name) {
					return fmt.Errorf("%s: the groups %s form a cycle", ref.Pos, strings.Join(append(path, ref.Name), " -> "))
				}
				if walked[ref.Name] {
					continue
				}
				if err := walk(g.Members, append(path, ref.Name)); err != nil {
					return err
				}
				walked[ref.Name] = true
			default:
				return fmt.Errorf("%s: %s is not a user: or group: reference", ref.Pos, ref)
			}
		}
		return nil
	}
	if err := walk(refs, nil); err != nil {
		return nil, err
	}
	slices.Sort(out)
	return out, nil
}

// values returns the strings of a list, sorted, or nil for an empty list.
func values(list []load.Value[string]) []string {
	var out []string
	for _, v := range list {
		out = append(out, v.V)
	}
	slices.Sort(out)
	return out
}

// outerFolders is a delegated tag's shared_folders in the outer payload:
// each entry with the group: prefix taken off its groups, sorted by path.
func outerFolders(t *load.Tag) []signing.SharedFolder {
	var out []signing.SharedFolder
	for _, sf := range t.SharedFolders {
		f := signing.SharedFolder{Path: sf.Path.V, Group: sf.Group.Name, NeedsMount: sf.NeedsMount.V}
		if sf.ReadOnlyFor != nil {
			f.ReadOnlyFor = sf.ReadOnlyFor.Name
		}
		out = append(out, f)
	}
	slices.SortFunc(out, func(x, y signing.SharedFolder) int { return strings.Compare(x.Path, y.Path) })
	return out
}

// NFSEntries are a tag's nfs_exports, sorted by name with each export's
// networks sorted, and its nfs_mounts, sorted by path, with the tag:
// prefix taken off from: as the snapshot carries them for a protected tag
// and the outer payload for a delegated one.
func NFSEntries(t *load.Tag) ([]signing.NFSExport, []signing.NFSMount) {
	var exports []signing.NFSExport
	for _, e := range t.NFSExports {
		x := signing.NFSExport{Name: e.Name.V, Path: e.Path.V, Network: values(e.Network), Address: e.Address.V, Homes: e.Homes}
		exports = append(exports, x)
	}
	slices.SortFunc(exports, func(x, y signing.NFSExport) int { return strings.Compare(x.Name, y.Name) })
	var mounts []signing.NFSMount
	for _, m := range t.NFSMounts {
		mounts = append(mounts, signing.NFSMount{From: m.From.Name, Export: m.Export.V, Path: m.Path.V})
	}
	slices.SortFunc(mounts, func(x, y signing.NFSMount) int { return strings.Compare(x.Path, y.Path) })
	return exports, mounts
}
