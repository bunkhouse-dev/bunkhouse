package derive

import (
	"fmt"
	"slices"

	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/signing"
)

// CheckAgainst applies the rules of the outer table that refer to the
// snapshot, which outer.Parse leaves to the code that has it (step 10 of "How
// a host verifies a bundle" in C2: "The rest of the payload must obey its
// table, including the rules that refer to the snapshot"). s is the snapshot
// the payload carries in privileged.
//
//   - tags: "Every name is in the snapshot's tags."
//   - tags[].login: "Empty for a tag the snapshot marks admin_only."
//   - tags[].sudo and tags[].addons: "Required when the snapshot says the tag
//     is delegated, absent when it says protected."
//   - tags[].local_groups: "On a tag the snapshot marks protected, every group
//     must be in that tag's allowed_local_groups."
//   - secrets: "Every name is in the snapshot's secrets."
//   - admin_dotfiles: "the dotfiles of at least one admin account in the
//     snapshot lists that hash."
//
// The builder checks the bundle it has built with it, and the published
// bundle it reads, as a host would.
func CheckAgainst(p *outer.Payload, s *signing.Snapshot) error {
	tags := map[string]*signing.SnapshotTag{}
	for i := range s.Tags {
		tags[s.Tags[i].Name] = &s.Tags[i]
	}
	for _, t := range p.Tags {
		st := tags[t.Name]
		switch {
		case st == nil:
			return fmt.Errorf("tags: %s is not a tag of the snapshot", t.Name)
		case st.Kind == signing.Delegated && t.Delegated == nil:
			return fmt.Errorf("tags: %s is delegated in the snapshot, and has no sudo and addons", t.Name)
		case st.Kind == signing.Protected && t.Delegated != nil:
			return fmt.Errorf("tags: %s is protected in the snapshot, and has sudo and addons", t.Name)
		case st.AdminOnly && len(t.Login) > 0:
			return fmt.Errorf("tags: %s is admin_only in the snapshot, and its login is not empty", t.Name)
		}
		if st.Kind == signing.Protected {
			for _, lg := range t.LocalGroups {
				if !slices.Contains(st.AllowedLocalGroups, lg.Group) {
					return fmt.Errorf("tags: %s: the local group %s is not in the tag's allowed_local_groups", t.Name, lg.Group)
				}
			}
		}
	}
	for _, secret := range p.Secrets {
		if !slices.ContainsFunc(s.Secrets, func(x signing.SnapshotSecret) bool { return x.Name == secret.Name }) {
			return fmt.Errorf("secrets: %s is not a secret of the snapshot", secret.Name)
		}
	}
	for _, f := range p.AdminDotfiles {
		listed := slices.ContainsFunc(s.AdminAccounts, func(a signing.AdminAccount) bool {
			return slices.ContainsFunc(a.Dotfiles, func(d signing.SignedDotfile) bool { return d.Hash == f.Hash })
		})
		if !listed {
			return fmt.Errorf("admin_dotfiles: no admin account of the snapshot lists %s", f.Hash)
		}
	}
	return nil
}
