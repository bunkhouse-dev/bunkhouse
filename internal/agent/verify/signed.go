package verify

import (
	"bunkhouse.io/internal/signing"
)

// Signed is the SnapshotVerifier of a real host: step 8 as
// signing.SnapshotCheck carries it out. The privileged envelope must obey
// the snapshot's table, name the head as admins_head, have the payload's
// org_id and epoch, pass under the head with quorum.privileged, and be the
// held snapshot or built on it through lineage.
type Signed struct{}

var _ SnapshotVerifier = Signed{}

// VerifySnapshot runs step 8 and returns what the host takes from the
// snapshot. Its errors wrap ErrOlder, ErrBehindLineage and ErrPolicyFork
// where step 8 tells those apart, with in.Held.Run as the held run.
func (Signed) VerifySnapshot(in SnapshotInput) (*Snapshot, error) {
	s, err := signing.SnapshotCheck{
		Head:    in.Head,
		OrgID:   in.OrgID,
		Epoch:   in.Epoch,
		Held:    signing.SnapshotRef{PolicySerial: in.Held.PolicySerial, Hash: in.Held.Hash},
		HeldRun: in.Held.Run,
	}.Verify(in.Privileged, in.Lineage)
	if err != nil {
		return nil, err
	}
	return FromSigning(s), nil
}

// FromSigning returns what a host takes from a snapshot that signing has
// parsed.
func FromSigning(s *signing.Snapshot) *Snapshot {
	out := &Snapshot{
		Hash:             s.Hash.String(),
		PolicySerial:     s.PolicySerial,
		SignedAt:         s.SignedAt,
		RevokedApprovals: s.RevokedApprovals,
	}
	for _, h := range s.Hosts {
		out.Hosts = append(out.Hosts, Host{
			Name:    h.Name,
			HostKey: "ed25519:" + signing.EncodeBase64(h.HostKey),
			Tags:    h.Tags,
		})
	}
	for _, t := range s.Tags {
		out.Tags = append(out.Tags, Tag{
			Name:               t.Name,
			Kind:               Kind(t.Kind),
			AdminOnly:          t.AdminOnly,
			StandingAdmins:     t.StandingAdmins,
			AllowedLocalGroups: t.AllowedLocalGroups,
			Addons:             t.Addons,
			SharedFolders:      Folders(t.SharedFolders),
			NFSExports:         Exports(t.NFSExports),
			NFSMounts:          Mounts(t.NFSMounts),
		})
	}
	for _, a := range s.AdminAccounts {
		acc := AdminAccount{Name: a.Name, UID: a.UID, Since: a.Since}
		for _, k := range a.Keys {
			acc.Keys = append(acc.Keys, k.String())
		}
		for _, d := range a.Dotfiles {
			acc.Dotfiles = append(acc.Dotfiles, AdminDotfile{Path: d.Path, Mode: d.Mode, Hash: d.Hash.String()})
		}
		out.AdminAccounts = append(out.AdminAccounts, acc)
	}
	for _, sec := range s.Secrets {
		out.Secrets = append(out.Secrets, Secret{
			Name:       sec.Name,
			Generation: sec.Generation,
			Tags:       sec.Tags,
			Readers:    string(sec.Readers),
			Group:      sec.Group,
			GID:        sec.GID,
			EnvVar:     sec.EnvVar,
			HomeLink:   sec.HomeLink,
			Services:   sec.Services,
			Restart:    string(sec.Restart),
		})
	}
	return out
}
