package core

import (
	"fmt"
	"maps"
	"slices"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/signing"
)

// SecretsDir is where the host delivers its secrets, as system.SecretsDir.
// C1: a service reads "/run/bunkhouse/secrets/<name>".
const SecretsDir = "/run/bunkhouse/secrets"

// SecretPlan is one secret the host should deliver: C3, "Secrets on a host".
type SecretPlan struct {
	// SOPS is the secret's file from the checkpoint's payload.
	SOPS []byte

	// Scope is the secret's signed scope, which the decrypted file must
	// name (C2, "A secret names its signed scope").
	Scope signing.Hash

	// GID is the reader group's GID, or 0 for a secret that only root
	// reads.
	GID uint32

	// Readers are the accounts served here that are in the reader group,
	// sorted.
	Readers []string

	// Reason says why the secret is delivered root-only although its entry
	// names a reader group.
	Reason string

	// Services are the systemd units the signed entry hands it to, sorted,
	// and AutoRestart is its restart: auto. C3, "Services".
	Services    []string
	AutoRestart bool
}

// resolveSecrets fills p.Secrets, the Readers of each grant and the Secrets
// of each view, for a plan that serves.
//
// C2, the delivery rules that need no key: "The snapshot has a secret N with
// at least one of the host's tags" and "The outer payload has a secret N".
// The other two, the SOPS profile and the scope inside the decrypted file,
// are checked where the file is decrypted, when it is delivered.
//
// C3, Readers: the file is readable by the named group only when its GID
// matches the outer payload's group of that name and the group resolved on
// the host; otherwise it is root-only and the reason is reported. On an
// admin-only host every secret is root-only. A reader is an active account
// in the group that may log in here (R15), which is what the table's
// members of a managed group are.
//
// Take-away mode: "no secret that it had not delivered, and no wider set of
// readers for one it had. If the reader group of a delivered secret changed,
// the old group loses it and the new one does not get it, so it is
// delivered root-only." A secret had is one whose record is marked done:
// "an item that is entered and not marked done counts ... as not in place
// for take-away mode."
func resolveSecrets(p *Plan, in Input) {
	cp := in.Checkpoint
	host, _ := cp.Snapshot.HostByKey(in.HostKey)
	files := map[string][]byte{}
	for _, s := range cp.Payload.Secrets {
		files[s.Name] = s.SOPS
	}
	groups := map[string]outer.Group{}
	for _, g := range cp.Payload.Groups {
		groups[g.Name] = g
	}
	skipped := map[string]string{}
	for _, s := range p.Skipped {
		if s.Group {
			skipped[s.Name] = s.Reason
		}
	}

	p.Secrets = map[string]SecretPlan{}
	// notHere holds, for each secret on the host's tags that is not
	// delivered, why not, for the views.
	notHere := map[string]string{}
	for _, s := range cp.Snapshot.Secrets {
		if !sharesTag(s.Tags, host.Tags) {
			continue
		}
		sp, why, report := planSecret(p, in, s, files, groups, skipped)
		if why != "" {
			notHere[s.Name] = why
			p.Reports = append(p.Reports, fmt.Sprintf("secret %s is not delivered on this host: %s", s.Name, why))
			continue
		}
		if report {
			p.Reports = append(p.Reports, fmt.Sprintf("secret %s is delivered root-only on this host: %s", s.Name, sp.Reason))
		}
		p.Secrets[s.Name] = sp
		for _, r := range sp.Readers {
			g := p.Grants[r]
			g.Readers = append(g.Readers, s.Name)
			p.Grants[r] = g
		}
	}
	views(p, in, groups, notHere)
}

// planSecret works out how the host delivers s, or why it does not. report
// is set when the reason the secret is root-only is one that C3 has
// reported: a GID that does not match, a skipped group, or take-away mode.
func planSecret(p *Plan, in Input, s verify.Secret, files map[string][]byte, groups map[string]outer.Group, skipped map[string]string) (sp SecretPlan, why string, report bool) {
	cp := in.Checkpoint
	file, ok := files[s.Name]
	if !ok {
		return SecretPlan{}, "the bundle carries no file for it", false
	}
	scope, err := signing.SecretScope(cp.Payload.OrgID, snapshotSecret(s))
	if err != nil {
		return SecretPlan{}, err.Error(), false
	}
	had, hasRec := in.InPlace.Secrets[s.Name]
	inPlace := hasRec && had.Status == state.Done
	if p.TakeAway && !inPlace {
		return SecretPlan{}, "the host is in take-away mode and had not delivered it; it is delivered when a fresh bundle arrives", false
	}
	sp = SecretPlan{SOPS: file, Scope: scope, Services: slices.Clone(s.Services), AutoRestart: s.Restart == string(signing.RestartAuto)}
	if s.Readers != string(signing.ReadersGroup) {
		return sp, "", false
	}
	gid := uint32(s.GID)
	og, inOuter := groups[s.Group]
	served, inTable := p.Table.Group(s.Group)
	switch {
	case p.AdminOnly:
		sp.Reason = "this host is admin-only, so no normal account reads it here"
	case !inOuter:
		sp.Reason, report = fmt.Sprintf("the bundle has no group %s, which the signed entry names as its readers", s.Group), true
	case og.GID != s.GID:
		sp.Reason, report = fmt.Sprintf("the signed entry gives the reader group %s GID %d and the bundle gives it %d", s.Group, s.GID, og.GID), true
	case skipped[s.Group] != "":
		sp.Reason, report = fmt.Sprintf("the reader group %s is skipped on this host: %s", s.Group, skipped[s.Group]), true
	case p.TakeAway && had.GID != gid:
		sp.Reason, report = fmt.Sprintf("the host is in take-away mode and the reader group changed to %s; it is root-only until a fresh bundle arrives", s.Group), true
	case !inTable || served.GID != gid:
		sp.Reason = fmt.Sprintf("the reader group %s has no member who may log in on this host", s.Group)
	default:
		sp.GID = gid
		sp.Readers = slices.Clone(served.Members)
		if p.TakeAway {
			sp.Readers = slices.DeleteFunc(sp.Readers, func(m string) bool { return !slices.Contains(had.Readers, m) })
		}
		slices.Sort(sp.Readers)
	}
	return sp, "", report
}

// views fills the Secrets of the view of each normal account that may log
// in here and each active admin account, creating the view when the plan
// has none for the account yet. A normal account sees the secrets on the
// host's tags whose reader group lists it: readable, with env_var and
// home_link, when it is a reader here, and otherwise why not (C3, Readers:
// "env_var and home_link are set up for normal accounts only, and only for
// accounts that may log in on the host"). An active admin account sees
// every secret delivered here, which it reads with sudo.
func views(p *Plan, in Input, groups map[string]outer.Group, notHere map[string]string) {
	cp := in.Checkpoint
	host, _ := cp.Snapshot.HostByKey(in.HostKey)
	if p.Views == nil {
		p.Views = map[string]AccountView{}
	}
	for _, name := range slices.Sorted(maps.Keys(p.Grants)) {
		g := p.Grants[name]
		if a, ok := p.Table.Account(name); !g.Login || !ok || a.Locked || a.UID != g.UID {
			continue
		}
		var list []accountview.ViewSecret
		for _, s := range cp.Snapshot.Secrets {
			if !sharesTag(s.Tags, host.Tags) {
				continue
			}
			sp, planned := p.Secrets[s.Name]
			v := accountview.ViewSecret{Name: s.Name, Path: SecretsDir + "/" + s.Name}
			switch {
			case g.Admin:
				if !planned {
					continue
				}
				v.WhyNot = "an admin account reads it with sudo"
			case s.Readers != string(signing.ReadersGroup) || !slices.Contains(groups[s.Group].Members, name):
				continue
			case !planned:
				v.WhyNot = "it is not delivered on this host: " + notHere[s.Name]
			case sp.GID == 0:
				v.WhyNot = "it is root-only on this host: " + sp.Reason
			case !slices.Contains(sp.Readers, name) && p.TakeAway:
				v.WhyNot = "the host is in take-away mode; you become a reader when a fresh bundle arrives"
			case !slices.Contains(sp.Readers, name):
				v.WhyNot = "you are not a member of " + s.Group + " on this host yet"
			default:
				v.Readable = true
				v.EnvVar, v.HomeLink = s.EnvVar, s.HomeLink
			}
			list = append(list, v)
		}
		view := p.Views[name]
		view.Account = name
		view.PolicySerial = cp.Snapshot.PolicySerial
		view.Secrets = list
		p.Views[name] = view
	}
}

// sharesTag reports whether a secret's tags and a host's have one in common.
func sharesTag(secret, host []string) bool {
	for _, t := range secret {
		if slices.Contains(host, t) {
			return true
		}
	}
	return false
}

// snapshotSecret is the scope's members of a verified secret entry.
func snapshotSecret(s verify.Secret) signing.SnapshotSecret {
	return signing.SnapshotSecret{
		Name: s.Name, Generation: s.Generation, Tags: s.Tags,
		Readers: signing.Readers(s.Readers), Group: s.Group, GID: s.GID,
	}
}
