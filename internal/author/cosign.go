package author

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/derive"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/signing"
)

// cosign adds the key's signatures to the signed objects that the change
// already holds. C2, Three modes: "A second admin adds a signature to bytes
// that already exist. The tool verifies that those bytes equal the
// derivation, and changes nothing else: policy_serial, signed_at and every
// other byte of the payload stay."
//
// What it checks before it shows anything is checkWorking's. It shows the
// change against the base, as authoring does, and never against an earlier
// attempt.
func (s *session) cosign(ctx context.Context, files signedFiles) int {
	env, b := s.env, s.base
	w, err := checkWorking(b, files, s.change.policy, s.now)
	if err != nil {
		return failf(env, "%v", err)
	}
	if w.unchanged {
		fmt.Fprintf(env.Stdout, "Nothing to co-sign: the change carries the base's signed files.\n")
		return cli.ExitOK
	}
	c := change{baseRecord: b.head.AdminsRecord, baseSnapshot: b.snapshot, snapshot: w.snapshot, outstanding: s.change.outstanding}
	if w.record != nil {
		c.newRecord = w.record.AdminsRecord
	}
	c.tickets = affectedTickets(s.change.policy, b.head, w.record, b.snapshot, w.snapshot, s.now)
	s.change.files(&c)
	return s.signAndWrite(ctx, c, b.files.chain, w.record, w.head, w.snapEnv)
}

// working is the signed state of a change in the working copy, checked
// against the base by checkWorking.
type working struct {
	// record is the admins record the change adds, or nil. head is the
	// record that judges the snapshot: record, or the base's head.
	record, head *signing.SignedRecord

	// snapEnv is privileged.sig.json of the change, and snapshot what it
	// says. unchanged is set when it is the base's, byte for byte.
	snapEnv   signing.Envelope
	snapshot  *signing.Snapshot
	unchanged bool
}

// checkWorking checks the signed files of a change against its files and
// the base, as a co-signer must before adding a signature to bytes that
// already exist, and as approve must before it takes the head and the
// snapshot from the change (PLAN reading 1):
//
//   - admins.chain.json at the base is a prefix of the change's chain,
//     record for record and byte for byte, and the change adds at most one
//     record (C1, check 8).
//   - An added record says what admins.yaml says, follows the head by the
//     link rules, and breaks no rule over the whole chain. With no added
//     record, admins.yaml matches the head.
//   - The snapshot is the base's, unchanged, with files that give the same
//     content; or it equals the derivation from the files against the base,
//     with signed_at taken from it: so its prev is the base's snapshot, its
//     number the base's plus one, and its admins_head the last record (C1,
//     check 9).
//
// since has no source file. An account whose since in the change's
// snapshot is the new policy_serial and was another at the base is a
// reinstatement (C1, "A reinstatement is authoring that sets since to the
// new policy_serial"), and the derivation reinstates it; every other since
// is the base's. A reinstatement of an account whose owner the files show as
// not active is refused, as sign refuses to make one.
//
// Signatures that fall short of a quorum are not an error here: the change
// may wait for a co-signer.
func checkWorking(b *base, files signedFiles, p *load.Policy, now int64) (*working, error) {
	baseChain := b.files.chain
	if len(files.chain) < len(baseChain) || len(files.chain) > len(baseChain)+1 {
		return nil, fmt.Errorf("the change's admins chain has %d records and the base's %d: a change adds at most one record", len(files.chain), len(baseChain))
	}
	for i := range baseChain {
		if !sameEnvelope(files.chain[i], baseChain[i]) {
			return nil, fmt.Errorf("the base's admins.chain.json is not a prefix of the change's, record for record and byte for byte (check 8): record %d differs", i+1)
		}
	}
	content, err := derive.Record(p.Admins)
	if err != nil {
		return nil, err
	}

	w := &working{head: b.head, snapEnv: files.snapshot}
	if len(files.chain) > len(baseChain) {
		if w.record, err = signing.ParseSignedRecord(files.chain[len(baseChain)]); err != nil {
			return nil, fmt.Errorf("the change's new admins record: %w", err)
		}
		if err := checkNewRecord(b.records, w.record, now); err != nil {
			return nil, fmt.Errorf("the change's new admins record breaks a rule of the chain: %w", err)
		}
		if !derive.SameRecord(content, w.record.AdminsRecord) {
			return nil, fmt.Errorf("admins.yaml does not say what admins record version %d says: the author signs the change again", w.record.Version)
		}
		w.head = w.record
	} else if !derive.SameRecord(content, b.head.AdminsRecord) {
		return nil, errors.New("admins.yaml has changed and the change has no new admins record: the change is authored with bunkhouse sign first")
	}

	if bytes.Equal(w.snapEnv.Payload, b.files.snapshot.Payload) {
		if w.record != nil {
			return nil, fmt.Errorf("the change adds admins record version %d and keeps the base's snapshot, which names the record before it: the author signs the change again", w.record.Version)
		}
		derived, err := derive.Snapshot(p, b.head.Hash, b.snapshot)
		if err != nil {
			return nil, err
		}
		if !derive.SameContent(derived, b.snapshot) {
			return nil, errors.New("the signed files of the change are the base's, and its files give another snapshot: the change is authored with bunkhouse sign first")
		}
		w.snapshot, w.unchanged = b.snapshot, true
		return w, nil
	}
	snap, err := signing.ParseSnapshot(w.snapEnv.Payload)
	if err != nil {
		return nil, fmt.Errorf("the change's snapshot: %w", err)
	}
	if snap.Prev != b.snapshot.Hash || snap.PolicySerial != b.snapshot.PolicySerial+1 {
		return nil, fmt.Errorf("the change's snapshot %d is signed on %s, not on the base's snapshot %d (%s): the author signs it again on the base",
			snap.PolicySerial, snap.Prev, b.snapshot.PolicySerial, b.snapshot.Hash)
	}
	reinstated := reinstatedIn(b.snapshot, snap)
	if err := ownersActive(p, reinstated); err != nil {
		return nil, err
	}
	derived, err := derive.SnapshotWith(p, w.head.Hash, b.snapshot, derive.SinceRule{Reinstate: reinstated})
	if err != nil {
		return nil, err
	}
	derived.SignedAt = snap.SignedAt
	payload, err := derived.Payload()
	if err != nil {
		return nil, fmt.Errorf("the files do not make a snapshot: %w", err)
	}
	if !bytes.Equal(payload, w.snapEnv.Payload) {
		return nil, errors.New("the change's snapshot is not what its files give against the base: the author signs the change again")
	}
	if err := compareSnapshots(b.snapshot, snap); err != nil {
		return nil, err
	}
	w.snapshot = snap
	return w, nil
}

// reinstatedIn names the admin accounts that next reinstates: those whose
// since is next's policy_serial, and another number in base.
func reinstatedIn(base, next *signing.Snapshot) []string {
	var out []string
	for _, a := range next.AdminAccounts {
		if a.Since != next.PolicySerial {
			continue
		}
		for _, o := range base.AdminAccounts {
			if o.Name == a.Name && o.Since != a.Since {
				out = append(out, a.Name)
			}
		}
	}
	return out
}

// ownersActive fails unless the owner of each admin account named is a
// person whom p shows as active. C1: "sign refuses to reinstate an account
// whose owner is not active in the files."
func ownersActive(p *load.Policy, accounts []string) error {
	for _, name := range accounts {
		owner := strings.TrimSuffix(name, adminSuffix)
		i := slices.IndexFunc(p.People, func(person load.Person) bool { return person.Username == owner })
		if i < 0 || !p.People[i].Active() {
			return fmt.Errorf("%s cannot be reinstated: its owner %s is not active in people/people.yaml", name, load.Quote(owner))
		}
	}
	return nil
}

// adminSuffix ends the name of every admin account: <username>-admin.
const adminSuffix = "-admin"

// sameEnvelope reports whether two envelopes are the same bytes: the same
// payload and the same signature entries.
func sameEnvelope(a, b signing.Envelope) bool {
	return bytes.Equal(a.Payload, b.Payload) && slices.EqualFunc(a.Signatures, b.Signatures, func(x, y signing.AdminSignature) bool {
		return x.Admin == y.Admin && x.Key == y.Key && bytes.Equal(x.SSHSig, y.SSHSig)
	})
}
