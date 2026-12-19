package author

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"

	"bunkhouse.io/internal/author/anchors"
	"bunkhouse.io/internal/author/signer"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/signing"
)

// Accepted is the accepted policy as the tools verify it before they sign:
// its admins chain and snapshot, trusted from the configured anchor and the
// tools' memory. The secret commands take host recipients and scopes from
// it, or from a snapshot signed on top of it (InHand). C1, "Expected
// recipients": "Host recipients are never taken from machines/enrolled.yaml
// directly, only from the snapshot after its signatures have been checked
// from a trusted anchor (C2). The secrets CLI also refuses to work from a
// base that is behind the newest state it has verified".
type Accepted struct {
	b *base
}

// Snapshot is the accepted policy's verified snapshot.
func (a *Accepted) Snapshot() *signing.Snapshot { return a.b.snapshot }

// Head is the head of the accepted policy's admins chain.
func (a *Accepted) Head() *signing.AdminsRecord { return a.b.head.AdminsRecord }

// VerifyAccepted verifies the accepted policy as bunkhouse sign does: the
// Git ref baseRef of the repository that holds dir, with the accepted states
// before it on its first-parent line, or the directory baseDir when it is
// given. A base that is not the newest the tools have verified, or built on
// it, is refused with "update your copy of the policy directory". Once it
// verifies, the tools remember it, as after a signing.
func VerifyAccepted(ctx context.Context, dir, baseRef, baseDir string) (*Accepted, error) {
	d := osDeps()
	store, err := d.store()
	if err != nil {
		return nil, err
	}
	configured, err := store.Configured("", d.getenv(anchors.EnvAnchor))
	if err != nil {
		return nil, err
	}
	quiet := &cli.Env{Stdin: bytes.NewReader(nil), Stdout: io.Discard, Stderr: io.Discard}
	baseSrc, earlier, closeBase, err := openBase(ctx, quiet, signFlags{dir: dir, baseRef: baseRef, base: baseDir})
	if err != nil {
		return nil, fmt.Errorf("the accepted policy: %w", err)
	}
	defer closeBase()
	b, err := verifyBase(baseSrc, earlier, store, configured, d.now().Unix())
	if err != nil {
		return nil, err
	}
	return &Accepted{b: b}, nil
}

// InHand is the snapshot a change in a working copy is made under, once
// its signatures are checked.
type InHand struct {
	Snapshot *signing.Snapshot

	// Accepted is set when the working copy's snapshot is the accepted
	// policy's own.
	Accepted bool

	// Signers are the admins whose signatures on a snapshot signed on top
	// of the accepted one count, and Waiting says that they do not reach
	// quorum.privileged yet.
	Signers []string
	Waiting bool
}

// ErrNotOnTop is a working copy whose snapshot is neither the accepted
// policy's nor signed on top of it.
var ErrNotOnTop = errors.New("bring the change up to the accepted policy and sign it again")

// InHand returns the snapshot of the working copy in dir, if the secret
// commands may write under it. C1: the secrets CLI "encrypts only when the
// copy's snapshot is the base's, or was signed on top of it (its prev is
// the hash of the base's snapshot). On a proposed change whose snapshot is
// neither, it refuses: bring the change up to the accepted policy and sign
// again."
//
// A snapshot signed on top is taken only with the same admins chain as the
// accepted policy, and only when every signature on it counts under the
// head and at least one does: anyone who can push a branch can write a
// prev, and only an admin can add a host. The quorum need not be reached
// yet, so that an admin's own flow writes the secret in the same change it
// signs; Waiting says so.
func (a *Accepted) InHand(dir string) (*InHand, error) {
	src, closeDir, err := openState(dir)
	if err != nil {
		return nil, err
	}
	defer closeDir()
	files, err := readSigned(src)
	if err != nil {
		return nil, fmt.Errorf("the change in %s: %w", dir, err)
	}
	base := a.b
	hash := signing.HashOf(files.snapshot.Payload)
	if hash == base.snapshot.Hash {
		return &InHand{Snapshot: base.snapshot, Accepted: true}, nil
	}
	s, err := signing.ParseSnapshot(files.snapshot.Payload)
	if err != nil {
		return nil, fmt.Errorf("the snapshot in %s: %w", dir, err)
	}
	if s.Prev != base.snapshot.Hash {
		return nil, fmt.Errorf("%w: the snapshot in %s (number %d) is neither the accepted policy's (number %d) nor signed on top of it",
			ErrNotOnTop, dir, s.PolicySerial, base.snapshot.PolicySerial)
	}
	if !sameChain(files.chain, base.files.chain) || s.AdminsHead != base.head.Hash {
		return nil, fmt.Errorf("the change in %s also changes admins.yaml: secrets are written under the admins record that is accepted, so get that change accepted first", dir)
	}
	head := base.head
	t, err := signing.VerifyAdminSigned(files.snapshot.Payload, signing.SnapshotDomain, files.snapshot.Signatures,
		signing.Judge{Admins: head.Admins, Quorum: head.Quorum.Privileged, Domain: signing.SnapshotDomain})
	if err != nil && !errors.Is(err, signing.ErrQuorum) {
		return nil, fmt.Errorf("the snapshot in %s: %w", dir, err)
	}
	if len(t.Ignored) > 0 {
		return nil, fmt.Errorf("the snapshot in %s carries a signature that does not count (%s, %s): sign it again", dir, t.Ignored[0].Admin, t.Ignored[0].Err)
	}
	if len(t.Signers) == 0 {
		return nil, fmt.Errorf("the snapshot in %s is not signed by any admin: run bunkhouse sign, or ask an admin", dir)
	}
	return &InHand{Snapshot: s, Signers: t.Signers, Waiting: !t.Reached()}, nil
}

// sameChain reports whether two chains hold the same records.
func sameChain(a, b []signing.Envelope) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i].Payload, b[i].Payload) {
			return false
		}
	}
	return true
}

// AdminOf returns the name under which the accepted head lists the key in
// keyLine, a public key line, or "" when it lists it under no admin: the
// person who holds it cannot sign.
func (a *Accepted) AdminOf(keyLine string) string {
	k, _, err := signer.ParseKeyLine(keyLine)
	if err != nil {
		return ""
	}
	return adminOf(a.b.head.AdminsRecord, k)
}
