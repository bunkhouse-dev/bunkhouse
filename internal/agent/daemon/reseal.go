package daemon

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"bunkhouse.io/internal/agent/identity"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/sopsfile"
	"bunkhouse.io/internal/sopsfile/agex25519"
)

// ResealError is a refusal of Reseal: the rule of C3, "Resealing a root-only
// secret", that failed, numbered as there, and why.
type ResealError struct {
	Rule int
	Err  error
}

func (e *ResealError) Error() string { return fmt.Sprintf("check %d: %v", e.Rule, e.Err) }

func (e *ResealError) Unwrap() error { return e.Err }

func refuse(rule int, format string, args ...any) error {
	return &ResealError{Rule: rule, Err: fmt.Errorf(format, args...)}
}

// Reseal is bunkhoused secret reseal NAME --snapshot HASH: C3, "Resealing a
// root-only secret". It reads the checkpoint from the agent's records in
// cfg.StateDir, which owner must own, without taking their lock, so it runs
// beside the agent; and the host's age key from identityPath. It returns a
// new SOPS file for the root-only secret name, written from nothing under
// C1's rules for the expected recipients of the checkpoint's snapshot, or a
// *ResealError that names the check that failed. It writes nothing on the
// host and changes no record, and the value is in nothing it returns but
// the new file. wall is the wall clock; lastmodified is now, the later of
// it and the time floor.
func Reseal(cfg Config, owner uint32, identityPath, name, snapshotHash string, wall time.Time) ([]byte, error) {
	st, p, snap, err := readCheckpoint(cfg.StateDir, owner)
	if err != nil {
		return nil, err
	}
	// Check 1: "HASH is the hash of the snapshot in the checkpoint."
	if snapshotHash != st.Checkpoint.SnapshotHash {
		return nil, refuse(1, "this host's checkpoint holds snapshot %s (policy serial %d), not %s; if %s is newer, wait until this host has taken it (bunkhoused tick) and run the sync again",
			st.Checkpoint.SnapshotHash, st.Checkpoint.PolicySerial, snapshotHash, snapshotHash)
	}
	id, err := identity.Load(identityPath, owner)
	if err != nil {
		return nil, fmt.Errorf("read this host's identity: %w", err)
	}
	key, err := agex25519.ParseIdentity(id.AgeIdentity)
	if err != nil {
		return nil, fmt.Errorf("read this host's age key: %w", err)
	}
	now := time.Unix(max(wall.Unix(), st.TimeFloor), 0)
	return resealFile(st.Checkpoint.OrgID, snap, p, cfg.HostKey, key, name, now)
}

// resealFile makes checks 2 and 3 of the reseal against the checkpoint's
// snapshot and payload, and writes the new file.
func resealFile(orgID string, snap *signing.Snapshot, p *outer.Payload, hostKey string, key sopsfile.Unwrapper, name string, now time.Time) ([]byte, error) {
	// Check 2: "That snapshot has a secret NAME whose readers is root, and
	// at least one of its tags is a tag of this host."
	var host *signing.SnapshotHost
	for i, h := range snap.Hosts {
		if "ed25519:"+signing.EncodeBase64(h.HostKey) == hostKey {
			host = &snap.Hosts[i]
		}
	}
	if host == nil {
		return nil, refuse(2, "the checkpoint's snapshot does not list this host")
	}
	i := slices.IndexFunc(snap.Secrets, func(s signing.SnapshotSecret) bool { return s.Name == name })
	if i < 0 {
		return nil, refuse(2, "the checkpoint's snapshot has no secret %s", name)
	}
	entry := snap.Secrets[i]
	if entry.Readers != signing.ReadersRoot {
		return nil, refuse(2, "%s is read by the group %s, not by root only; a member of %s runs bunkhouse secret sync %s on a laptop", name, entry.Group, entry.Group, name)
	}
	if !slices.ContainsFunc(entry.Tags, func(t string) bool { return slices.Contains(host.Tags, t) }) {
		return nil, refuse(2, "%s goes to tag %s, and this host %s has tag %s; run the reseal on a host that has the secret",
			name, strings.Join(entry.Tags, ", tag "), host.Name, strings.Join(host.Tags, ", tag "))
	}

	// Check 3: the payload's file "obeys the SOPS profile, it decrypts
	// with the host's key and its message authentication code verifies,
	// and its scope equals the scope computed for NAME from that
	// snapshot".
	j := slices.IndexFunc(p.Secrets, func(s outer.Secret) bool { return s.Name == name })
	if j < 0 {
		return nil, refuse(3, "the checkpoint's bundle carries no file for %s", name)
	}
	f, err := sopsfile.Parse(p.Secrets[j].SOPS)
	if err != nil {
		return nil, refuse(3, "the file of %s in the checkpoint is not in the SOPS profile: %v", name, err)
	}
	doc, err := sopsfile.Open(f, key)
	if err != nil {
		return nil, refuse(3, "the file of %s in the checkpoint does not open with this host's age key: %v", name, err)
	}
	defer clear(doc.Value)
	scope, err := signing.SecretScope(orgID, entry)
	if err != nil {
		return nil, refuse(2, "%v", err)
	}
	if err := doc.CheckScope(scope); err != nil {
		return nil, refuse(3, "the file of %s in the checkpoint was written for another scope; it is not delivered here either, so its value must be given again with bunkhouse secret set %s", name, name)
	}

	// What it writes: "fresh wrappings for the expected recipients. It
	// computes them from the checkpoint's snapshot alone: the
	// age_recipient of every host there that has at least one of the
	// secret's tags."
	var recipients []string
	for _, h := range snap.Hosts {
		if slices.ContainsFunc(entry.Tags, func(t string) bool { return slices.Contains(h.Tags, t) }) && !slices.Contains(recipients, h.AgeRecipient) {
			recipients = append(recipients, h.AgeRecipient)
		}
	}
	return sopsfile.Seal(sopsfile.Document{Scope: doc.Scope, Value: doc.Value}, recipients, now)
}

// readCheckpoint reads the agent's records in dir without their lock, and
// the checkpoint's bundle beside them: its outer payload and its privileged
// snapshot, each checked against the hash the records hold. The agent
// replaces state.json whole and removes a bundle only after a commit has
// named another, so a bundle that has gone between the two reads means a
// commit, and both are read again.
func readCheckpoint(dir string, owner uint32) (state.State, *outer.Payload, *signing.Snapshot, error) {
	for try := 0; ; try++ {
		st, err := state.Read(dir, owner)
		if err != nil {
			return state.State{}, nil, nil, err
		}
		if st.Checkpoint == nil {
			return state.State{}, nil, nil, errors.New("this host has not accepted a bundle yet")
		}
		b, err := readBundle(dir, st.Checkpoint.Bundle)
		if errors.Is(err, fs.ErrNotExist) && try == 0 {
			continue
		}
		if err != nil {
			return state.State{}, nil, nil, fmt.Errorf("read the checkpoint's bundle: %w", err)
		}
		env, err := signing.ParseOuterEnvelope(b)
		if err != nil {
			return state.State{}, nil, nil, fmt.Errorf("read the checkpoint's bundle: %w", err)
		}
		if got := signing.HashOf(env.Payload).String(); got != st.Checkpoint.PayloadHash {
			return state.State{}, nil, nil, fmt.Errorf("the checkpoint's payload hash is %s, not %s", got, st.Checkpoint.PayloadHash)
		}
		p, err := outer.Parse(env.Payload)
		if err != nil {
			return state.State{}, nil, nil, fmt.Errorf("read the checkpoint's bundle: %w", err)
		}
		if got := signing.HashOf(p.Privileged.Payload).String(); got != st.Checkpoint.SnapshotHash {
			return state.State{}, nil, nil, fmt.Errorf("the checkpoint's snapshot is %s, not %s", got, st.Checkpoint.SnapshotHash)
		}
		snap, err := signing.ParseSnapshot(p.Privileged.Payload)
		if err != nil {
			return state.State{}, nil, nil, fmt.Errorf("read the checkpoint's snapshot: %w", err)
		}
		return st, p, snap, nil
	}
}

// maxBundle is C2's limit on bundle.json.
const maxBundle = 64 << 20

// readBundle reads the bundle file name in dir, which must be the name the
// records give a bundle, and checks it against the hash in its name.
func readBundle(dir, name string) ([]byte, error) {
	sum, ok := strings.CutPrefix(name, "bundle-")
	sum, ok2 := strings.CutSuffix(sum, ".json")
	if !ok || !ok2 || len(sum) != 64 || filepath.Base(name) != name {
		return nil, fmt.Errorf("%q is not the name of a bundle file", name)
	}
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxBundle+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxBundle {
		return nil, fmt.Errorf("%s is larger than %d bytes", name, maxBundle)
	}
	got := sha256.Sum256(b)
	if hex.EncodeToString(got[:]) != sum {
		return nil, fmt.Errorf("%s does not hash to its name", name)
	}
	return b, nil
}
