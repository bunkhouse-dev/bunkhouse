package signing_test

import (
	"slices"
	"strings"
	"sync"
	"testing"

	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/signingtest"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/signing/sshsig/sshsigtest"
)

// What the tests of the snapshot, of lineage and of the tools' check share:
// the snapshot of the example under "Privileged snapshot" in C2 with every
// value C2 cuts short filled in, the first snapshot of an organisation, and
// lines of snapshots, each linked to the one before.
//
// Every key is made from a fixed seed, so the snapshots are the same bytes on
// every run and can be kept as test vectors in testdata.

// signedAt1 is when the first snapshot was signed: the created_at of version
// 1 of the chain. Each later snapshot of a line is signed an hour after the
// one before. The example, numbered 18, has the signed_at of C2's example.
const (
	signedAt1      = created1
	signedAtSample = 1797499800
	enrolledAt     = 1797413400
	bashrc         = "PS1='\\u@\\h:\\w# '\nalias ll='ls -l'\n"
)

// snap is a snapshot as the tests use it: parsed, with its payload.
type snap = signingtest.Snap

// finish writes s as its payload and parses it back.
func finish(t testing.TB, s *signing.Snapshot) snap { return signingtest.Finish(t, s) }

// firstSnapshot returns the first snapshot of the organisation of the test
// chain. C2: "The first snapshot of an organisation, written by bunkhouse
// init, has policy_serial 1, a null prev and five empty lists." It is signed
// under version 1 of the chain, which is what init writes.
func firstSnapshot(t testing.TB) snap {
	t.Helper()
	return signingtest.First(t, testChain(t).records[0], signedAt1)
}

// nextSnapshot returns the snapshot that replaces s and changes nothing else:
// the next number, s's hash as prev, an hour later, and signed under head.
// change, when it is not nil, changes it further before it is written.
func nextSnapshot(t testing.TB, s snap, head signing.Hash, change func(*signing.Snapshot)) snap {
	t.Helper()
	return signingtest.Next(t, s, head, change)
}

// line returns the accepted line of snapshots numbered 1 to to: the first
// snapshot of the organisation and each one after it signed under head with
// nothing else changed, except that 18 is the example of C2 and 19 deletes
// sarah-admin, as the accepted 19 of C2's policy fork example does.
// line(t, head, 21)[i] is the snapshot numbered i+1.
func line(t testing.TB, head signing.Hash, to int64) []snap {
	t.Helper()
	out := []snap{firstSnapshot(t)}
	for n := int64(2); n <= to; n++ {
		prev := out[len(out)-1]
		switch n {
		case 18:
			out = append(out, finish(t, example(t, prev.Hash, head)))
		case 19:
			out = append(out, nextSnapshot(t, prev, head, func(s *signing.Snapshot) {
				s.AdminAccounts = slices.DeleteFunc(slices.Clone(s.AdminAccounts), func(a signing.AdminAccount) bool { return a.Name == "sarah-admin" })
			}))
		default:
			out = append(out, nextSnapshot(t, prev, head, nil))
		}
	}
	return out
}

// lineageOf returns snaps as the entries of lineage, each with last_carried 0.
func lineageOf(snaps ...snap) []signing.LineageEntry { return signingtest.Lineage(0, snaps...) }

// headHash returns the hash of the head of the test chain, version 3.
func headHash(t testing.TB) signing.Hash {
	t.Helper()
	return testChain(t).records[2].Hash
}

// testChain returns the chain that passes (chainSpec{}), which is made once:
// it is the same bytes every time, and signing it each time is slow.
func testChain(t testing.TB) built {
	t.Helper()
	chainOnce.Do(func() { chainMade = build(t, chainSpec{}) })
	if len(chainMade.records) != 3 {
		t.Fatal("the test chain was not made")
	}
	return chainMade
}

var (
	chainOnce sync.Once
	chainMade built
)

// example returns the snapshot of the example under "Privileged snapshot" in
// C2, numbered 18, with prev and admins_head as given. What C2 cuts short is
// filled in: the host keys, age recipients and admin accounts' keys are real
// keys made from seeds, and the hash of tim-admin's .bashrc is that of
// bashrc.
func example(t testing.TB, prev, head signing.Hash) *signing.Snapshot {
	t.Helper()
	host := func(name string, tag string) signing.SnapshotHost {
		return signing.SnapshotHost{
			Name:         name,
			HostKey:      signingtest.HostKey(name),
			AgeRecipient: signingtest.AgeRecipient(name),
			Tags:         []string{tag},
			EnrolledAt:   enrolledAt,
		}
	}
	return &signing.Snapshot{
		OrgID:        orgID,
		Epoch:        1,
		AdminsHead:   head,
		PolicySerial: 18,
		Prev:         prev,
		SignedAt:     signedAtSample,
		Hosts:        []signing.SnapshotHost{host("dev-1", "dev"), host("gpu-3", "gpu"), host("inf-1", "inference")},
		Tags: []signing.SnapshotTag{
			{Name: "dev", Kind: signing.Delegated},
			{Name: "gpu", Kind: signing.Protected, StandingAdmins: []string{"tim-admin"},
				AllowedLocalGroups: []string{"render"}, Addons: []string{"postgres-roles"}},
			{Name: "inference", Kind: signing.Protected, AdminOnly: true, StandingAdmins: []string{"priya-admin", "tim-admin"}},
		},
		AdminAccounts: []signing.AdminAccount{
			{Name: "priya-admin", UID: 25007, Since: 3, Keys: loginKeys(t, "priya-admin", sshsig.KeyTypeECDSASK)},
			{Name: "sarah-admin", UID: 25042, Since: 12, Keys: loginKeys(t, "sarah-admin", sshsig.KeyTypeEd25519SK)},
			{Name: "tim-admin", UID: 25001, Since: 2, Keys: loginKeys(t, "tim-admin", sshsig.KeyTypeEd25519SK, sshsig.KeyTypeEd25519SK),
				Dotfiles: []signing.SignedDotfile{{Path: ".bashrc", Mode: 0o644, Hash: signing.HashOf([]byte(bashrc))}}},
		},
		Secrets: []signing.SnapshotSecret{
			{Name: "aws-research", Generation: 1, Tags: []string{"gpu"}, Readers: signing.ReadersGroup,
				Group: "ml-readers", GID: 40112, HomeLink: ".aws/credentials", Restart: signing.RestartManual},
			{Name: "hf-token", Generation: 1, Tags: []string{"gpu"}, Readers: signing.ReadersGroup,
				Group: "ml-research", GID: 40107, EnvVar: "HF_TOKEN", Restart: signing.RestartManual},
			{Name: "models-deploy-key", Generation: 1, Tags: []string{"inference"}, Readers: signing.ReadersRoot,
				Services: []string{"model-server.service"}, Restart: signing.RestartAuto},
		},
	}
}

// loginKeys returns the login keys of the admin account called name, one of
// each type given, sorted as a snapshot lists them.
func loginKeys(t testing.TB, name string, types ...string) []*sshsig.PublicKey {
	t.Helper()
	var keys []*sshsig.PublicKey
	for i, typ := range types {
		keys = append(keys, sshsigtest.NewSoftKeyFromSeed(t, typ, "ssh:", "login/"+name+"/"+string(rune('0'+i))).Public())
	}
	slices.SortFunc(keys, func(a, b *sshsig.PublicKey) int { return strings.Compare(a.String(), b.String()) })
	return keys
}

// snapTree returns the object a snapshot payload decodes to.
func snapTree(t testing.TB, payload []byte) signing.Object {
	t.Helper()
	obj, err := signing.Decode(payload, signing.Rules{MaxBytes: signing.MaxSnapshot, NullMembers: []string{"prev"}})
	if err != nil {
		t.Fatal(err)
	}
	return obj
}

// envelope returns the envelope of s signed by people.
func envelope(t testing.TB, s snap, people ...person) signing.Envelope {
	t.Helper()
	return s.Envelope(t, people...)
}
