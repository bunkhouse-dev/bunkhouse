package verify_test

import (
	"errors"
	"slices"
	"testing"

	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/signingtest"
	"bunkhouse.io/internal/signing/sshsig"
)

// line is an organisation with a line of real snapshots, made and signed by
// signingtest: 1, the first; 2, which lists dev-1 as a delegated host; 3,
// which changes nothing else; and fork2, another 2 built on 1.
type line struct {
	org               *verifytest.Org
	s1, s2, s3, fork2 signingtest.Snap
}

func newLine(t *testing.T) line {
	t.Helper()
	l := line{org: verifytest.NewOrg(t, created)}
	head := l.org.Head()
	l.s1 = signingtest.First(t, head, created)
	l.s2 = signingtest.Next(t, l.s1, head.Hash, func(s *signing.Snapshot) { signingtest.AddDelegatedHost(s, "dev-1", "dev") })
	l.s3 = signingtest.Next(t, l.s2, head.Hash, nil)
	l.fork2 = signingtest.Next(t, l.s1, head.Hash, func(s *signing.Snapshot) { signingtest.AddDelegatedHost(s, "dev-2", "dev") })
	return l
}

// held returns s as the snapshot a host holds, with no held run.
func held(s signingtest.Snap) verify.Held {
	return verify.Held{Hash: s.Hash, PolicySerial: s.PolicySerial}
}

func (l line) input(privileged, holds signingtest.Snap, lineage ...signingtest.Snap) verify.SnapshotInput {
	return verify.SnapshotInput{
		Privileged: l.org.Privileged(privileged),
		Lineage:    signingtest.Lineage(issued, lineage...),
		Head:       l.org.Head(),
		OrgID:      verifytest.OrgID,
		Epoch:      l.org.Head().Epoch,
		Held:       held(holds),
	}
}

// holding sets the held run of in to the runs of snaps, which end with the
// held snapshot.
func (l line) holding(in verify.SnapshotInput, snaps ...signingtest.Snap) verify.SnapshotInput {
	in.Held.Run = nil
	for _, s := range snaps {
		in.Held.Run = append(in.Held.Run, s.Ref())
	}
	return in
}

func TestSigned(t *testing.T) {
	l := newLine(t)
	got, err := verify.Signed{}.VerifySnapshot(l.input(l.s2, l.s1, l.s1))
	if err != nil {
		t.Fatal(err)
	}
	host, ok := got.HostByKey(hostKey)
	if !ok || host.Name != "dev-1" || !slices.Equal(host.Tags, []string{"dev"}) {
		t.Errorf("hosts %+v", got.Hosts)
	}
	if tag, _ := got.Tag("dev"); tag.Kind != verify.Delegated || got.PolicySerial != 2 || got.Hash != l.s2.Hash.String() {
		t.Errorf("snapshot %+v", got)
	}

	// Holding privileged itself, or the snapshot its prev names, passes
	// without lineage.
	for _, holds := range []signingtest.Snap{l.s2, l.s1} {
		if _, err := (verify.Signed{}).VerifySnapshot(l.input(l.s2, holds)); err != nil {
			t.Errorf("held %d: %v", holds.PolicySerial, err)
		}
	}

	cases := []struct {
		name string
		in   verify.SnapshotInput
		want error
	}{
		{"behind the lineage", l.input(l.s3, l.s1), verify.ErrBehindLineage},
		{"older", l.input(l.s2, l.s3, l.s1), verify.ErrOlder},
		{"a fork", l.input(l.fork2, l.s2, l.s1), verify.ErrPolicyFork},
		// The held run tells the two apart below the held number: with
		// it, another 2 is a fork and the 2 that 3 is built on is older.
		{"another 2 below the held 3, with the held run", l.holding(l.input(l.fork2, l.s3, l.s1), l.s1, l.s2, l.s3), verify.ErrPolicyFork},
		{"the 2 below the held 3, with the held run", l.holding(l.input(l.s2, l.s3, l.s1), l.s1, l.s2, l.s3), verify.ErrOlder},
		{"below the held run", l.holding(l.input(l.s1, l.s3), l.s2, l.s3), verify.ErrOlder},
		// With the held snapshot alone, every lower number is older.
		{"another 2 below the held 3, alone", l.input(l.fork2, l.s3, l.s1), verify.ErrOlder},
		{"a held run that ends elsewhere", l.holding(l.input(l.s3, l.s3), l.s1, l.s2), nil},
		{"a broken lineage", l.input(l.s3, l.s1, l.s1), signing.ErrLineage},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := (verify.Signed{}).VerifySnapshot(c.in)
			if err == nil || c.want != nil && !errors.Is(err, c.want) {
				t.Errorf("got %v, want %v", err, c.want)
			}
			for _, other := range []error{verify.ErrOlder, verify.ErrBehindLineage, verify.ErrPolicyFork} {
				if other != c.want && errors.Is(err, other) {
					t.Errorf("%v is also %v", err, other)
				}
			}
		})
	}

	unsigned := l.input(l.s2, l.s1)
	unsigned.Privileged.Signatures = nil
	if _, err := (verify.Signed{}).VerifySnapshot(unsigned); err == nil {
		t.Error("an unsigned snapshot passed")
	}
	other := l.input(l.s2, l.s1)
	other.Epoch++
	if _, err := (verify.Signed{}).VerifySnapshot(other); !errors.Is(err, signing.ErrSnapshotHeader) {
		t.Errorf("another epoch: %v", err)
	}
}

// TestSignedPipeline runs steps 1 to 10 with real snapshots and no tickets.
func TestSignedPipeline(t *testing.T) {
	l := newLine(t)
	v := verify.Verifier{Snapshots: verify.Signed{}, Tickets: verify.SignedTickets{}}
	st := verify.State{Pin: l.org.Pin(), Held: held(l.s1)}
	c, err := v.Verify(l.org.Bundle(l.org.DelegatedPayload(t, 7, l.s2, l.s1)), st, wall, wall)
	if err != nil {
		t.Fatal(err)
	}
	if c.Snapshot.PolicySerial != 2 || len(c.Payload.Lineage) != 1 || len(c.Tickets) != 0 {
		t.Errorf("candidate %+v", c)
	}

	// The example's own ticket is well-formed and names another admins
	// record, so it is dropped at step 9 and the bundle passes.
	p := l.org.DelegatedPayload(t, 7, l.s2, l.s1)
	p.Approvals = verifytest.C2Example(t).Approvals
	c, err = v.Verify(l.org.Bundle(p), st, wall, wall)
	if err != nil || len(c.Tickets) != 0 || len(c.Dropped) != 1 || !errors.Is(c.Dropped[0], signing.ErrTicketDropped) {
		t.Fatalf("got %v, dropped %v", err, c)
	}

	// A fork is reported as one.
	_, err = v.Verify(l.org.Bundle(l.org.DelegatedPayload(t, 7, l.fork2, l.s1)), verify.State{Pin: l.org.Pin(), Held: held(l.s2)}, wall, wall)
	rejected(t, err, 8, verify.PolicyFork)

	// A host that took 3 with 1 and 2 in lineage holds the run of that
	// bundle. Offered 2, which 3 is built on, it reports older; offered
	// another 2, a fork.
	run, err := verify.RunOf(l.org.DelegatedPayload(t, 8, l.s3, l.s1, l.s2), verifytest.OrgID)
	if err != nil {
		t.Fatal(err)
	}
	if len(run) != 3 || run[0] != l.s1.Ref() || run[2] != l.s3.Ref() {
		t.Fatalf("the held run is %v", run)
	}
	st = verify.State{Pin: l.org.Pin(), Held: held(l.s3)}
	st.Held.Run = run
	_, err = v.Verify(l.org.Bundle(l.org.DelegatedPayload(t, 9, l.s2, l.s1)), st, wall, wall)
	rejected(t, err, 8, verify.Older)
	_, err = v.Verify(l.org.Bundle(l.org.DelegatedPayload(t, 9, l.fork2, l.s1)), st, wall, wall)
	rejected(t, err, 8, verify.PolicyFork)
}

// RunOf reads the run of a payload as step 8 does, and refuses a payload
// whose privileged member is not a snapshot of the org_id or whose lineage
// does not lead from it.
func TestRunOf(t *testing.T) {
	l := newLine(t)
	run, err := verify.RunOf(l.org.DelegatedPayload(t, 7, l.s2), verifytest.OrgID)
	if err != nil || len(run) != 2 || run[0] != l.s1.Ref() || run[1] != l.s2.Ref() {
		t.Errorf("the run of 2 without lineage: %v, %v", run, err)
	}
	if _, err := verify.RunOf(l.org.DelegatedPayload(t, 7, l.s2), "org-aaaaaaaaaa"); !errors.Is(err, signing.ErrOrgID) {
		t.Errorf("another org_id: %v", err)
	}
	if _, err := verify.RunOf(l.org.DelegatedPayload(t, 7, l.s3, l.s1), verifytest.OrgID); !errors.Is(err, signing.ErrLineage) {
		t.Errorf("a broken lineage: %v", err)
	}
}

func TestFromSigning(t *testing.T) {
	key, err := sshsig.ParsePublicKey("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGtQUDdJzEH9Ym4CHZJZBhPoiZgEhPJCU8V5o3/vvvTn")
	if err != nil {
		t.Fatal(err)
	}
	h := signing.HashOf([]byte("bashrc"))
	got := verify.FromSigning(&signing.Snapshot{
		PolicySerial:     4,
		AdminAccounts:    []signing.AdminAccount{{Name: "tim-admin", UID: 25001, Since: 2, Keys: []*sshsig.PublicKey{key}, Dotfiles: []signing.SignedDotfile{{Path: ".bashrc", Mode: 0o644, Hash: h}}}},
		Secrets:          []signing.SnapshotSecret{{Name: "hf-token"}},
		Tags:             []signing.SnapshotTag{{Name: "gpu", Kind: signing.Protected, StandingAdmins: []string{"tim-admin"}, AllowedLocalGroups: []string{"render"}, Addons: []string{"postgres-roles"}}},
		RevokedApprovals: []string{"apr-1"},
	})
	a := got.AdminAccounts[0]
	if a.Name != "tim-admin" || a.UID != 25001 || a.Keys[0] != key.String() || a.Dotfiles[0].Hash != h.String() {
		t.Errorf("admin account %+v", a)
	}
	if got.Secrets[0].Name != "hf-token" || got.Tags[0].Kind != verify.Protected || got.Tags[0].Addons[0] != "postgres-roles" || got.RevokedApprovals[0] != "apr-1" {
		t.Errorf("snapshot %+v", got)
	}
}
