package release_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"bunkhouse.io/internal/build/buildtest"
	"bunkhouse.io/internal/build/history"
	"bunkhouse.io/internal/build/history/memhistory"
	"bunkhouse.io/internal/build/release"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/policy/source/memsource"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/signing/sshsig/sshsigtest"
)

type softKey struct{ *sshsigtest.SoftKey }

func (k softKey) SignSSH(t testing.TB, namespace string, msg []byte) string {
	return k.Sign(t, msg, sshsigtest.Good(namespace))
}

func org(t *testing.T) *buildtest.Org {
	return buildtest.New(t, softKey{sshsigtest.NewSoftKeyFromSeed(t, sshsig.KeyTypeEd25519, "", "release/tim")}, "release")
}

// hist returns the trees as accepted states, oldest first, named s0, s1, ...
func hist(t *testing.T, trees ...*memsource.Mem) *memhistory.Mem {
	t.Helper()
	var states []history.State
	for i, tree := range trees {
		states = append(states, history.State{ID: fmt.Sprintf("s%d", i), Files: tree})
	}
	h, err := memhistory.New(states...)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func check(t *testing.T, h history.History, anchor signing.Anchor) (*release.Verified, error) {
	t.Helper()
	v, err := release.Check(context.Background(), h, anchor, buildtest.Now)
	if err == nil {
		t.Cleanup(v.Close)
	}
	return v, err
}

// The signed first-login example passes from its own anchor.
func TestExamplePasses(t *testing.T) {
	o := org(t)
	v, err := check(t, hist(t, o.State()), o.Anchor())
	if err != nil {
		t.Fatal(err)
	}
	if v.State.ID != "s0" || v.Head().Version != 1 || v.Snapshot.PolicySerial != 1 || len(v.FollowUps) != 0 {
		t.Fatalf("verified: %+v", v)
	}
	if len(v.Policy.People) != 1 {
		t.Errorf("policy: %+v", v.Policy)
	}
}

// Each way the release check refuses the accepted policy.
func TestRefused(t *testing.T) {
	cases := []struct {
		name   string
		change func(t *testing.T, o *buildtest.Org) signing.Anchor
		want   error
	}{
		{"a blocking finding", func(t *testing.T, o *buildtest.Org) signing.Anchor {
			o.Edit("groups.yaml", "gid: 40100", "gid: 30100")
			return o.Anchor()
		}, release.ErrFindings},
		{"a file the loader does not read", func(t *testing.T, o *buildtest.Org) signing.Anchor {
			o.Tree.WriteString("people/service-accounts.yaml", "schema: 1\n")
			return o.Anchor()
		}, release.ErrFindings},
		{"admins.yaml changed and not signed", func(t *testing.T, o *buildtest.Org) signing.Anchor {
			o.Edit("admins.yaml", "privileged: 24h", "privileged: 12h")
			return o.Anchor()
		}, release.ErrAdminsYAML},
		{"a signed file changed and not signed", func(t *testing.T, o *buildtest.Org) signing.Anchor {
			o.Tree.WriteString("machines/gpu.yaml", "schema: 1\n")
			o.Edit("retired-ids", "tag dev delegated 2026-12-17\n", "tag dev delegated 2026-12-17\ntag gpu protected 2026-12-17\n")
			return o.Anchor()
		}, release.ErrSnapshot},
		{"the snapshot names an earlier record", func(t *testing.T, o *buildtest.Org) signing.Anchor {
			old, _ := o.Tree.Read(signed.SnapshotFile)
			o.Edit("admins.yaml", "privileged: 24h", "privileged: 12h")
			o.Sign()
			anchor := o.Anchor()
			o.Tree.Write(signed.SnapshotFile, old)
			return anchor
		}, release.ErrSnapshot},
		{"the snapshot has no signature", func(t *testing.T, o *buildtest.Org) signing.Anchor {
			e := o.Snapshots[0]
			e.Signatures = nil
			b, err := signed.WriteSnapshot(e)
			if err != nil {
				t.Fatal(err)
			}
			o.Tree.Write(signed.SnapshotFile, b)
			return o.Anchor()
		}, signing.ErrQuorum},
		{"the snapshot signed by another key", func(t *testing.T, o *buildtest.Org) signing.Anchor {
			other := softKey{sshsigtest.NewSoftKeyFromSeed(t, sshsig.KeyTypeEd25519, "", "release/mallory")}
			e := o.Snapshots[0]
			sig, _ := signing.DecodeBase64(other.SignSSH(t, signing.SnapshotDomain, e.Payload))
			e.Signatures = []signing.AdminSignature{{Admin: "tim", Key: o.Admin.Public().Fingerprint(), SSHSig: sig}}
			b, err := signed.WriteSnapshot(e)
			if err != nil {
				t.Fatal(err)
			}
			o.Tree.Write(signed.SnapshotFile, b)
			return o.Anchor()
		}, signing.ErrQuorum},
		{"an anchor of another org", func(t *testing.T, o *buildtest.Org) signing.Anchor {
			a := o.Anchor()
			a.OrgID = "org-0000000000"
			return a
		}, signing.ErrAnchorOrg},
		{"an anchor whose record is not in the chain", func(t *testing.T, o *buildtest.Org) signing.Anchor {
			a := o.Anchor()
			a.RecordHash = signing.HashOf([]byte("another record"))
			return a
		}, signing.ErrAnchorNotInChain},
		{"an anchor whose snapshot is not this one", func(t *testing.T, o *buildtest.Org) signing.Anchor {
			a := o.Anchor()
			a.SnapshotHash = signing.HashOf([]byte("another snapshot"))
			return a
		}, signing.ErrNotBuiltOn},
		{"the chain dated ahead", func(t *testing.T, o *buildtest.Org) signing.Anchor {
			o.Clock = buildtest.Now.Unix() + 3600
			o.Edit("admins.yaml", "privileged: 24h", "privileged: 12h")
			o.Sign()
			return o.Anchor()
		}, signing.ErrDatedAhead},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := org(t)
			anchor := c.change(t, o)
			_, err := check(t, hist(t, o.State()), anchor)
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}

// a history of four accepted states: snapshot 1; an unsigned change; the
// snapshot bumped to 2; and to 3 with a new admins record.
func fourStates(t *testing.T) (*buildtest.Org, []*memsource.Mem) {
	o := org(t)
	trees := []*memsource.Mem{o.State()}
	o.Edit("people/people.yaml", "name: \"Tim\"", "name: \"Tim B\"")
	trees = append(trees, o.State())
	o.Bump()
	trees = append(trees, o.State())
	o.Edit("admins.yaml", "privileged: 24h", "privileged: 12h")
	o.Sign()
	trees = append(trees, o.State())
	return o, trees
}

// The snapshots between the anchor's and the accepted policy's are found in
// earlier accepted states, and a snapshot that no accepted state holds stops
// the check.
func TestAnchorThroughHistory(t *testing.T) {
	o, trees := fourStates(t)
	first := signing.Anchor{OrgID: o.Head().OrgID, Version: 1, RecordHash: signing.HashOf(o.Chain[0].Payload), PolicySerial: 1, SnapshotHash: signing.HashOf(o.Snapshots[0].Payload)}
	v, err := check(t, hist(t, trees...), first)
	if err != nil {
		t.Fatal(err)
	}
	if v.Snapshot.PolicySerial != 3 || v.Head().Version != 2 {
		t.Fatalf("verified %d under %d", v.Snapshot.PolicySerial, v.Head().Version)
	}
	built := v.BuiltOn()
	if len(built) != 2 || !bytes.Equal(built[0], o.Snapshots[0].Payload) || !bytes.Equal(built[1], o.Snapshots[1].Payload) {
		t.Errorf("BuiltOn: %d snapshots", len(built))
	}

	// Without the state that holds snapshot 2.
	_, err = check(t, hist(t, trees[0], trees[1], trees[3]), first)
	if !errors.Is(err, signing.ErrSnapshotMissing) {
		t.Fatalf("got %v", err)
	}
}

// Since gives the published state's snapshot and those accepted after it,
// and checks every step.
func TestSince(t *testing.T) {
	o, trees := fourStates(t)
	v, err := check(t, hist(t, trees...), o.Anchor())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		id        string
		published []byte
		between   int
	}{
		{"s0", o.Snapshots[0].Payload, 1},
		{"s1", o.Snapshots[0].Payload, 1},
		{"s2", o.Snapshots[1].Payload, 0},
		{"s3", o.Snapshots[2].Payload, 0},
	} {
		published, between, found, err := v.Since(c.id)
		if err != nil || !found {
			t.Fatalf("%s: %v %v", c.id, found, err)
		}
		if !bytes.Equal(published, c.published) || len(between) != c.between {
			t.Errorf("%s: published %d bytes, %d between", c.id, len(published), len(between))
		}
		if c.between == 1 && !bytes.Equal(between[0], o.Snapshots[1].Payload) {
			t.Errorf("%s: between is not snapshot 2", c.id)
		}
	}
	if _, _, found, err := v.Since("elsewhere"); found || err != nil {
		t.Errorf("an unknown state: %v %v", found, err)
	}
}

// A snapshot that was never accepted between two accepted states breaks the
// steps of check 9.
func TestSinceSkipsAStep(t *testing.T) {
	o := org(t)
	first := o.State()
	o.Bump() // signed on a change that was never accepted
	o.Bump()
	v, err := check(t, hist(t, first, o.State()), o.Anchor())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, found, err := v.Since("s0"); !found || !errors.Is(err, release.ErrStep) {
		t.Fatalf("got %v %v", found, err)
	}
}

// A state between whose snapshot does not reach its quorum breaks the steps.
func TestSinceUnsignedStep(t *testing.T) {
	o := org(t)
	first := o.State()
	o.Bump()
	middle := o.State()
	e := o.Snapshots[1]
	e.Signatures = nil
	b, err := signed.WriteSnapshot(e)
	if err != nil {
		t.Fatal(err)
	}
	middle.Write(signed.SnapshotFile, b)
	o.Bump()
	v, err := check(t, hist(t, first, middle, o.State()), o.Anchor())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := v.Since("s0"); !errors.Is(err, release.ErrStep) {
		t.Fatalf("got %v", err)
	}
}

// The check runs at the clock it is given.
func TestClock(t *testing.T) {
	o := org(t)
	if _, err := release.Check(context.Background(), hist(t, o.State()), o.Anchor(), time.Unix(o.Clock-3600, 0)); !errors.Is(err, signing.ErrDatedAhead) {
		t.Fatalf("got %v", err)
	}
}
