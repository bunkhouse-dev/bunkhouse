package signing_test

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
)

// The tests of step 8: a host's check that a bundle's snapshot is the one it
// holds or built on it through lineage, with each outcome C2 gives, and the
// fixtures C2 lists for it.

// world is the accepted line of snapshots 1 to 21 under the head of the test
// chain, and what a host checks a bundle against.
type world struct {
	head *signing.AdminsRecord
	line []snap // line[i] is the accepted snapshot numbered i+1
}

func newWorld(t testing.TB) world {
	t.Helper()
	head := testChain(t).records[2]
	return world{head: head, line: line(t, head.Hash, 21)}
}

// at returns the accepted snapshot numbered n.
func (w world) at(n int) snap { return w.line[n-1] }

// check returns the check of a host of the test chain that holds held.
func (w world) check(held signing.SnapshotRef) signing.SnapshotCheck {
	return signing.SnapshotCheck{Head: w.head, OrgID: orgID, Epoch: 1, Held: held}
}

// offer runs step 8 on a bundle whose privileged is s, signed by tim, with the
// lineage given, on a host that holds held and knows no held run.
func (w world) offer(t *testing.T, held signing.SnapshotRef, s snap, lineage ...snap) (*signing.Snapshot, error) {
	t.Helper()
	return w.offerHolding(t, signing.Run{held}, s, lineage...)
}

// offerHolding is offer on a host whose held run is heldRun, which ends with
// the snapshot it holds.
func (w world) offerHolding(t *testing.T, heldRun signing.Run, s snap, lineage ...snap) (*signing.Snapshot, error) {
	t.Helper()
	c := w.check(heldRun[len(heldRun)-1])
	c.HeldRun = heldRun
	got, err := c.Verify(envelope(t, s, tim(t)), lineageOf(lineage...))
	if err != nil {
		if got != nil {
			t.Error("an error and a snapshot")
		}
		checkMessage(t, err)
	} else if got.Hash != s.Hash {
		t.Error("Verify returned another snapshot")
	}
	return got, err
}

// must checks that err is want, or nil when want is nil.
func must(t *testing.T, err, want error) {
	t.Helper()
	if want == nil {
		if err != nil {
			t.Fatalf("got %v, want the snapshot to pass", err)
		}
		return
	}
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
	for _, other := range []error{signing.ErrLineage, signing.ErrOlder, signing.ErrBehindLineage, signing.ErrPolicyFork} {
		if other != want && errors.Is(err, other) {
			t.Errorf("%v is also %v", err, other)
		}
	}
}

// C2's example under "Privileged snapshot": "inf-1 holds snapshot 18 ... and
// inf-1 missed the bundle with 19. The next bundle carries 20 in privileged
// and 19 in lineage. 20's prev is the hash of 19, and 19's prev is
// sha256:41d7..., so inf-1 takes 20."
func TestLineageExampleInf1(t *testing.T) {
	w := newWorld(t)
	got, err := w.offer(t, w.at(18).Ref(), w.at(20), w.at(19))
	must(t, err, nil)
	if got.PolicySerial != 20 {
		t.Errorf("took %d", got.PolicySerial)
	}
}

// Every way a host reaches its snapshot in the run: as privileged itself, as
// privileged's prev with no lineage, as an entry, as the first entry's prev,
// and two snapshots behind in one bundle (C2 fixtures: "a host two snapshots
// behind that catches up in one bundle").
func TestLineageAccepts(t *testing.T) {
	w := newWorld(t)
	for _, c := range []struct {
		name    string
		held    int
		offered int
		lineage []int
	}{
		{"the held snapshot itself", 20, 20, nil},
		{"the held snapshot itself, with lineage", 20, 20, []int{18, 19}},
		{"one after, with no lineage", 19, 20, nil},
		{"two after, with 19 in lineage", 18, 20, []int{19}},
		{"held as the first entry", 18, 21, []int{18, 19, 20}},
		{"held as the first entry's prev", 17, 21, []int{18, 19, 20}},
		{"three after, in one bundle", 18, 21, []int{19, 20}},
		{"the second after the first", 1, 3, []int{2}},
		{"the third after the first, with the first in lineage", 1, 4, []int{1, 2, 3}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var lineage []snap
			for _, n := range c.lineage {
				lineage = append(lineage, w.at(n))
			}
			_, err := w.offer(t, w.at(c.held).Ref(), w.at(c.offered), lineage...)
			must(t, err, nil)
		})
	}
}

// C2 fixtures, "lineage": a bundle with one entry of lineage missing; an
// entry whose prev is wrong; an entry whose policy_serial is not one below
// the next; an entry that is not a snapshot payload.
func TestLineageBroken(t *testing.T) {
	w := newWorld(t)
	head := w.head.Hash
	held := w.at(17).Ref()

	// 19 off by one: its prev is 18's hash and its number 20, and the 21 on
	// top of it names it as prev. Every signature is in order.
	offBy := nextSnapshot(t, w.at(18), head, func(s *signing.Snapshot) { s.PolicySerial = 20 })
	onOffBy := nextSnapshot(t, offBy, head, nil)
	// 19 whose prev is 17's hash rather than 18's.
	wrongPrev := nextSnapshot(t, w.at(18), head, func(s *signing.Snapshot) { s.Prev = w.at(17).Hash })
	onWrongPrev := nextSnapshot(t, wrongPrev, head, nil)

	records := testChain(t).envelopes
	other := nextSnapshot(t, w.at(18), head, func(s *signing.Snapshot) { s.OrgID = "org-aaaaaaaaaa" })
	bad := func(payload []byte) snap { return snap{Payload: payload} }
	big := append([]byte{'{'}, bytes.Repeat([]byte(" "), signing.MaxSnapshot)...)
	big = append(big, w.at(19).Payload[1:]...)

	for _, c := range []struct {
		name    string
		offered snap
		lineage []snap
		says    string
	}{
		{"one entry missing", w.at(21), []snap{w.at(18), w.at(20)}, "lineage[1] is 20"},
		{"the last entry missing", w.at(21), []snap{w.at(18), w.at(19)}, "privileged is 21"},
		{"two entries swapped", w.at(21), []snap{w.at(19), w.at(18), w.at(20)}, "lineage[1] is 18"},
		{"an entry twice", w.at(20), []snap{w.at(19), w.at(19)}, "lineage[1] is 19"},
		{"an entry whose prev is wrong", onWrongPrev, []snap{w.at(18), wrongPrev}, "lineage[1] is 19"},
		{"an entry whose policy_serial is not one below the next", onOffBy, []snap{w.at(18), offBy}, "lineage[1] is 20"},
		{"an entry that is an admins record", w.at(20), []snap{bad(records[0].Payload), w.at(19)}, "bunkhouse-admins-v1"},
		{"an entry that is not JSON", w.at(20), []snap{bad([]byte("snapshot 18")), w.at(19)}, "byte 0"},
		{"an entry with a byte after the object", w.at(20), []snap{bad(append(bytes.Clone(w.at(19).Payload), '\n'))}, "after the object"},
		{"an entry of another organisation", w.at(20), []snap{other}, "org-aaaaaaaaaa"},
		{"an entry over 4 MiB", w.at(20), []snap{bad(big)}, "over the limit"},
		{"an entry with no prev", w.at(20), []snap{bad(bytesOf(t, drop(snapTree(t, w.at(19).Payload), "prev")))}, `"prev"`},
		{"an entry with policy_serial 0", w.at(20), []snap{bad(bytesOf(t, set(snapTree(t, w.at(19).Payload), I(0), "policy_serial")))}, "0"},
		{"an entry with a null prev and the number 19", w.at(20), []snap{bad(bytesOf(t, set(snapTree(t, w.at(19).Payload), signing.Null{}, "prev")))}, "null"},
		{"an entry with policy_serial as a string", w.at(20), []snap{bad(bytesOf(t, set(snapTree(t, w.at(19).Payload), S("19"), "policy_serial")))}, "policy_serial"},
		{"an entry with org_id as a number", w.at(20), []snap{bad(bytesOf(t, set(snapTree(t, w.at(19).Payload), I(1), "org_id")))}, "org_id"},
		{"an entry with domain as a number", w.at(20), []snap{bad(bytesOf(t, set(snapTree(t, w.at(19).Payload), I(1), "domain")))}, "domain"},
		{"an entry with a null in it", w.at(20), []snap{bad(bytes.Replace(w.at(19).Payload, []byte(`"signed_at":`), []byte(`"signed_at":null,"x":`), 1))}, "null"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := w.offer(t, held, c.offered, c.lineage...)
			must(t, err, signing.ErrLineage)
			if !strings.Contains(err.Error(), c.says) {
				t.Errorf("%q does not say %q", err, c.says)
			}
		})
	}

	// A lineage entry is read for four members only: one that breaks the
	// rest of the table is still a link. Its hash is fixed by the signed
	// prev of the snapshot after it.
	odd := bad(bytes.Replace(w.at(19).Payload, []byte(`"hosts":[`), []byte(`"hosts":[1,`), 1))
	on := *w.at(20).Snapshot
	on.Prev = signing.HashOf(odd.Payload)
	onOdd := finish(t, &on)
	_, err := w.offer(t, w.at(18).Ref(), onOdd, odd)
	must(t, err, nil)

	// "Entries in lineage: 1,024". The limit is checked before any entry is
	// read.
	many := make([]signing.LineageEntry, signing.MaxLineage+1)
	_, err = w.check(held).Verify(envelope(t, w.at(20), tim(t)), many)
	must(t, err, signing.ErrLineage)
	if !strings.Contains(err.Error(), "1025 entries") {
		t.Errorf("%q", err)
	}
}

// A link is a hash and a number (C2, "A link"), and the run is a list of
// pairs. A held snapshot whose hash is the run's first, which is read from the
// first entry's prev, at another number is not one pair of the run, and the
// bundle is rejected with one of the three outcomes: here behind, as 17 is
// below the run's first number.
func TestLineageHeldNumber(t *testing.T) {
	w := newWorld(t)
	run, err := signing.ReadRun(w.at(20).Link(), lineageOf(w.at(19)), orgID)
	if err != nil {
		t.Fatal(err)
	}
	if run.First() != 18 || len(run) != 3 {
		t.Fatalf("the run is %v", run)
	}
	wrong := signing.SnapshotRef{PolicySerial: 17, Hash: w.at(18).Hash}
	must(t, run.Reaches(wrong, nil), signing.ErrBehindLineage)
	must(t, run.Reaches(w.at(18).Ref(), nil), nil)

	// The held run must end with the held snapshot; one that does not is
	// rejected, and is none of the outcomes.
	err = run.Reaches(w.at(18).Ref(), signing.Run{w.at(17).Ref()})
	if err == nil || errors.Is(err, signing.ErrOlder) || errors.Is(err, signing.ErrBehindLineage) || errors.Is(err, signing.ErrPolicyFork) || errors.Is(err, signing.ErrLineage) {
		t.Errorf("a held run that ends elsewhere: %v", err)
	}
}

// C2, step 8: "Older: the hash and policy_serial of privileged are one pair
// of the held run, so the held snapshot is built on it. A policy_serial below
// the first number of the held run is reported as older too: the host cannot
// see that far back." And "Policy fork: every other case. Example: the host
// holds 18, and privileged is a different 18, or a 17 that differs from the
// 17 in the held run."
func TestLineageOlder(t *testing.T) {
	w := newWorld(t)
	head := w.head.Hash
	runOf := func(from, to int) signing.Run {
		var r signing.Run
		for n := from; n <= to; n++ {
			r = append(r, w.at(n).Ref())
		}
		return r
	}

	// The host took 21 with 18 to 20 in lineage, and is offered snapshots
	// that 21 is built on.
	held := runOf(18, 21)
	for _, c := range []struct {
		name    string
		s       snap
		lineage []snap
	}{
		{"20, the prev of 21", w.at(20), nil},
		{"20 with lineage", w.at(20), []snap{w.at(18), w.at(19)}},
		{"18, the first of the held run", w.at(18), nil},
		{"17, below the held run", w.at(17), []snap{w.at(16)}},
		{"2, far below the held run", w.at(2), nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := w.offerHolding(t, held, c.s, c.lineage...)
			must(t, err, signing.ErrOlder)
		})
	}

	// Below the held run's first, a snapshot is older whatever it is: the
	// host cannot see that far back. Another 17 is older too.
	other17 := nextSnapshot(t, w.at(16), head, func(s *signing.Snapshot) { s.SignedAt++ })
	_, err := w.offerHolding(t, held, other17)
	must(t, err, signing.ErrOlder)

	// C2's examples of a fork. The host holds 18 with 17 in its held run.
	held = runOf(17, 18)
	other18 := nextSnapshot(t, w.at(17), head, func(s *signing.Snapshot) { s.SignedAt++ })
	_, err = w.offerHolding(t, held, other18)
	must(t, err, signing.ErrPolicyFork)
	_, err = w.offerHolding(t, held, other17)
	must(t, err, signing.ErrPolicyFork)
	// The same 17 is older.
	_, err = w.offerHolding(t, held, w.at(17))
	must(t, err, signing.ErrOlder)

	// Another 20, signed on 19, offered to a host that holds 21: 20 is in
	// the held run's range and not one of its pairs.
	other20 := nextSnapshot(t, w.at(19), head, func(s *signing.Snapshot) { s.SignedAt++ })
	_, err = w.offerHolding(t, runOf(18, 21), other20, w.at(19))
	must(t, err, signing.ErrPolicyFork)

	// With the held snapshot alone, every lower number is older, and the
	// same number with another hash is a fork.
	_, err = w.offer(t, w.at(21).Ref(), w.at(20), w.at(19))
	must(t, err, signing.ErrOlder)
	_, err = w.offer(t, w.at(20).Ref(), other20, w.at(19))
	must(t, err, signing.ErrPolicyFork)

	// At enrollment the anchor's snapshot is the held one: an anchor newer
	// than the bundle's snapshot gives older.
	newest := signing.Anchor{OrgID: orgID, Version: 3, RecordHash: w.head.Hash, PolicySerial: 21, SnapshotHash: w.at(21).Hash}
	_, err = w.check(newest.Snapshot()).Verify(envelope(t, w.at(20), tim(t)), lineageOf(w.at(19)))
	must(t, err, signing.ErrOlder)
}

// C2 fixtures: "a host further behind than lineage reaches". With ttl.login
// passed since 19 was published, lineage is empty and only 19 is reached, as
// 20's prev; gpu-3, which holds 18, is behind the lineage.
func TestLineageBehind(t *testing.T) {
	w := newWorld(t)
	for _, c := range []struct {
		name    string
		held    int
		offered int
		lineage []int
	}{
		{"gpu-3 from 12 March", 18, 20, nil},
		{"one behind the first entry's prev", 16, 20, []int{18, 19}},
		{"the first snapshot", 1, 21, []int{19, 20}},
	} {
		t.Run(c.name, func(t *testing.T) {
			var lineage []snap
			for _, n := range c.lineage {
				lineage = append(lineage, w.at(n))
			}
			_, err := w.offer(t, w.at(c.held).Ref(), w.at(c.offered), lineage...)
			must(t, err, signing.ErrBehindLineage)
		})
	}
}

// C2 fixtures: "an enrolling host given an anchor older than lineage
// reaches". C2, Enrollment: "Nor does a host given an anchor older than the
// bundle's lineage reaches: it is given a newer anchor." From the newer
// anchor it enrolls.
func TestLineageEnrollment(t *testing.T) {
	w := newWorld(t)
	head := testChain(t).records[2]
	anchorAt := func(n int) signing.Anchor {
		return signing.Anchor{OrgID: orgID, Version: head.Version, RecordHash: head.Hash, PolicySerial: int64(n), SnapshotHash: w.at(n).Hash}
	}
	old := anchorAt(17)
	_, err := w.check(old.Snapshot()).Verify(envelope(t, w.at(20), tim(t)), lineageOf(w.at(19)))
	must(t, err, signing.ErrBehindLineage)

	for _, n := range []int{18, 19, 20} {
		_, err := w.check(anchorAt(n).Snapshot()).Verify(envelope(t, w.at(20), tim(t)), lineageOf(w.at(19)))
		must(t, err, nil)
	}
}

// C2, "Two snapshots with one number: a policy fork", and its fixtures: "two
// different snapshots with one policy_serial, offered in either order; a
// snapshot with a higher number whose prev names a snapshot the host never
// held, with a lineage that reaches back past the host's number, which the
// host rejects as a policy fork".
func TestLineagePolicyFork(t *testing.T) {
	w := newWorld(t)
	head := w.head.Hash
	// Another 19, signed on 18, that makes sarah-admin a standing admin on
	// gpu. Only the accepted 19 deletes her account.
	other19 := nextSnapshot(t, w.at(18), head, func(s *signing.Snapshot) {
		s.Tags[1].StandingAdmins = []string{"sarah-admin", "tim-admin"}
	})
	accepted19 := w.at(19)

	// Either order: the host takes the first 19 it is offered, and refuses
	// the other as a fork.
	for _, order := range [][2]snap{{other19, accepted19}, {accepted19, other19}} {
		_, err := w.offer(t, w.at(18).Ref(), order[0])
		must(t, err, nil)
		_, err = w.offer(t, order[0].Ref(), order[1], w.at(18))
		must(t, err, signing.ErrPolicyFork)
		_, err = w.offer(t, order[0].Ref(), order[1])
		must(t, err, signing.ErrPolicyFork)
	}

	// A higher number whose prev names a snapshot the host never held,
	// with lineage that reaches back past the host's number.
	_, err := w.offer(t, other19.Ref(), w.at(21), w.at(18), w.at(19), w.at(20))
	must(t, err, signing.ErrPolicyFork)

	// The same with lineage that stops at the host's own number: the run
	// holds another 19, so it is still a fork, not "behind".
	_, err = w.offer(t, other19.Ref(), w.at(21), w.at(19), w.at(20))
	must(t, err, signing.ErrPolicyFork)

}

// C2, "A stranded host", and its fixture: "given a never-accepted snapshot
// built on what it holds, it rejects the accepted policy's snapshot of the
// same number and the two after it, each as a policy fork, and takes the
// accepted line once it is enrolled again."
func TestLineageStranded(t *testing.T) {
	w := newWorld(t)
	head := w.head.Hash
	abandoned := nextSnapshot(t, w.at(18), head, func(s *signing.Snapshot) {
		s.Tags[1].StandingAdmins = []string{"sarah-admin", "tim-admin"}
	})

	// inf-1 holds 18 and is handed the abandoned 19 by someone with a
	// bundle key: it is built on 18, so inf-1 takes it.
	_, err := w.offer(t, w.at(18).Ref(), abandoned)
	must(t, err, nil)
	held := abandoned.Ref()

	// The accepted 19, 20 and 21, each with lineage as far back as the
	// builder carries it, are each a policy fork.
	_, err = w.offer(t, held, w.at(19), w.at(18))
	must(t, err, signing.ErrPolicyFork)
	_, err = w.offer(t, held, w.at(20), w.at(18), w.at(19))
	must(t, err, signing.ErrPolicyFork)
	_, err = w.offer(t, held, w.at(21), w.at(18), w.at(19), w.at(20))
	must(t, err, signing.ErrPolicyFork)

	// Enrolled again from the newest anchor, which names 21, it takes the
	// accepted line.
	newest := signing.Anchor{OrgID: orgID, Version: 3, RecordHash: w.head.Hash, PolicySerial: 21, SnapshotHash: w.at(21).Hash}
	_, err = w.check(newest.Snapshot()).Verify(envelope(t, w.at(21), tim(t)), lineageOf(w.at(19), w.at(20)))
	must(t, err, nil)
	next := nextSnapshot(t, w.at(21), head, nil)
	_, err = w.offer(t, w.at(21).Ref(), next)
	must(t, err, nil)
}

// The rest of step 8: the snapshot's envelope, admins_head, org_id, epoch,
// table and signatures, each of which rejects the bundle. C2 fixtures: "an old
// snapshot inside a new epoch, a snapshot whose epoch differs from the
// payload's, and a snapshot whose admins_head names the previous record".
func TestSnapshotCheckHeader(t *testing.T) {
	w := newWorld(t)
	chain := testChain(t)
	held := w.at(19).Ref()
	s20 := w.at(20)

	// admins_head names version 2.
	underV2 := nextSnapshot(t, w.at(19), chain.records[1].Hash, nil)
	_, err := w.offer(t, held, underV2)
	if !errors.Is(err, signing.ErrSnapshotHead) {
		t.Errorf("admins_head of version 2: %v", err)
	}

	// The payload's epoch is not the snapshot's.
	c := w.check(held)
	c.Epoch = 2
	if _, err := c.Verify(envelope(t, s20, tim(t)), nil); !errors.Is(err, signing.ErrSnapshotHeader) {
		t.Errorf("an epoch that differs from the payload's: %v", err)
	}
	c = w.check(held)
	c.OrgID = "org-aaaaaaaaaa"
	if _, err := c.Verify(envelope(t, s20, tim(t)), nil); !errors.Is(err, signing.ErrSnapshotHeader) {
		t.Errorf("an org_id that differs from the payload's: %v", err)
	}

	// An old snapshot inside a new epoch: version 4 raises the epoch, and
	// the payload and the head are in epoch 2. A snapshot of epoch 1 that
	// names version 4 is refused.
	raised := build(t, chainSpec{versions: 4, edit: func(v int, r *signing.AdminsRecord) {
		if v == 4 {
			r.Epoch = 2
		}
	}})
	v4 := raised.records[3]
	old := nextSnapshot(t, w.at(19), v4.Hash, nil)
	c = signing.SnapshotCheck{Head: v4, OrgID: orgID, Epoch: 2, Held: held}
	if _, err := c.Verify(envelope(t, old, tim(t)), nil); !errors.Is(err, signing.ErrSnapshotHeader) {
		t.Errorf("an old snapshot inside a new epoch: %v", err)
	}
	newEpoch := nextSnapshot(t, w.at(19), v4.Hash, func(s *signing.Snapshot) { s.Epoch = 2 })
	if _, err := c.Verify(envelope(t, newEpoch, tim(t)), nil); err != nil {
		t.Errorf("the next snapshot in epoch 2: %v", err)
	}

	// The table.
	broken := signing.Envelope{Payload: bytes.Replace(s20.Payload, []byte(`"readers":"root"`), []byte(`"readers":"signed"`), 1)}
	broken.Signatures = signedBy(t, broken.Payload, signing.SnapshotDomain, tim(t))
	if _, err := w.check(held).Verify(broken, nil); !errors.Is(err, signing.ErrSnapshotSecrets) {
		t.Errorf("a broken table: %v", err)
	}

	// No head.
	c = w.check(held)
	c.Head = nil
	if _, err := c.Verify(envelope(t, s20, tim(t)), nil); !errors.Is(err, signing.ErrSnapshotHead) {
		t.Errorf("no head: %v", err)
	}
}

// The signatures: the snapshot passes under the head with quorum.privileged,
// and every way it falls short rejects the bundle.
func TestSnapshotCheckSignatures(t *testing.T) {
	w := newWorld(t)
	held := w.at(19).Ref()
	s20 := w.at(20)
	check := w.check(held)

	for _, c := range []struct {
		name string
		sigs []signing.AdminSignature
		want error
	}{
		{"tim", signedBy(t, s20.Payload, signing.SnapshotDomain, tim(t)), nil},
		{"priya", signedBy(t, s20.Payload, signing.SnapshotDomain, priya(t)), nil},
		{"no one", nil, signing.ErrQuorum},
		{"tim in the domain of a ticket", signedBy(t, s20.Payload, "bunkhouse-approval-v1", tim(t)), signing.ErrQuorum},
		{"tim over another payload", signedBy(t, w.at(21).Payload, signing.SnapshotDomain, tim(t)), signing.ErrQuorum},
		{"someone the head does not list", signedBy(t, s20.Payload, signing.SnapshotDomain, newPerson(t, "sam", sshsig.KeyTypeEd25519SK)), signing.ErrQuorum},
		{"entries out of order", func() []signing.AdminSignature {
			s := signedBy(t, s20.Payload, signing.SnapshotDomain, priya(t), tim(t))
			return []signing.AdminSignature{s[1], s[0]}
		}(), signing.ErrSignatureList},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := check.Verify(signing.Envelope{Payload: s20.Payload, Signatures: c.sigs}, nil)
			if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
				t.Errorf("got %v, want %v", err, c.want)
			}
		})
	}

	// quorum.privileged of 2: one admin falls short, and two pass.
	two := build(t, chainSpec{edit: func(v int, r *signing.AdminsRecord) {
		if v == 3 {
			r.Quorum.Privileged = 2
		}
	}})
	head := two.records[2]
	s := nextSnapshot(t, w.at(19), head.Hash, nil)
	c := signing.SnapshotCheck{Head: head, OrgID: orgID, Epoch: 1, Held: held}
	if _, err := c.Verify(envelope(t, s, tim(t)), nil); !errors.Is(err, signing.ErrQuorum) {
		t.Errorf("one of two: %v", err)
	}
	if _, err := c.Verify(envelope(t, s, priya(t), tim(t)), nil); err != nil {
		t.Errorf("two of two: %v", err)
	}
}

// A head whose only admin signs with plain keys, as C2 allows when the record
// does not require security keys: the test-support software key signs with
// a plain ssh-ed25519 key and a plain ecdsa-sha2-nistp256 key.
func TestSnapshotCheckPlainKeys(t *testing.T) {
	w := newWorld(t)
	for _, typ := range []string{sshsig.KeyTypeEd25519, sshsig.KeyTypeECDSA} {
		t.Run(typ, func(t *testing.T) {
			ana := newPerson(t, "ana", typ)
			r := *w.head
			r.Hash = signing.Hash{}
			r.Admins = []signing.Admin{ana.Entry()}
			r.Quorum = signing.Quorum{Admins: 1, Privileged: 1, Approval: 1}
			payload, err := r.Payload()
			if err != nil {
				t.Fatal(err)
			}
			head, err := signing.ParseAdminsRecord(payload)
			if err != nil {
				t.Fatal(err)
			}
			s := nextSnapshot(t, w.at(19), head.Hash, nil)
			c := signing.SnapshotCheck{Head: head, OrgID: orgID, Epoch: 1, Held: w.at(19).Ref()}
			if _, err := c.Verify(envelope(t, s, ana), nil); err != nil {
				t.Errorf("a plain key: %v", err)
			}
			if _, err := c.Verify(envelope(t, s, tim(t)), nil); !errors.Is(err, signing.ErrQuorum) {
				t.Errorf("tim, whom this head does not list: %v", err)
			}
		})
	}
}

// ParseLink reads the four members a host reads, and Link of a parsed
// snapshot gives the same.
func TestParseLink(t *testing.T) {
	w := newWorld(t)
	for _, n := range []int{1, 18, 19} {
		s := w.at(n)
		l, err := signing.ParseLink(s.Payload, orgID)
		if err != nil {
			t.Fatal(err)
		}
		if l != s.Link() {
			t.Errorf("snapshot %d: %+v and %+v", n, l, s.Link())
		}
	}
	if _, err := signing.ParseLink(w.at(18).Payload, "org-aaaaaaaaaa"); !errors.Is(err, signing.ErrOrgID) {
		t.Errorf("another org_id: %v", err)
	}
	// The first snapshot has a null prev, so a run that reaches it starts
	// with it. Its own run is itself.
	if run, err := signing.ReadRun(w.at(1).Link(), nil, orgID); err != nil || len(run) != 1 || run.First() != 1 {
		t.Errorf("the run of the first snapshot: %v, %v", run, err)
	} else {
		must(t, run.Reaches(w.at(1).Ref(), nil), nil)
	}
	if run := mustRun(t, w.at(2).Link()); run.First() != 1 {
		t.Errorf("the run of the second snapshot: %v", run)
	} else {
		must(t, run.Reaches(w.at(1).Ref(), nil), nil)
	}
	// A first entry with a null prev after it: an entry numbered 1 that is
	// not first breaks the links.
	if _, err := signing.ReadRun(w.at(3).Link(), lineageOf(w.at(1), w.at(1)), orgID); !errors.Is(err, signing.ErrLineage) {
		t.Errorf("the first snapshot twice: %v", err)
	}
	if !slices.Equal(mustRun(t, w.at(3).Link(), w.at(1), w.at(2)), signing.Run{w.at(1).Ref(), w.at(2).Ref(), w.at(3).Ref()}) {
		t.Error("the run from the first snapshot")
	}
}

func mustRun(t *testing.T, privileged signing.Link, lineage ...snap) signing.Run {
	t.Helper()
	run, err := signing.ReadRun(privileged, lineageOf(lineage...), orgID)
	if err != nil {
		t.Fatal(err)
	}
	return run
}
