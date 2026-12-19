package signing_test

import (
	"errors"
	"fmt"
	"testing"

	"bunkhouse.io/internal/signing"
)

// The tests of the builder's half: how far back lineage reaches, from build
// to build.

const (
	day      = 86400
	week     = 7 * day
	march1   = 1803988800 // 2027-03-01T12:00:00Z
	noRoom   = 1 << 30    // a byte budget that no test reaches
	ttlLogin = week
)

// march returns noon on the given day of March 2027.
func march(d int) int64 { return march1 + int64(d-1)*day }

// builder publishes bundles one after another, as bunkhouse build does, and
// keeps what it published.
type builder struct {
	t         *testing.T
	published *signing.Published
	accepted  []snap // every accepted snapshot so far, oldest first
}

// build publishes a bundle issued at at that carries s, which is accepted
// and built on every snapshot the builder has seen. It returns what
// NextLineage gave.
func (b *builder) build(at int64, s snap) signing.LineageResult {
	b.t.Helper()
	in := signing.LineageInput{OrgID: orgID, Published: b.published, Snapshot: s.Payload, IssuedAt: at, Keep: ttlLogin, MaxBytes: noRoom, MaxValues: signing.MaxValues}
	// Between: the accepted snapshots after the published one and before s.
	from := 0
	if b.published != nil {
		for i, a := range b.accepted {
			if signing.HashOf(b.published.Snapshot) == a.Hash {
				from = i + 1
			}
		}
	}
	for _, a := range b.accepted[from:] {
		if a.Hash != s.Hash {
			in.Between = append(in.Between, a.Payload)
		}
	}
	got, err := signing.NextLineage(in)
	if err != nil {
		b.t.Fatalf("the build of %d at %d: %v", s.PolicySerial, at, err)
	}
	b.published = &signing.Published{Lineage: got.Lineage, Snapshot: s.Payload, IssuedAt: at}
	return got
}

// accept adds s to the accepted policy, as a merge does.
func (b *builder) accept(s snap) { b.accepted = append(b.accepted, s) }

// numbers returns the policy_serial of each entry of lineage.
func numbers(t *testing.T, lineage []signing.LineageEntry) []int64 {
	t.Helper()
	var out []int64
	for _, e := range lineage {
		l, err := signing.ParseLink(e.Snapshot, orgID)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, l.PolicySerial)
	}
	return out
}

// C2's example under "How far back lineage reaches", with ttl.login 7 days
// and every time at noon: "The last bundle with 18 in privileged was issued on
// 2 March, and the last with 19 on 5 March. Since then the bundles carry 20.
// A bundle issued on 8 March carries 18 and 19 in lineage. From 9 March it
// carries 19 only, and 18 is still reached as 19's prev. From 12 March lineage
// is empty, and only 19 is reached, as 20's prev. gpu-3 was switched off on 1
// March while it held 18. It catches up with any bundle issued before 12
// March, and after that it is behind the lineage."
func TestLineageExample8March(t *testing.T) {
	w := newWorld(t)
	b := &builder{t: t}
	for n := 1; n <= 18; n++ {
		b.accept(w.at(n))
	}
	// The first publish, on 1 March, carries 18 and every accepted
	// snapshot it is built on, which the bundle of 8 March drops: they were
	// added with the issued_at of 1 March.
	first := b.build(march(1), w.at(18))
	if got := numbers(t, first.Lineage); len(got) != 17 || got[0] != 1 || first.Reaches != 1 {
		t.Fatalf("the first publish carries %v and reaches %d", got, first.Reaches)
	}
	b.build(march(2), w.at(18))
	b.accept(w.at(19))
	for d := 3; d <= 5; d++ {
		b.build(march(d), w.at(19))
	}
	b.accept(w.at(20))

	want := map[int][]int64{6: {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19}, 8: {18, 19}, 9: {19}, 10: {19}, 11: {19}, 12: nil, 13: nil, 20: nil}
	reaches := map[int]int64{8: 17, 9: 18, 11: 18, 12: 19, 20: 19}
	for d := 6; d <= 20; d++ {
		got := b.build(march(d), w.at(20))
		if w, ok := want[d]; ok && fmt.Sprint(numbers(t, got.Lineage)) != fmt.Sprint(w) {
			t.Errorf("%d March: lineage carries %v, want %v", d, numbers(t, got.Lineage), w)
		}
		if r, ok := reaches[d]; ok && got.Reaches != r {
			t.Errorf("%d March: reaches %d, want %d", d, got.Reaches, r)
		}
		if got.Cut {
			t.Errorf("%d March: cut short", d)
		}

		// gpu-3 holds 18 and catches up with any bundle before 12 March.
		_, err := w.check(w.at(18).Ref()).Verify(envelope(t, w.at(20), tim(t)), got.Lineage)
		if d < 12 && err != nil {
			t.Errorf("%d March: gpu-3: %v", d, err)
		}
		if d >= 12 && !errors.Is(err, signing.ErrBehindLineage) {
			t.Errorf("%d March: gpu-3: %v, want behind the lineage", d, err)
		}
		// A host that took a bundle of 5 March, holding 19, catches up
		// on every day.
		if _, err := w.check(w.at(19).Ref()).Verify(envelope(t, w.at(20), tim(t)), got.Lineage); err != nil {
			t.Errorf("%d March: a host holding 19: %v", d, err)
		}
	}
}

// "Every host whose last accepted bundle was issued less than ttl.login ago
// can follow lineage from the new snapshot to its own": a builder that runs
// every 6 hours over a month in which admins sign twice a day, and hosts that
// took each bundle, are checked against every later bundle within ttl.login.
func TestLineageGuarantee(t *testing.T) {
	if testing.Short() {
		t.Skip("builds many lineages; the job without -short runs it")
	}
	w := newWorld(t)
	head := w.head.Hash
	b := &builder{t: t}
	for n := 1; n <= 18; n++ {
		b.accept(w.at(n))
	}
	type bundle struct {
		at       int64
		s        snap
		envelope signing.Envelope
		lineage  []signing.LineageEntry
	}
	var bundles []bundle
	current := w.at(18)
	for step := range 4 * 30 {
		at := march(1) + int64(step)*6*3600
		if step%2 == 1 {
			// Two signings a day, the second of which is never built
			// into a bundle on its own.
			current = nextSnapshot(t, current, head, nil)
			b.accept(current)
			if step%4 == 1 {
				current = nextSnapshot(t, current, head, nil)
				b.accept(current)
			}
		}
		got := b.build(at, current)
		bundles = append(bundles, bundle{at, current, envelope(t, current, tim(t)), got.Lineage})
	}
	for i, took := range bundles {
		for _, later := range bundles[i+1:] {
			if later.at-took.at >= ttlLogin {
				break
			}
			c := w.check(took.s.Ref())
			if _, err := c.Verify(later.envelope, later.lineage); err != nil {
				t.Fatalf("a host that took the bundle of %d (%d) and is offered that of %d (%d): %v",
					took.at, took.s.PolicySerial, later.at, later.s.PolicySerial, err)
			}
		}
	}
}

// Step 4: what is left after step 3 that breaks a limit loses entries from
// the start until it fits, and the result says how far back it reaches.
func TestLineageLimits(t *testing.T) {
	w := newWorld(t)
	var between [][]byte
	for n := 1; n <= 19; n++ {
		between = append(between, w.at(n).Payload)
	}
	in := signing.LineageInput{OrgID: orgID, Between: between, Snapshot: w.at(20).Payload, IssuedAt: march(1), Keep: ttlLogin, MaxBytes: noRoom, MaxValues: signing.MaxValues}

	got, err := signing.NextLineage(in)
	if err != nil || len(got.Lineage) != 19 || got.Cut || got.Reaches != 1 {
		t.Fatalf("no limit: %d entries, cut %v, reaches %d: %v", len(got.Lineage), got.Cut, got.Reaches, err)
	}
	// Each entry of the first publish has the new bundle's issued_at.
	for _, e := range got.Lineage {
		if e.LastCarried != march(1) {
			t.Fatalf("last_carried is %d", e.LastCarried)
		}
	}

	// LineageSize is the size of the member's value in canonical form.
	v := signing.Array{}
	for _, e := range got.Lineage {
		v = append(v, signing.Object{
			{Name: "last_carried", Value: I(e.LastCarried)},
			{Name: "snapshot", Value: S(signing.EncodeBase64(e.Snapshot))},
		})
	}
	size := signing.LineageSize(got.Lineage)
	if size != len(bytesOf(t, v)) {
		t.Fatalf("LineageSize says %d, and the array is %d bytes", size, len(bytesOf(t, v)))
	}
	if signing.LineageSize(nil) != 2 {
		t.Errorf("an empty lineage is %d bytes", signing.LineageSize(nil))
	}

	// Room for all but the first two entries: two are dropped, and the
	// bundle reaches back to 2, the prev of 3.
	in.MaxBytes = signing.LineageSize(got.Lineage[2:])
	cut, err := signing.NextLineage(in)
	if err != nil || len(cut.Lineage) != 17 || !cut.Cut || cut.Reaches != 2 {
		t.Errorf("cut: %d entries, cut %v, reaches %d: %v", len(cut.Lineage), cut.Cut, cut.Reaches, err)
	}
	in.MaxBytes = signing.LineageSize(got.Lineage[2:]) - 1
	if cut, _ := signing.NextLineage(in); len(cut.Lineage) != 16 {
		t.Errorf("a byte fewer: %d entries", len(cut.Lineage))
	}
	in.MaxBytes = 2
	if cut, err := signing.NextLineage(in); err != nil || cut.Lineage != nil || cut.Reaches != 19 || !cut.Cut {
		t.Errorf("no room: %+v, %v", cut, err)
	}
	in.MaxBytes = 1
	if _, err := signing.NextLineage(in); err == nil {
		t.Error("no room for []")
	}

	// "Entries in lineage: 1,024": a line of 1,100 snapshots keeps its last
	// 1,024.
	long := []snap{w.at(1)}
	var payloads [][]byte
	for range 1100 {
		payloads = append(payloads, long[len(long)-1].Payload)
		long = append(long, nextSnapshot(t, long[len(long)-1], w.head.Hash, nil))
	}
	in = signing.LineageInput{OrgID: orgID, Between: payloads, Snapshot: long[len(long)-1].Payload, IssuedAt: march(1), Keep: ttlLogin, MaxBytes: noRoom, MaxValues: signing.MaxValues}
	many, err := signing.NextLineage(in)
	if err != nil || len(many.Lineage) != signing.MaxLineage || !many.Cut || many.Reaches != 1101-1024-1 {
		t.Errorf("1,100 snapshots: %d entries, cut %v, reaches %d: %v", len(many.Lineage), many.Cut, many.Reaches, err)
	}
}

// What NextLineage refuses: snapshots that do not link, a published lineage
// that does not lead to the published snapshot, a new snapshot that is not
// built on the published one, and bad numbers.
func TestLineageBuildRefuses(t *testing.T) {
	w := newWorld(t)
	published := &signing.Published{Lineage: []signing.LineageEntry{w.at(18).Entry(march(1))}, Snapshot: w.at(19).Payload, IssuedAt: march(1)}
	base := func() signing.LineageInput {
		return signing.LineageInput{OrgID: orgID, Published: published, Snapshot: w.at(21).Payload, Between: [][]byte{w.at(20).Payload},
			IssuedAt: march(2), Keep: ttlLogin, MaxBytes: noRoom, MaxValues: signing.MaxValues}
	}
	got, err := signing.NextLineage(base())
	if err != nil || fmt.Sprint(numbers(t, got.Lineage)) != "[18 19 20]" {
		t.Fatalf("%v, %v", numbers(t, got.Lineage), err)
	}
	// The entries carried over keep their last_carried; the new ones get
	// the published bundle's issued_at.
	if got.Lineage[0].LastCarried != march(1) || got.Lineage[1].LastCarried != march(1) || got.Lineage[2].LastCarried != march(1) {
		t.Errorf("last_carried: %d %d %d", got.Lineage[0].LastCarried, got.Lineage[1].LastCarried, got.Lineage[2].LastCarried)
	}

	other := nextSnapshot(t, w.at(19), w.head.Hash, func(s *signing.Snapshot) { s.SignedAt++ })
	for _, c := range []struct {
		name   string
		change func(in *signing.LineageInput)
		want   error
	}{
		{"a snapshot between missing", func(in *signing.LineageInput) { in.Between = nil }, signing.ErrLineage},
		{"a snapshot between that is another 20", func(in *signing.LineageInput) { in.Between = [][]byte{other.Payload} }, signing.ErrLineage},
		{"a new snapshot older than the published", func(in *signing.LineageInput) { in.Snapshot, in.Between = w.at(18).Payload, nil }, signing.ErrLineage},
		{"a published lineage that does not lead to it", func(in *signing.LineageInput) {
			in.Published = &signing.Published{Lineage: lineageOf(w.at(17)), Snapshot: w.at(19).Payload, IssuedAt: march(1)}
		}, signing.ErrLineage},
		{"a published lineage with an entry that is not a snapshot", func(in *signing.LineageInput) {
			in.Published = &signing.Published{Lineage: []signing.LineageEntry{{Snapshot: []byte("{}")}}, Snapshot: w.at(19).Payload, IssuedAt: march(1)}
		}, signing.ErrLineage},
		{"the published snapshot again, with snapshots between", func(in *signing.LineageInput) { in.Snapshot = w.at(19).Payload }, signing.ErrLineage},
		{"a new snapshot that is not a snapshot", func(in *signing.LineageInput) { in.Snapshot = []byte("{}") }, signing.ErrMembers},
		{"a new snapshot of another organisation", func(in *signing.LineageInput) { in.OrgID = "org-aaaaaaaaaa" }, signing.ErrOrgID},
		{"keep 0", func(in *signing.LineageInput) { in.Keep = 0 }, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			in := base()
			c.change(&in)
			got, err := signing.NextLineage(in)
			if err == nil || c.want != nil && !errors.Is(err, c.want) {
				t.Errorf("got %v, want %v", err, c.want)
			}
			if got.Lineage != nil {
				t.Error("an error and a lineage")
			}
		})
	}

	// The published snapshot again, with nothing between: the published
	// lineage, less what step 3 drops.
	in := base()
	in.Snapshot, in.Between = w.at(19).Payload, nil
	if got, err := signing.NextLineage(in); err != nil || fmt.Sprint(numbers(t, got.Lineage)) != "[18]" || got.Reaches != 17 {
		t.Errorf("the published snapshot again: %v, %d, %v", numbers(t, got.Lineage), got.Reaches, err)
	}
	// Step 3 at its edge: "ttl.login or more before" drops, a second less
	// keeps.
	in.IssuedAt = march(1) + ttlLogin - 1
	if got, err := signing.NextLineage(in); err != nil || fmt.Sprint(numbers(t, got.Lineage)) != "[18]" {
		t.Errorf("a second within ttl.login: %v, %v", numbers(t, got.Lineage), err)
	}
	in.IssuedAt = march(1) + ttlLogin
	if got, err := signing.NextLineage(in); err != nil || got.Lineage != nil || got.Reaches != 18 {
		t.Errorf("ttl.login after: %v, %d, %v", numbers(t, got.Lineage), got.Reaches, err)
	}
}
