package signing_test

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing"
)

// Regression tests for the findings of the code review of 2026-12-17, each
// named after its finding.

// allocated returns how many bytes f allocates.
func allocated(f func()) uint64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// H1: an admin account's dotfile path or a secret's home_link of many slashes
// is refused for its number of segments without being split, so parsing the
// snapshot costs a small multiple of its size and not 16 bytes for each
// slash.
func TestReviewSigningH1(t *testing.T) {
	good := readSnapshotFile(t, "example.json")
	slashes := S(strings.Repeat("/", signing.MaxSnapshot-len(good)-1<<10))
	for _, c := range []struct {
		name string
		path []any
	}{
		{"a dotfile's path", []any{"admin_accounts", 2, "dotfiles", 0, "path"}},
		{"a home_link", []any{"secrets", 0, "home_link"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			payload := bytesOf(t, set(snapTree(t, good), slashes, c.path...))
			var err error
			if n := allocated(func() { _, err = signing.ParseSnapshot(payload) }); n > 4*uint64(len(payload)) {
				t.Errorf("parsing a snapshot of %d bytes allocated %d bytes", len(payload), n)
			}
			if err == nil {
				t.Fatal("the snapshot parses")
			}
			checkMessage(t, err)
		})
	}
}

// M3: rule 3 of "Where trust starts" needs the snapshots in between, and not
// the anchor's own: a snapshot whose prev is the anchor's hash, one number
// above it, is built on it without the anchor's snapshot being found.
func TestReviewSigningM3(t *testing.T) {
	w := newWorld(t)
	base := w.at(18).Ref()
	if err := signing.BuiltOn(w.at(19).Link(), base, orgID, finder()); err != nil {
		t.Errorf("19 on 18 with nothing to find: %v", err)
	}
	if err := signing.BuiltOn(w.at(20).Link(), base, orgID, finder(w.at(19))); err != nil {
		t.Errorf("20 on 18 with only 19 to find: %v", err)
	}
	// The anchor's hash as prev, at a number that is not one above.
	skip := nextSnapshot(t, w.at(18), w.head.Hash, func(s *signing.Snapshot) { s.PolicySerial = 20 })
	if err := signing.BuiltOn(skip.Link(), base, orgID, finder(w.line...)); !errors.Is(err, signing.ErrNotBuiltOn) {
		t.Errorf("20 whose prev is 18: %v", err)
	}
	wrong := signing.SnapshotRef{PolicySerial: 17, Hash: w.at(18).Hash}
	if err := signing.BuiltOn(w.at(19).Link(), wrong, orgID, finder()); !errors.Is(err, signing.ErrNotBuiltOn) {
		t.Errorf("the anchor's hash at another number: %v", err)
	}
}

// M4: step 4 of "How far back lineage reaches" drops entries until the
// bundle fits every limit, and the limit on values in a payload is one of
// them. MaxValues says how many values the lineage member may count.
func TestReviewSigningM4(t *testing.T) {
	w := newWorld(t)
	var between [][]byte
	for n := 1; n <= 19; n++ {
		between = append(between, w.at(n).Payload)
	}
	in := signing.LineageInput{OrgID: orgID, Between: between, Snapshot: w.at(20).Payload, IssuedAt: march(1), Keep: ttlLogin,
		MaxBytes: noRoom, MaxValues: signing.MaxValues}
	all, err := signing.NextLineage(in)
	if err != nil || len(all.Lineage) != 19 || all.Cut {
		t.Fatalf("no limit: %d entries, cut %v: %v", len(all.Lineage), all.Cut, err)
	}

	// LineageValues counts the values of the member as Decode does: the
	// array, and an object, a string and an integer for each entry.
	v := signing.Array{}
	for _, e := range all.Lineage {
		v = append(v, signing.Object{
			{Name: "last_carried", Value: I(e.LastCarried)},
			{Name: "snapshot", Value: S(signing.EncodeBase64(e.Snapshot))},
		})
	}
	if got, want := signing.LineageValues(all.Lineage), signing.Values(v); got != want || want != 1+3*19 {
		t.Errorf("LineageValues says %d, and the array holds %d", got, want)
	}

	// Room for the values of all but the first two entries: two are
	// dropped, and the bundle reaches back to 2.
	in.MaxValues = signing.LineageValues(all.Lineage[2:])
	cut, err := signing.NextLineage(in)
	if err != nil || len(cut.Lineage) != 17 || !cut.Cut || cut.Reaches != 2 {
		t.Errorf("cut: %d entries, cut %v, reaches %d: %v", len(cut.Lineage), cut.Cut, cut.Reaches, err)
	}
	in.MaxValues = 1
	if cut, err := signing.NextLineage(in); err != nil || cut.Lineage != nil || !cut.Cut {
		t.Errorf("room for [] alone: %+v, %v", cut, err)
	}
	in.MaxValues = 0
	if _, err := signing.NextLineage(in); err == nil {
		t.Error("no room for []")
	}
}

// M5: bundle.json is decoded and its members checked before any signature
// is, so whoever serves it chooses the bytes. A member name that appears
// twice, or many unknown members, make an error that names a few of them,
// each cut short, and cost little more memory than decoding the file.
func TestReviewSigningM5(t *testing.T) {
	long := strings.Repeat("n", 20<<20)
	twice := []byte(`{"` + long + `":0,"` + long + `":0}`)

	var many strings.Builder
	many.WriteString("{")
	for i := range 100_000 {
		if i > 0 {
			many.WriteString(",")
		}
		fmt.Fprintf(&many, `"%06d%s":0`, i, strings.Repeat("m", 600))
	}
	many.WriteString("}")

	for _, c := range []struct {
		name string
		file []byte
		says string
	}{
		{"a long name twice", twice, "appears twice"},
		{"many unknown members", []byte(many.String()), "unknown member"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var err error
			n := allocated(func() { _, err = signing.ParseOuterEnvelope(c.file) })
			t.Logf("%d bytes allocated for a file of %d", n, len(c.file))
			if n > 2*uint64(len(c.file)) {
				t.Errorf("parsing a file of %d bytes allocated %d bytes", len(c.file), n)
			}
			if err == nil {
				t.Fatal("the file parses")
			}
			if !strings.Contains(err.Error(), c.says) {
				t.Errorf("got %.300v, want it to say %q", err, c.says)
			}
			checkMessage(t, err)
		})
	}
}
