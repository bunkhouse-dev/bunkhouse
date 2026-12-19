package signing_test

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing"
)

// snapshotSeeds returns the payloads of the snapshot vector and some near
// them, to seed the fuzzers.
func snapshotSeeds(f *testing.F) [][]byte {
	f.Helper()
	first := readSnapshotFile(f, "first.json")
	ex := readSnapshotFile(f, "example.json")
	return [][]byte{
		first,
		ex,
		bytes.Replace(ex, []byte(`"readers":"root"`), []byte(`"readers":"signed"`), 1),
		bytes.Replace(ex, []byte(`"since":3`), []byte(`"since":19`), 1),
		bytes.Replace(ex, []byte(`"kind":"delegated"`), []byte(`"kind":"protected"`), 1),
		bytes.Replace(first, []byte(`"prev":null`), []byte(`"prev":"sha256:`+strings.Repeat("0", 64)+`"`), 1),
		bytes.Replace(ex, []byte(`"allowed_local_groups":["render"]`), []byte(`"allowed_local_groups":["docker"]`), 1),
	}
}

// FuzzParseSnapshot checks, for any bytes, that ParseSnapshot does not panic,
// and for the bytes it accepts that the snapshot obeys the rules that tie its
// lists together, that its hash is of the bytes given, and that Payload
// writes a snapshot that parses to the same thing: the given bytes again,
// when they were canonical.
//
//	go test -run '^$' -fuzz '^FuzzParseSnapshot$' -fuzztime 60s ./internal/signing
func FuzzParseSnapshot(f *testing.F) {
	for _, seed := range snapshotSeeds(f) {
		f.Add(seed)
	}
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, payload []byte) {
		s, err := signing.ParseSnapshot(payload)
		if err != nil {
			if s != nil {
				t.Fatal("an error and a snapshot")
			}
			checkFuzzMessage(t, err)
			return
		}
		if s.Hash != signing.HashOf(payload) {
			t.Fatal("the hash is not of the bytes given")
		}
		if s.PolicySerial < 1 || s.Epoch < 1 || (s.PolicySerial == 1) != (s.Prev == signing.Hash{}) {
			t.Fatalf("policy_serial %d, epoch %d, prev %s", s.PolicySerial, s.Epoch, s.Prev)
		}
		kinds := map[string]signing.TagKind{}
		for _, tag := range s.Tags {
			kinds[tag.Name] = tag.Kind
			if tag.Kind == signing.Delegated && (tag.AdminOnly || tag.StandingAdmins != nil || tag.AllowedLocalGroups != nil || tag.Addons != nil) {
				t.Fatalf("delegated tag %s carries more than its name", tag.Name)
			}
			if tag.AdminOnly && tag.AllowedLocalGroups != nil {
				t.Fatalf("admin-only tag %s allows local groups", tag.Name)
			}
		}
		for _, h := range s.Hosts {
			if len(h.Tags) < 1 || len(h.Tags) > signing.MaxHostTags || !slices.IsSorted(h.Tags) {
				t.Fatalf("host %s has tags %v", h.Name, h.Tags)
			}
			for _, tag := range h.Tags {
				if kinds[tag] == "" || kinds[tag] != kinds[h.Tags[0]] {
					t.Fatalf("host %s has tags %v", h.Name, h.Tags)
				}
			}
		}
		for _, a := range s.AdminAccounts {
			if a.Since < 1 || a.Since > s.PolicySerial || a.UID < signing.MinAdminUID || a.UID > signing.MaxAdminUID {
				t.Fatalf("account %s: since %d, uid %d", a.Name, a.Since, a.UID)
			}
		}
		for _, sec := range s.Secrets {
			if (sec.Readers == signing.ReadersGroup) != (sec.Group != "") || sec.Readers != signing.ReadersGroup && (sec.EnvVar != "" || sec.HomeLink != "") {
				t.Fatalf("secret %s: readers %s, group %q", sec.Name, sec.Readers, sec.Group)
			}
		}

		again, err := s.Payload()
		if err != nil {
			t.Fatalf("Payload refuses a snapshot ParseSnapshot accepted: %v", err)
		}
		s2, err := signing.ParseSnapshot(again)
		if err != nil {
			t.Fatal(err)
		}
		s2.Hash = s.Hash
		if describeSnapshot(s2) != describeSnapshot(s) {
			t.Fatal("Payload writes another snapshot")
		}
		if _, err := signing.Decode(payload, signing.Rules{MaxBytes: signing.MaxSnapshot, NullMembers: []string{"prev"}, Canonical: true}); err == nil && !bytes.Equal(again, payload) {
			t.Fatal("canonical bytes are not written back as they were")
		}
	})
}

// lineageSeparator splits the fuzzer's bytes into snapshot payloads. No
// payload that decodes holds two zero bytes in a row.
var lineageSeparator = []byte{0, 0}

// FuzzLineage checks the run of step 8 for any lineage: entries split from
// the bytes, the last piece being privileged, and a held snapshot that is one
// of the run's or made up. ReadRun must not panic; a run it returns is linked
// all the way, one number at a time, and ends at privileged; and Reaches
// passes exactly when the held snapshot is in the run, and otherwise gives
// exactly one of the three outcomes of step 8: older when privileged is
// numbered below the held snapshot, behind when the held number is below the
// run's first, and a fork otherwise.
//
//	go test -run '^$' -fuzz '^FuzzLineage$' -fuzztime 60s ./internal/signing
func FuzzLineage(f *testing.F) {
	w := newWorld(f)
	join := func(snaps ...snap) []byte {
		var parts [][]byte
		for _, s := range snaps {
			parts = append(parts, s.Payload)
		}
		return bytes.Join(parts, lineageSeparator)
	}
	f.Add(join(w.at(19), w.at(20)), int64(18), uint8(0))
	f.Add(join(w.at(18), w.at(19), w.at(20), w.at(21)), int64(17), uint8(1))
	f.Add(join(w.at(20)), int64(18), uint8(255))
	f.Add(join(w.at(1), w.at(2), w.at(3)), int64(1), uint8(0))
	f.Add(join(w.at(18), w.at(20)), int64(19), uint8(2))
	f.Fuzz(func(t *testing.T, raw []byte, heldSerial int64, pick uint8) {
		pieces := bytes.Split(raw, lineageSeparator)
		if len(pieces) > 64 {
			return
		}
		privileged, err := signing.ParseLink(pieces[len(pieces)-1], orgID)
		if err != nil {
			return
		}
		var lineage []signing.LineageEntry
		for _, p := range pieces[:len(pieces)-1] {
			lineage = append(lineage, signing.LineageEntry{Snapshot: p})
		}
		run, err := signing.ReadRun(privileged, lineage, orgID)
		if err != nil {
			if !errors.Is(err, signing.ErrLineage) {
				t.Fatalf("not ErrLineage: %v", err)
			}
			checkFuzzMessage(t, err)
			return
		}
		if run[len(run)-1] != privileged.Ref() {
			t.Fatal("the run does not end at privileged")
		}
		offset := len(run) - len(pieces)
		if offset != 0 && offset != 1 {
			t.Fatalf("a run of %d from %d pieces", len(run), len(pieces))
		}
		for i := 1; i < len(run); i++ {
			if run[i].PolicySerial != run[i-1].PolicySerial+1 {
				t.Fatal("the run skips a number")
			}
			l, err := signing.ParseLink(pieces[i-offset], orgID)
			if err != nil || l.Ref() != run[i] || l.Prev != run[i-1].Hash {
				t.Fatalf("run[%d] is not linked to run[%d]: %v", i, i-1, err)
			}
		}

		held := signing.SnapshotRef{PolicySerial: heldSerial, Hash: signing.HashOf([]byte{pick})}
		if int(pick) < len(run) {
			held.Hash = run[pick].Hash
		}
		// With no held bundle, the held snapshot alone is the held run.
		err = run.Reaches(held, nil)
		var want error
		switch offered := run[len(run)-1]; {
		case slices.Contains(run, held):
		case offered.PolicySerial < held.PolicySerial:
			want = signing.ErrOlder
		case held.PolicySerial < run.First():
			want = signing.ErrBehindLineage
		default:
			want = signing.ErrPolicyFork
		}
		if want == nil && err != nil {
			t.Fatalf("the held snapshot is in the run: %v", err)
		}
		for _, outcome := range []error{signing.ErrOlder, signing.ErrBehindLineage, signing.ErrPolicyFork} {
			if errors.Is(err, outcome) != (outcome == want) {
				t.Fatalf("want %v, got %v", want, err)
			}
		}
		if err != nil {
			checkFuzzMessage(t, err)
		}
	})
}
