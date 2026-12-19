package signing_test

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing"
)

// vectorPayloads returns the payloads of the test vector, to seed the fuzzers.
func vectorPayloads(f *testing.F) [][]byte {
	f.Helper()
	var payloads [][]byte
	for _, name := range []string{"v1.json", "v2.json", "v3.json"} {
		b, err := os.ReadFile(filepath.Join(vectorDir, name))
		if err != nil {
			f.Fatal(err)
		}
		payloads = append(payloads, b)
	}
	return payloads
}

// checkFuzzMessage fails if an error message runs on or could forge a log
// line.
func checkFuzzMessage(t *testing.T, err error) {
	t.Helper()
	if msg := err.Error(); len(msg) > 1000 || strings.ContainsAny(msg, "\n\r\x00\x1b") {
		t.Fatalf("the message runs on or holds a control character: %q", msg)
	}
}

// FuzzAdminsRecord checks, for any bytes, that ParseAdminsRecord does not
// panic, and for the bytes it accepts that the record obeys its table, that
// its hash is of the bytes given, and that Payload writes a record that parses
// to the same thing: the given bytes again, when they were canonical.
//
//	go test -run '^$' -fuzz '^FuzzAdminsRecord$' -fuzztime 60s ./internal/signing
func FuzzAdminsRecord(f *testing.F) {
	for _, p := range vectorPayloads(f) {
		f.Add(p)
		f.Add(bytes.Replace(p, []byte(`"version":`), []byte(`"version":1`), 1))
		f.Add(bytes.Replace(p, []byte(`"org_id"`), []byte(`"require_security_keys":true,"org_id"`), 1))
		f.Add(bytes.Replace(p, []byte(`sk-ssh-ed25519@openssh.com`), []byte(`ssh-ed25519`), 1))
	}
	f.Add([]byte(`{}`))
	f.Fuzz(func(t *testing.T, payload []byte) {
		r, err := signing.ParseAdminsRecord(payload)
		if err != nil {
			if r != nil {
				t.Fatal("an error and a record")
			}
			checkFuzzMessage(t, err)
			return
		}
		if r.Hash != signing.HashOf(payload) {
			t.Fatal("the hash is not of the bytes given")
		}
		if r.Version < 1 || r.Epoch < 1 || r.Version == 1 && r.Prev != (signing.Hash{}) {
			t.Fatalf("version %d, epoch %d, prev %s", r.Version, r.Epoch, r.Prev)
		}
		n := len(r.Admins)
		if n < 1 || n > signing.MaxAdmins || len(r.BundleKeys) < 1 || len(r.BundleKeys) > signing.MaxBundleKeys {
			t.Fatalf("%d admins and %d bundle keys", n, len(r.BundleKeys))
		}
		for _, q := range []int{r.Quorum.Admins, r.Quorum.Privileged, r.Quorum.Approval} {
			if q < 1 || q > n {
				t.Fatalf("a quorum of %d with %d admins", q, n)
			}
		}
		if !(signing.MinTTL <= r.TTL.Privileged && r.TTL.Privileged <= r.TTL.Login && r.TTL.Login <= signing.MaxTTL) {
			t.Fatalf("ttl %+v", r.TTL)
		}
		if !slices.IsSortedFunc(r.Admins, func(a, b signing.Admin) int { return strings.Compare(a.Name, b.Name) }) {
			t.Fatal("admins out of order")
		}
		seen := make(map[string]bool)
		for _, a := range r.Admins {
			if len(a.Keys) < 1 || len(a.Keys) > signing.MaxAdminKeys {
				t.Fatalf("%d keys", len(a.Keys))
			}
			for _, k := range a.Keys {
				if seen[k.String()] {
					t.Fatal("a key twice")
				}
				seen[k.String()] = true
				if r.RequireSecurityKeys && !k.SecurityKey() {
					t.Fatalf("a %s key where security keys are required", k.Type())
				}
			}
		}
		for _, k := range r.BundleKeys {
			if k.NotAfter > r.CreatedAt+signing.MaxBundleKeyLife || len(k.Key) != 32 {
				t.Fatalf("bundle key %+v", k)
			}
		}

		again, err := r.Payload()
		if err != nil {
			t.Fatalf("Payload of a record that parsed: %v", err)
		}
		r2, err := signing.ParseAdminsRecord(again)
		if err != nil {
			t.Fatalf("what Payload wrote does not parse: %v", err)
		}
		r2.Hash = r.Hash
		if describe(r2) != describe(r) {
			t.Fatalf("written and read again the record differs:\n%s\n%s", describe(r), describe(r2))
		}
		if _, err := signing.Decode(payload, signing.Rules{MaxBytes: signing.MaxAdminsRecord, Canonical: true}); err == nil && !bytes.Equal(again, payload) {
			t.Fatalf("canonical bytes written again differ:\n%s\n%s", payload, again)
		}
	})
}

// FuzzHostWalk checks, for any admins_chain the bytes decode to and any pin
// taken from the test vector or from the chain itself, that HostWalk does not
// panic, and when it passes:
//
//   - the chain holds the pinned record exactly once, and the head is the
//     last record;
//   - the head is not dated ahead of the clock;
//   - the retired keys that come back hold the ones that went in, and the
//     head lists none of them;
//   - walking again from the head, with what came back, passes too.
//
// The fuzzer cannot sign, so what it changes in a record after the pinned one
// fails link rule 1. It can drop, repeat and reorder records, change the
// pinned record and what comes before it, and choose the pin, the clock and
// the retired keys.
//
//	go test -run '^$' -fuzz '^FuzzHostWalk$' -fuzztime 60s ./internal/signing
func FuzzHostWalk(f *testing.F) {
	file, err := os.ReadFile(filepath.Join(vectorDir, "chain.json"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(file, uint8(0), int64(0), "")
	f.Add(file, uint8(1), int64(0), "build-2026-09")
	f.Add(file, uint8(2), int64(-301), "build-2026-12")
	f.Add(file, uint8(3), int64(0), "")
	f.Add(bytes.Replace(file, []byte(`"admins_chain":[`), []byte(`"admins_chain":[{"payload":"e30=","signatures":[]},`), 1), uint8(4), int64(0), "")

	var pins []signing.Pin
	for _, p := range vectorPayloads(f) {
		r, err := signing.ParseAdminsRecord(p)
		if err != nil {
			f.Fatal(err)
		}
		pins = append(pins, pinOf(r))
	}

	f.Fuzz(func(t *testing.T, file []byte, pinned uint8, clockDelta int64, retiredID string) {
		obj, err := signing.Decode(file, signing.Rules{MaxBytes: 1 << 20})
		if err != nil {
			return
		}
		v, _ := obj.Get("admins_chain")
		entries, ok := v.(signing.Array)
		if !ok {
			return
		}
		var chain []signing.Envelope
		for _, entry := range entries {
			e, err := signing.ParseEnvelope(entry, signing.MaxAdminsRecord)
			if err != nil {
				return
			}
			chain = append(chain, e)
		}

		// A pin of the vector, or of the record at some place in the
		// chain as it parses.
		pin := pins[int(pinned)%len(pins)]
		if pinned >= 3 && len(chain) > 0 {
			r, err := signing.ParseAdminsRecord(chain[int(pinned)%len(chain)].Payload)
			if err != nil {
				return
			}
			pin = pinOf(r)
		}
		var retired signing.RetiredKeys
		if retiredID != "" {
			retired.AddID(retiredID)
		}
		clock := int64(created3) + clockDelta%(1<<40)

		head, out, err := signing.HostWalk(chain, pin, retired, clock)
		if err != nil {
			if head != nil {
				t.Fatal("an error and a head")
			}
			checkFuzzMessage(t, err)
			return
		}
		count := 0
		for _, e := range chain {
			if signing.HashOf(e.Payload) == pin.Hash {
				count++
			}
		}
		if count != 1 {
			t.Fatalf("the pinned record is in the chain %d times", count)
		}
		if head.Hash != signing.HashOf(chain[len(chain)-1].Payload) {
			t.Fatal("the head is not the last record")
		}
		if head.CreatedAt > clock+signing.MaxAhead {
			t.Fatal("the head is dated ahead")
		}
		ids := out.IDs()
		if retiredID != "" && !slices.Contains(ids, retiredID) {
			t.Fatal("the retired keys lost one")
		}
		for _, k := range head.BundleKeys {
			if slices.Contains(ids, k.ID) || slices.ContainsFunc(out.Keys(), func(r ed25519.PublicKey) bool { return k.Key.Equal(r) }) {
				t.Fatalf("the head lists %s, which is retired", k.ID)
			}
		}
		if _, _, err := signing.HostWalk(chain, pinOf(head.AdminsRecord), out, clock); err != nil {
			t.Fatalf("walking again from the head: %v", err)
		}
	})
}
