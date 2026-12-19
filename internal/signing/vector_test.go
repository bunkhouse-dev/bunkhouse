package signing_test

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing"
)

// updateVectors rewrites the test vectors under testdata from their fixed
// seeds: go test ./internal/signing -run TestVector -update
var updateVectors = flag.Bool("update", false, "rewrite the test vectors under testdata from their fixed seeds")

// The C2 vector "an admins chain of three records, including a bundle key
// rotation" (Test vectors and adversarial fixtures): the chain that passes.
// Version 2 lists build-2026-12 beside build-2026-09 and version 3 leaves
// build-2026-09 out.
//
// The directory holds, for each version, its exact payload bytes (v1.json
// and so on, with no newline at the end) and its hash (hashes.txt), and the
// three envelopes with their signatures as the admins_chain member of a
// bundle holds them (chain.json). Every key is derived from a fixed seed by
// the test helpers, so no private key is kept as a file, and the signatures
// come out the same on every run: Ed25519 signs deterministically, and so
// does ECDSA under RFC 6979 when Go is given no source of randomness.
const vectorDir = "testdata/admins-chain"

// The files of the vector, made from the seeds.
func vectorFiles(t *testing.T) map[string][]byte {
	t.Helper()
	b := build(t, chainSpec{})
	files := make(map[string][]byte)
	var hashes strings.Builder
	chain := make(signing.Array, 0, len(b.envelopes))
	for i, e := range b.envelopes {
		files[fmt.Sprintf("v%d.json", i+1)] = e.Payload
		fmt.Fprintf(&hashes, "v%d %s\n", i+1, signing.HashOf(e.Payload))
		v, err := e.Value(signing.MaxAdminsRecord)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, v)
	}
	files["hashes.txt"] = []byte(hashes.String())
	files["chain.json"] = bytesOf(t, signing.Object{{Name: "admins_chain", Value: chain}})
	return files
}

// The files in testdata are the ones the seeds make, byte for byte.
func TestVectorAdminsChainIsCurrent(t *testing.T) {
	files := vectorFiles(t)
	if *updateVectors {
		if err := os.MkdirAll(vectorDir, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, content := range files {
			if err := os.WriteFile(filepath.Join(vectorDir, name), content, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Twice from the seeds gives the same bytes, so the vector does not
	// depend on the run.
	again := vectorFiles(t)
	for name, want := range files {
		if !bytes.Equal(again[name], want) {
			t.Errorf("%s differs between two runs", name)
		}
		got, err := os.ReadFile(filepath.Join(vectorDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s/%s is not what the seeds make; run go test ./internal/signing -run TestVector -update", vectorDir, name)
		}
	}
}

// The vector, read from its files alone, is a chain that passes both walks,
// with the hashes it says and a bundle key rotation in it.
func TestVectorAdminsChain(t *testing.T) {
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(vectorDir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	obj, err := signing.Decode(read("chain.json"), signing.Rules{MaxBytes: signing.MaxBundleFile, Canonical: true})
	if err != nil {
		t.Fatal(err)
	}
	entries, _ := obj.Get("admins_chain")
	var chain []signing.Envelope
	for _, v := range entries.(signing.Array) {
		e, err := signing.ParseEnvelope(v, signing.MaxAdminsRecord)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, e)
	}
	if len(chain) != 3 {
		t.Fatalf("chain.json has %d records", len(chain))
	}

	hashes := strings.Split(strings.TrimSuffix(string(read("hashes.txt")), "\n"), "\n")
	for i, e := range chain {
		name := fmt.Sprintf("v%d", i+1)
		if !bytes.Equal(e.Payload, read(name+".json")) {
			t.Errorf("the payload of %s in chain.json is not %s.json", name, name)
		}
		if want := name + " " + signing.HashOf(e.Payload).String(); hashes[i] != want {
			t.Errorf("hashes.txt has %q, want %q", hashes[i], want)
		}
	}

	records, err := signing.ToolWalk(chain, created3)
	if err != nil {
		t.Fatal(err)
	}
	head, retired, err := signing.HostWalk(chain, pinOf(records[0].AdminsRecord), signing.RetiredKeys{}, created3)
	if err != nil {
		t.Fatal(err)
	}
	if head.Hash != records[2].Hash || head.Version != 3 {
		t.Errorf("the host's head is version %d", head.Version)
	}
	// The rotation: build-2026-12 joins in version 2, and version 3 retires
	// build-2026-09.
	ids := func(r *signing.SignedRecord) string {
		var s []string
		for _, k := range r.BundleKeys {
			s = append(s, k.ID)
		}
		return strings.Join(s, " ")
	}
	for i, want := range []string{"build-2026-09", "build-2026-09 build-2026-12", "build-2026-12"} {
		if got := ids(records[i]); got != want {
			t.Errorf("version %d lists %q, want %q", i+1, got, want)
		}
	}
	if got := strings.Join(retired.IDs(), " "); got != "build-2026-09" {
		t.Errorf("the host retires %q", got)
	}
}
