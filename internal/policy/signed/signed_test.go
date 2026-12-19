package signed

import (
	"bytes"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing"
)

// readVector reads a file of the signing package's test vectors.
func readVector(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("../../signing/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// The first snapshot of an organisation, as privileged.sig.json holds it
// before anyone has signed: C1's fixed form, with the null prev and the
// empty lists written [] (C1: "[] and {} for empty values").
const firstFile = `{
  "signatures": [],
  "snapshot": {
    "admin_accounts": [],
    "admins_head": "sha256:1e564048c43d2b9a1ce7df24fa4e411da2bfd07497311afc59a8031916c4906b",
    "domain": "bunkhouse-privileged-policy-v1",
    "epoch": 1,
    "hosts": [],
    "org_id": "org-7f3k2m9xq4",
    "policy_serial": 1,
    "prev": null,
    "revoked_approvals": [],
    "secrets": [],
    "signed_at": 1789030800,
    "tags": []
  }
}
`

func TestSnapshotFixedForm(t *testing.T) {
	payload := bytes.TrimSuffix(readVector(t, "snapshot/first.json"), []byte("\n"))
	file, err := WriteSnapshot(signing.Envelope{Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	if string(file) != firstFile {
		t.Errorf("WriteSnapshot:\n%s\nwant:\n%s", file, firstFile)
	}
	e, err := ReadSnapshot(file)
	if err != nil {
		t.Fatal(err)
	}
	// "The signature covers the RFC 8785 bytes of the inner object."
	if !bytes.Equal(e.Payload, payload) {
		t.Errorf("ReadSnapshot payload:\n%s\nwant:\n%s", e.Payload, payload)
	}
	if _, err := signing.ParseSnapshot(e.Payload); err != nil {
		t.Errorf("the payload read back does not parse: %v", err)
	}
}

// A signed snapshot goes through the file and comes back with the same
// payload and the same signature entries.
func TestSnapshotRoundTrip(t *testing.T) {
	obj, err := signing.Decode(readVector(t, "snapshot/example.envelope.json"), signing.Rules{MaxBytes: signing.MaxBundleFile})
	if err != nil {
		t.Fatal(err)
	}
	want, err := signing.ParseEnvelope(obj, signing.MaxSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	file, err := WriteSnapshot(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadSnapshot(file)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Payload, want.Payload) || !sameSignatures(got.Signatures, want.Signatures) {
		t.Errorf("round trip changed the envelope")
	}
}

func TestChainRoundTrip(t *testing.T) {
	obj, err := signing.Decode(readVector(t, "admins-chain/chain.json"), signing.Rules{MaxBytes: signing.MaxBundleFile})
	if err != nil {
		t.Fatal(err)
	}
	v, _ := obj.Get("admins_chain")
	var want []signing.Envelope
	for _, r := range v.(signing.Array) {
		e, err := signing.ParseEnvelope(r, signing.MaxAdminsRecord)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, e)
	}
	file, err := WriteChain(want)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(file), "{\n  \"records\": [\n    {\n      \"record\": {\n        \"admins\": [\n") {
		t.Errorf("WriteChain does not start as the fixed form does:\n%.200s", file)
	}
	got, err := ReadChain(file)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("ReadChain returned %d records, want %d", len(got), len(want))
	}
	for i := range want {
		if !bytes.Equal(got[i].Payload, want[i].Payload) || !sameSignatures(got[i].Signatures, want[i].Signatures) {
			t.Errorf("record %d changed in the round trip", i)
		}
	}
	// The chain walks as it did before.
	if _, err := signing.ToolWalk(got, 1<<40); err != nil {
		t.Errorf("the chain read back does not walk: %v", err)
	}
}

func sameSignatures(a, b []signing.AdminSignature) bool {
	return slices.EqualFunc(a, b, func(x, y signing.AdminSignature) bool {
		return x.Admin == y.Admin && x.Key == y.Key && bytes.Equal(x.SSHSig, y.SSHSig)
	})
}

// Each of these breaks the fixed form or the members of the file one way,
// and is refused rather than read some other way.
func TestSnapshotRefused(t *testing.T) {
	signature := `{
      "admin": "tim",
      "key": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      "sshsig": "AAAA"
    }`
	tests := []struct {
		name, old, new string
	}{
		{"no final newline", "}\n}\n", "}\n}"},
		{"two final newlines", "}\n}\n", "}\n}\n\n"},
		{"compact", "", ""},
		{"members out of order", "    \"secrets\": [],\n    \"signed_at\": 1789030800,", "    \"signed_at\": 1789030800,\n    \"secrets\": [],"},
		{"a member twice", `"epoch": 1,`, `"epoch": 1,` + "\n    \"epoch\": 1,"},
		{"a tab", `    "epoch": 1,`, "\t\"epoch\": 1,"},
		{"an escape RFC 8785 does not write", `"org_id": "org-7f3k2m9xq4"`, `"org_id": "org-7f3k2m9xq\u0034"`},
		{"a float", `"epoch": 1,`, `"epoch": 1.0,`},
		{"an exponent", `"epoch": 1,`, `"epoch": 1e0,`},
		{"a negative number", `"epoch": 1,`, `"epoch": -1,`},
		{"an empty list written on two lines", `"hosts": [],`, "\"hosts\": [\n    ],"},
		{"something after the object", "}\n}\n", "}\n}\n{}\n"},
		{"an unknown member", "  \"signatures\": [],\n", "  \"note\": \"hi\",\n  \"signatures\": [],\n"},
		{"no signatures member", "  \"signatures\": [],\n", ""},
		{"signatures not sorted", "\"signatures\": [],", "\"signatures\": [\n    " + signature + ",\n    " + strings.Replace(signature, "tim", "amy", 1) + "\n  ],"},
		{"a signature that is not base64", "\"signatures\": [],", "\"signatures\": [\n    " + strings.Replace(signature, "AAAA\"", "AAA\"", 1) + "\n  ],"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file := strings.Replace(firstFile, tt.old, tt.new, 1)
			if tt.name == "compact" {
				file = strings.Join(strings.Fields(firstFile), "")
			}
			if file == firstFile {
				t.Fatal("the test changed nothing")
			}
			_, err := ReadSnapshot([]byte(file))
			if !errors.Is(err, ErrForm) {
				t.Errorf("ReadSnapshot: %v, want ErrForm", err)
			}
		})
	}
}

// A file that holds one signature entry in its fixed form is read.
func TestSnapshotWithSignature(t *testing.T) {
	file := strings.Replace(firstFile, "\"signatures\": [],", `"signatures": [
    {
      "admin": "tim",
      "key": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      "sshsig": "AAAA"
    }
  ],`, 1)
	e, err := ReadSnapshot([]byte(file))
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Signatures) != 1 || e.Signatures[0].Admin != "tim" {
		t.Errorf("signatures: %+v", e.Signatures)
	}
	again, err := WriteSnapshot(e)
	if err != nil || string(again) != file {
		t.Errorf("WriteSnapshot did not give the same file back: %v\n%s", err, again)
	}
}

func TestChainRefused(t *testing.T) {
	for name, file := range map[string]string{
		"no records":                     "{\n  \"records\": []\n}\n",
		"not an object":                  "[]\n",
		"empty object":                   "{}\n",
		"a record that is not an object": "{\n  \"records\": [\n    1\n  ]\n}\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadChain([]byte(file)); !errors.Is(err, ErrForm) {
				t.Errorf("ReadChain: %v, want ErrForm", err)
			}
		})
	}
}

// WriteSnapshot refuses a payload that is not canonical, because the file
// could not show the bytes that were signed.
func TestWriteRefusesNonCanonical(t *testing.T) {
	payload := readVector(t, "snapshot/first.json")
	spaced := bytes.Replace(payload, []byte(`"epoch":1`), []byte(`"epoch": 1`), 1)
	if _, err := WriteSnapshot(signing.Envelope{Payload: spaced}); err == nil {
		t.Error("WriteSnapshot accepted a payload with a space in it")
	}
}

// The ticket of C2's worked example, as approvals/<approval_id>.json holds it
// before anyone has signed: C2, How these are stored: {"ticket": {...},
// "signatures": [...]}, in C1's fixed form.
const exampleTicketFile = `{
  "signatures": [],
  "ticket": {
    "account": "sarah-admin",
    "admins_head": "sha256:5d0c0f3e8a41152c8789140a1960f46a8d13bbc8b2c66881b19cea9b17687fd8",
    "approval_id": "apr-01jf3k9t7q2m8x4v6b0n5c1d2e",
    "domain": "bunkhouse-approval-v1",
    "epoch": 1,
    "expires_at": 1797514200,
    "issued_at": 1797499800,
    "min_policy_serial": 18,
    "org_id": "org-7f3k2m9xq4",
    "reason": "debug OOM on inf-1",
    "target": {
      "tag": "inference"
    },
    "uid": 25042
  }
}
`

func TestTicketFixedForm(t *testing.T) {
	payload := readVector(t, "ticket/example.json")
	file, err := WriteTicket(signing.Envelope{Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	if string(file) != exampleTicketFile {
		t.Errorf("WriteTicket:\n%s\nwant:\n%s", file, exampleTicketFile)
	}
	e, err := ReadTicket(file)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(e.Payload, payload) {
		t.Errorf("ReadTicket payload:\n%s\nwant:\n%s", e.Payload, payload)
	}

	// The signed vector goes through the file and back unchanged.
	obj, err := signing.Decode(readVector(t, "ticket/example.envelope.json"), signing.Rules{MaxBytes: signing.MaxBundleFile})
	if err != nil {
		t.Fatal(err)
	}
	want, err := signing.ParseEnvelope(obj, signing.MaxTicket)
	if err != nil {
		t.Fatal(err)
	}
	file, err = WriteTicket(want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadTicket(file)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Payload, want.Payload) || len(got.Signatures) != 2 ||
		got.Signatures[0].Admin != want.Signatures[0].Admin || !bytes.Equal(got.Signatures[1].SSHSig, want.Signatures[1].SSHSig) {
		t.Error("the envelope changed through the file")
	}

	// A file that is not in its fixed form, or holds a snapshot member, or
	// is over the limit, is refused.
	for name, bad := range map[string]string{
		"compact":       strings.ReplaceAll(strings.ReplaceAll(exampleTicketFile, "\n", ""), "  ", ""),
		"no newline":    strings.TrimSuffix(exampleTicketFile, "\n"),
		"snapshot":      strings.Replace(exampleTicketFile, `"ticket"`, `"snapshot"`, 1),
		"extra member":  strings.Replace(exampleTicketFile, "  \"signatures\": [],\n", "  \"other\": 1,\n  \"signatures\": [],\n", 1),
		"tabs":          strings.ReplaceAll(exampleTicketFile, "  ", "\t"),
		"over the size": exampleTicketFile + strings.Repeat(" ", MaxTicketFile),
	} {
		if _, err := ReadTicket([]byte(bad)); !errors.Is(err, ErrForm) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// A payload that is not canonical is not written, so that the file
	// shows what was signed.
	if _, err := WriteTicket(signing.Envelope{Payload: bytes.Replace(payload, []byte(`,"epoch"`), []byte(`, "epoch"`), 1)}); err == nil {
		t.Error("a payload that is not canonical was written")
	}
	if TicketDir != "approvals/" {
		t.Errorf("TicketDir is %s", TicketDir)
	}
}
