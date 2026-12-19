package signing_test

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing"
)

const (
	ruleEnvelope    = `Envelope: "An envelope is a JSON object with exactly these members. An unknown member, a missing member and a member that appears twice are errors. The same holds for every signature entry."`
	ruleOuterMember = `Envelope: "The outer bundle is the one exception. Its envelope has a third member, admins_chain, beside these two"`
	rulePayload     = `Envelope: "payload": "<base64 of the exact bytes that were signed>"`
	ruleAdminSigs   = `Admin signatures: "signatures holds at most 32 of these, sorted by admin and then key, with no key repeated. An envelope that breaks this is rejected."`
	ruleSigEntry    = `Admin signatures: "A signature entry has exactly these three members: admin follows the username pattern, key is a fingerprint, and sshsig is at most 4,096 characters of base64."`
	ruleUsername    = `Admin signatures: "admin follows the username pattern", which C1, Names, gives as ^[a-z][a-z0-9_-]{0,25}$`
	ruleSSHSig      = `Admin signatures: "sshsig is the base64 of the raw SSHSIG blob"`
	ruleFingerprint = `Value rules, fingerprint: "is SHA256: and the 43 characters of the unpadded base64 of the SHA-256 of an SSH key's binary form, as OpenSSH prints it"`
	ruleBundleSigs  = `Bundle signatures: "signatures holds 1 to 4 of these, sorted by key_id, each with exactly these two members."`
	ruleBundleKeyID = `Value rules, bundle key id: "matches ^[a-z][a-z0-9-]{0,31}$"`
	ruleEd25519Sig  = `Value rules, Ed25519 signature: "is the base64 of 64 bytes (88 characters)"`
	ruleStep1       = `How a host verifies a bundle, step 1: "Check the size of the file. Parse the outer envelope, check the limits on admins_chain, and decode payload."`
	ruleChain       = `Limits: "Records in admins_chain: 1 to 1,024"`
	ruleBundleFile  = `Envelope: "bundle.json holds one envelope and nothing else: its first byte is { and its last byte is }. Whitespace between its values is allowed."`
)

// The table under "Limits" in C2, for the rows this package applies.
func TestLimits(t *testing.T) {
	const KiB, MiB = 1024, 1024 * 1024
	for _, l := range []struct {
		row       string
		got, want int
	}{
		{"bundle.json: 64 MiB", signing.MaxBundleFile, 64 * MiB},
		{"Records in admins_chain: 1 to 1,024", signing.MaxChainRecords, 1024},
		{"One admins record payload: 64 KiB", signing.MaxAdminsRecord, 64 * KiB},
		{"Snapshot payload: 4 MiB", signing.MaxSnapshot, 4 * MiB},
		{"One ticket payload: 4 KiB", signing.MaxTicket, 4 * KiB},
		{"Signatures in one admin-signed envelope: 32", signing.MaxAdminSignatures, 32},
		{"sshsig value: 4,096 characters of base64", signing.MaxSSHSig, 4096},
		{"Nesting depth of any payload: 8", signing.MaxDepth, 8},
		{"Values in any payload: 4,194,304", signing.MaxValues, 4194304},
		{"Bundle signatures: signatures holds 1 to 4 of these", signing.MaxBundleSignatures, 4},
	} {
		if l.got != l.want {
			t.Errorf("%s: the constant is %d", l.row, l.got)
		}
	}
}

// fingerprint returns a string of the form of a fingerprint. Which key it is
// the fingerprint of does not matter to an envelope.
func fingerprint(fill byte) string {
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, 32))
}

// sigEntry returns the JSON of one admin signature entry.
func sigEntry(admin, key, sshsig string) string {
	return fmt.Sprintf(`{"admin":%q,"key":%q,"sshsig":%q}`, admin, key, sshsig)
}

// manyEntries returns the JSON of n signature entries, in order.
func manyEntries(n int) string {
	var entries []string
	for i := 0; i < n; i++ {
		entries = append(entries, sigEntry(fmt.Sprintf("admin%02d", i), fingerprint(byte(i)), "U1NI"))
	}
	return strings.Join(entries, ",")
}

// parseEnvelopeText reads an envelope the way it arrives: as a member of a
// payload that is decoded under the outer rules.
func parseEnvelopeText(text string, maxPayload int) (signing.Envelope, error) {
	payload, err := signing.Decode([]byte(`{"privileged":`+text+`}`), signing.Rules{MaxBytes: 1 << 20, Unicode: true})
	if err != nil {
		return signing.Envelope{}, err
	}
	v, _ := payload.Get("privileged")
	return signing.ParseEnvelope(v, maxPayload)
}

func TestParseEnvelope(t *testing.T) {
	keyA, keyB, keyC := fingerprint(1), fingerprint(2), fingerprint(3)
	if !(keyA < keyB && keyB < keyC) {
		t.Fatal("the test fingerprints are not in order")
	}
	b64 := func(n int) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{'x'}, n)) }
	envelope := func(sigs ...string) string {
		return `{"payload":"e30=","signatures":[` + strings.Join(sigs, ",") + `]}`
	}

	tests := []struct {
		name    string
		rule    string
		in      string
		max     int // 0 means 4096
		wantErr string
		want    *signing.Envelope
	}{
		{
			name: "no signatures", rule: ruleEnvelope, in: `{"payload":"e30=","signatures":[]}`,
			want: &signing.Envelope{Payload: []byte("{}"), Signatures: []signing.AdminSignature{}},
		},
		{
			name: "two admins, one with two keys", rule: ruleAdminSigs,
			in: envelope(sigEntry("alder", keyB, "U1NI"), sigEntry("cedar", keyA, "U1NIU0lH"), sigEntry("cedar", keyC, "")),
			want: &signing.Envelope{Payload: []byte("{}"), Signatures: []signing.AdminSignature{
				{Admin: "alder", Key: keyB, SSHSig: []byte("SSH")},
				{Admin: "cedar", Key: keyA, SSHSig: []byte("SSHSIG")},
				{Admin: "cedar", Key: keyC, SSHSig: []byte{}},
			}},
		},
		{name: "members in another order", rule: ruleEnvelope, in: `{"signatures":[],"payload":"e30="}`},
		{name: "empty payload", rule: rulePayload, in: `{"payload":"","signatures":[]}`, want: &signing.Envelope{Payload: []byte{}, Signatures: []signing.AdminSignature{}}},

		{name: "an array", rule: ruleEnvelope, in: `[]`, wantErr: "an envelope is an object, and this is an array"},
		{name: "a string", rule: ruleEnvelope, in: `"e30="`, wantErr: "an envelope is an object, and this is a string"},
		{name: "unknown member", rule: ruleEnvelope, in: `{"payload":"e30=","signatures":[],"comment":"x"}`, wantErr: `unknown member "comment"`},
		{name: "admins_chain outside the outer bundle", rule: ruleOuterMember, in: `{"admins_chain":[],"payload":"e30=","signatures":[]}`, wantErr: `unknown member "admins_chain"`},
		{name: "no payload", rule: ruleEnvelope, in: `{"signatures":[]}`, wantErr: `missing member "payload"`},
		{name: "no signatures", rule: ruleEnvelope, in: `{"payload":"e30="}`, wantErr: `missing member "signatures"`},
		{name: "name in capitals", rule: ruleEnvelope, in: `{"Payload":"e30=","signatures":[]}`, wantErr: `unknown member "Payload"`},
		{name: "payload twice", rule: ruleEnvelope, in: `{"payload":"e30=","payload":"e30=","signatures":[]}`, wantErr: `member "payload" appears twice`},
		{name: "signatures twice", rule: ruleEnvelope, in: `{"payload":"e30=","signatures":[],"signatures":[]}`, wantErr: `member "signatures" appears twice`},

		{name: "payload that is an object", rule: rulePayload, in: `{"payload":{},"signatures":[]}`, wantErr: "payload: want a string, and this is an object"},
		{name: "payload that is an integer", rule: rulePayload, in: `{"payload":1,"signatures":[]}`, wantErr: "payload: want a string, and this is an integer"},
		{name: "payload without padding", rule: ruleBase64, in: `{"payload":"e30","signatures":[]}`, wantErr: "payload: not base64"},
		{name: "payload with spare bits set", rule: ruleBase64, in: `{"payload":"e31=","signatures":[]}`, wantErr: "payload: base64 does not encode back to itself"},
		{name: "payload in the URL alphabet", rule: ruleBase64, in: `{"payload":"-_-_","signatures":[]}`, wantErr: "payload: not base64"},
		{name: "payload that is not ASCII", rule: ruleBase64, in: `{"payload":"é30=","signatures":[]}`, wantErr: "payload: not base64"},

		{name: "payload at its limit", rule: ruleLimits, in: `{"payload":"` + b64(4096) + `","signatures":[]}`},
		// One byte over encodes to as many characters as the limit does, so
		// it is caught after decoding. Three over is caught before.
		{name: "payload one byte over", rule: ruleLimits, in: `{"payload":"` + b64(4097) + `","signatures":[]}`, wantErr: "payload: 4097 bytes is over the limit of 4096"},
		{name: "payload three bytes over", rule: ruleLimits, in: `{"payload":"` + b64(4099) + `","signatures":[]}`, wantErr: "payload: the base64 of more than 4096 bytes"},
		{name: "payload over a small limit", rule: ruleLimits, in: `{"payload":"e30=","signatures":[]}`, max: 1, wantErr: "payload: 2 bytes is over the limit of 1"},

		{name: "signatures that is an object", rule: ruleEnvelope, in: `{"payload":"e30=","signatures":{}}`, wantErr: "signatures: want an array, and this is an object"},
		{name: "32 signatures", rule: ruleAdminSigs, in: envelope(manyEntries(32))},
		{name: "33 signatures", rule: ruleAdminSigs, in: envelope(manyEntries(33)), wantErr: "signatures: 33 entries is over the limit of 32"},
		// The count is checked before any entry is looked at.
		{name: "33 entries that are not entries", rule: ruleLimits, in: envelope(strings.TrimSuffix(strings.Repeat("0,", 33), ",")), wantErr: "signatures: 33 entries is over the limit of 32"},

		{name: "entry that is a string", rule: ruleSigEntry, in: envelope(`"cedar"`), wantErr: "signatures[0]: a signature entry is an object, and this is a string"},
		{name: "entry with a fourth member", rule: ruleSigEntry, in: envelope(`{"admin":"cedar","key":"` + keyA + `","sshsig":"U1NI","comment":"x"}`), wantErr: `signatures[0]: unknown member "comment"`},
		{name: "entry without sshsig", rule: ruleSigEntry, in: envelope(`{"admin":"cedar","key":"` + keyA + `"}`), wantErr: `signatures[0]: missing member "sshsig"`},
		{name: "entry without admin", rule: ruleSigEntry, in: envelope(`{"key":"` + keyA + `","sshsig":"U1NI"}`), wantErr: `signatures[0]: missing member "admin"`},
		{name: "entry in the form of a bundle signature", rule: ruleSigEntry, in: envelope(`{"key_id":"build-2026-12","ed25519":"` + b64(64) + `"}`), wantErr: `signatures[0]: unknown member "key_id"`},
		{name: "second entry malformed", rule: ruleSigEntry, in: envelope(sigEntry("alder", keyA, "U1NI"), `{}`), wantErr: `signatures[1]: missing member "admin"`},
		{name: "admin that is an integer", rule: ruleSigEntry, in: envelope(`{"admin":7,"key":"` + keyA + `","sshsig":"U1NI"}`), wantErr: "signatures[0]: admin: want a string, and this is an integer"},
		{name: "key that is an array", rule: ruleSigEntry, in: envelope(`{"admin":"cedar","key":["` + keyA + `"],"sshsig":"U1NI"}`), wantErr: "signatures[0]: key: want a string, and this is an array"},
		{name: "sshsig that is a boolean", rule: ruleSigEntry, in: envelope(`{"admin":"cedar","key":"` + keyA + `","sshsig":true}`), wantErr: "signatures[0]: sshsig: want a string, and this is a boolean"},

		{name: "admin of one letter", rule: ruleUsername, in: envelope(sigEntry("c", keyA, "U1NI"))},
		{name: "admin with every kind of character", rule: ruleUsername, in: envelope(sigEntry("c0_9-z", keyA, "U1NI"))},
		{name: "admin of 26 characters", rule: ruleUsername, in: envelope(sigEntry("c"+strings.Repeat("9", 25), keyA, "U1NI"))},
		{name: "admin of 27 characters", rule: ruleUsername, in: envelope(sigEntry("c"+strings.Repeat("9", 26), keyA, "U1NI")), wantErr: "signatures[0]: admin: a username has 1 to 26 characters"},
		{name: "admin that is empty", rule: ruleUsername, in: envelope(sigEntry("", keyA, "U1NI")), wantErr: "signatures[0]: admin: a username has 1 to 26 characters"},
		{name: "admin that starts with a digit", rule: ruleUsername, in: envelope(sigEntry("9cedar", keyA, "U1NI")), wantErr: "signatures[0]: admin: a username is a small letter, then"},
		{name: "admin that starts with an underscore", rule: ruleUsername, in: envelope(sigEntry("_cedar", keyA, "U1NI")), wantErr: "signatures[0]: admin: a username is a small letter, then"},
		{name: "admin that starts with a hyphen", rule: ruleUsername, in: envelope(sigEntry("-cedar", keyA, "U1NI")), wantErr: "signatures[0]: admin: a username is a small letter, then"},
		{name: "admin with a capital", rule: ruleUsername, in: envelope(sigEntry("Cedar", keyA, "U1NI")), wantErr: "signatures[0]: admin: a username is a small letter, then"},
		{name: "admin with a capital inside", rule: ruleUsername, in: envelope(sigEntry("ceDar", keyA, "U1NI")), wantErr: "signatures[0]: admin: a username is a small letter, then"},
		{name: "admin with a dot", rule: ruleUsername, in: envelope(sigEntry("cedar.b", keyA, "U1NI")), wantErr: "signatures[0]: admin: a username is a small letter, then"},
		{name: "admin with a space", rule: ruleUsername, in: envelope(sigEntry("cedar b", keyA, "U1NI")), wantErr: "signatures[0]: admin: a username is a small letter, then"},
		{name: "admin with a space after", rule: ruleUsername, in: envelope(sigEntry("cedar ", keyA, "U1NI")), wantErr: "signatures[0]: admin: a username is a small letter, then"},
		{name: "admin with the characters just outside each range", rule: ruleUsername, in: envelope(sigEntry("c`", keyA, "U1NI")), wantErr: "signatures[0]: admin: a username is a small letter, then"},
		{name: "admin that is not ASCII", rule: ruleUsername, in: envelope(`{"admin":"cèdre","key":"` + keyA + `","sshsig":"U1NI"}`), wantErr: "signatures[0]: admin: a username is a small letter, then"},
		// The pattern is all that is applied. That a username does not end
		// in -admin is a rule about accounts, and this name is a label.
		{name: "admin that ends in -admin", rule: ruleUsername, in: envelope(sigEntry("cedar-admin", keyA, "U1NI"))},

		{name: "key with another prefix", rule: ruleFingerprint, in: envelope(sigEntry("cedar", "MD5:"+keyA[7:]+"abc", "U1NI")), wantErr: `signatures[0]: key: a fingerprint is "SHA256:" and 43 characters`},
		{name: "key with the prefix in small letters", rule: ruleFingerprint, in: envelope(sigEntry("cedar", "sha256:"+keyA[7:], "U1NI")), wantErr: `signatures[0]: key: a fingerprint is "SHA256:" and 43 characters`},
		{name: "key with 42 characters", rule: ruleFingerprint, in: envelope(sigEntry("cedar", keyA[:len(keyA)-1], "U1NI")), wantErr: `signatures[0]: key: a fingerprint is "SHA256:" and 43 characters`},
		{name: "key with padding", rule: ruleFingerprint, in: envelope(sigEntry("cedar", keyA+"=", "U1NI")), wantErr: `signatures[0]: key: a fingerprint is "SHA256:" and 43 characters`},
		{name: "key with spare bits set", rule: ruleFingerprint, in: envelope(sigEntry("cedar", keyA[:len(keyA)-1]+"B", "U1NI")), wantErr: "signatures[0]: key: a fingerprint ends in the unpadded base64 of 32 bytes"},
		{name: "key in the URL alphabet", rule: ruleFingerprint, in: envelope(sigEntry("cedar", "SHA256:"+strings.Repeat("-", 42)+"A", "U1NI")), wantErr: "signatures[0]: key: a fingerprint ends in the unpadded base64 of 32 bytes"},
		{name: "key that is a hash in hex", rule: ruleFingerprint, in: envelope(sigEntry("cedar", "sha256:5d0c0f3e8a41152c8789140a1960f46a8d13bbc8b2c66881b19cea9b17687fd8", "U1NI")), wantErr: `signatures[0]: key: a fingerprint is "SHA256:" and 43 characters`},

		{name: "sshsig without padding", rule: ruleSSHSig, in: envelope(sigEntry("cedar", keyA, "U1NIUw")), wantErr: "signatures[0]: sshsig: not base64"},
		{name: "sshsig with its armor", rule: ruleSSHSig, in: envelope(sigEntry("cedar", keyA, "-----BEGIN SSH SIGNATURE-----")), wantErr: "signatures[0]: sshsig: not base64"},
		{name: "sshsig at its limit", rule: ruleLimits, in: envelope(sigEntry("cedar", keyA, strings.Repeat("U1NI", 1024)))},
		{name: "sshsig over its limit", rule: ruleLimits, in: envelope(sigEntry("cedar", keyA, strings.Repeat("U1NI", 1025))), wantErr: "signatures[0]: sshsig: 4100 characters is over the limit of 4096"},

		{name: "admins out of order", rule: ruleAdminSigs, in: envelope(sigEntry("cedar", keyA, "U1NI"), sigEntry("alder", keyB, "U1NI")), wantErr: "signatures[1]: out of order"},
		{name: "one admin's keys out of order", rule: ruleAdminSigs, in: envelope(sigEntry("cedar", keyB, "U1NI"), sigEntry("cedar", keyA, "U1NI")), wantErr: "signatures[1]: out of order"},
		{name: "the same entry twice", rule: ruleAdminSigs, in: envelope(sigEntry("cedar", keyA, "U1NI"), sigEntry("cedar", keyA, "U1NI")), wantErr: "signatures[1]: out of order"},
		{name: "one key under two admins", rule: ruleAdminSigs, in: envelope(sigEntry("alder", keyA, "U1NI"), sigEntry("cedar", keyA, "U1NI")), wantErr: "signatures[1]: key " + keyA + " appears twice"},
		{name: "one key under two admins, with one between", rule: ruleAdminSigs, in: envelope(sigEntry("alder", keyB, "U1NI"), sigEntry("birch", keyA, "U1NI"), sigEntry("cedar", keyB, "U1NI")), wantErr: "signatures[2]: key " + keyB + " appears twice"},
		// By byte value: a hyphen, then the digits, then an underscore, then
		// the letters, and a name before every longer name it starts.
		{name: "sorted by byte value", rule: ruleAdminSigs, in: envelope(sigEntry("c", keyA, "U1NI"), sigEntry("c-d", keyB, "U1NI"), sigEntry("c0", keyC, "U1NI"), sigEntry("c_d", fingerprint(4), "U1NI"), sigEntry("cc", fingerprint(5), "U1NI"))},
		{name: "underscore before a digit", rule: ruleAdminSigs, in: envelope(sigEntry("c_d", keyA, "U1NI"), sigEntry("c0", keyB, "U1NI")), wantErr: "signatures[1]: out of order"},
		{name: "digit before a hyphen", rule: ruleAdminSigs, in: envelope(sigEntry("c0", keyA, "U1NI"), sigEntry("c-d", keyB, "U1NI")), wantErr: "signatures[1]: out of order"},
		{name: "a longer name before the name it starts with", rule: ruleAdminSigs, in: envelope(sigEntry("c-d", keyA, "U1NI"), sigEntry("c", keyB, "U1NI")), wantErr: "signatures[1]: out of order"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			limit := tt.max
			if limit == 0 {
				limit = 4096
			}
			got, err := parseEnvelopeText(tt.in, limit)
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("failed: %v\nrule: %s", err, tt.rule)
			case tt.wantErr == "":
				if tt.want != nil && !reflect.DeepEqual(got, *tt.want) {
					t.Fatalf("got  %#v\nwant %#v\nrule: %s", got, *tt.want, tt.rule)
				}
				// What was read can be written, and reads back the same.
				v, err := got.Value(limit)
				if err != nil {
					t.Fatalf("Value of what was read failed: %v", err)
				}
				if again, err := signing.ParseEnvelope(v, limit); err != nil || !reflect.DeepEqual(again, got) {
					t.Fatalf("read back %#v, %v\nwant %#v", again, err, got)
				}
			case err == nil:
				t.Fatalf("got %#v, want an error with %q\nrule: %s", got, tt.wantErr, tt.rule)
			case !strings.Contains(err.Error(), tt.wantErr):
				t.Fatalf("failed with %q, want an error with %q\nrule: %s", err, tt.wantErr, tt.rule)
			}
		})
	}
}

// ParseEnvelope is given whatever value sits where an envelope should be.
func TestParseEnvelopeOfAnyValue(t *testing.T) {
	var noObject *signing.Object
	for _, v := range []signing.Value{nil, signing.Null{}, signing.Int(1), signing.Bool(true), signing.Array{}, signing.Object(nil), noObject} {
		if got, err := signing.ParseEnvelope(v, 4096); err == nil {
			t.Errorf("ParseEnvelope(%#v) = %#v, want an error\nrule: %s", v, got, ruleEnvelope)
		}
	}
	// Members that hold no value at all, which only a value built in Go can.
	bad := signing.Object{member("payload", nil), member("signatures", signing.Array{nil})}
	if got, err := signing.ParseEnvelope(bad, 4096); err == nil {
		t.Errorf("ParseEnvelope(%#v) = %#v, want an error", bad, got)
	}
}

func TestEnvelopeValue(t *testing.T) {
	keyA, keyB := fingerprint(1), fingerprint(2)
	good := signing.Envelope{
		Payload: []byte(`{"domain":"bunkhouse-approval-v1"}`),
		Signatures: []signing.AdminSignature{
			{Admin: "alder", Key: keyB, SSHSig: []byte("SSHSIG one")},
			{Admin: "cedar", Key: keyA, SSHSig: []byte("SSHSIG two")},
		},
	}
	v, err := good.Value(signing.MaxTicket)
	if err != nil {
		t.Fatalf("Value failed: %v", err)
	}
	written, err := signing.Canonical(v)
	if err != nil {
		t.Fatalf("Canonical failed: %v", err)
	}
	want := `{"payload":"eyJkb21haW4iOiJidW5raG91c2UtYXBwcm92YWwtdjEifQ==","signatures":[` +
		`{"admin":"alder","key":"` + keyB + `","sshsig":"U1NIU0lHIG9uZQ=="},` +
		`{"admin":"cedar","key":"` + keyA + `","sshsig":"U1NIU0lHIHR3bw=="}]}`
	if string(written) != want {
		t.Errorf("the envelope is written\n%s\nwant\n%s\nrule: %s", written, want, ruleEnvelope)
	}
	if again, err := signing.ParseEnvelope(v, signing.MaxTicket); err != nil || !reflect.DeepEqual(again, good) {
		t.Errorf("read back %#v, %v\nwant %#v", again, err, good)
	}

	// With no signatures yet, as a signer starts.
	if v, err := (signing.Envelope{Payload: []byte("{}")}).Value(signing.MaxTicket); err != nil {
		t.Errorf("Value of an envelope with no signatures failed: %v", err)
	} else if written, _ := signing.Canonical(v); string(written) != `{"payload":"e30=","signatures":[]}` {
		t.Errorf("an envelope with no signatures is written %s", written)
	}

	// Nothing is written that would not be read back.
	swapped := signing.Envelope{Payload: good.Payload, Signatures: []signing.AdminSignature{good.Signatures[1], good.Signatures[0]}}
	tooMany := signing.Envelope{Payload: good.Payload}
	for i := 0; i < 33; i++ {
		tooMany.Signatures = append(tooMany.Signatures, signing.AdminSignature{Admin: fmt.Sprintf("admin%02d", i), Key: fingerprint(byte(i)), SSHSig: []byte("x")})
	}
	for _, tt := range []struct {
		name    string
		rule    string
		in      signing.Envelope
		wantErr string
	}{
		{"signatures out of order", ruleAdminSigs, swapped, "signatures[1]: out of order"},
		{"33 signatures", ruleAdminSigs, tooMany, "over the limit of 32"},
		{"payload over its limit", ruleLimits, signing.Envelope{Payload: make([]byte, signing.MaxTicket+1)}, "over the limit of 4096"},
		{"a key that is not a fingerprint", ruleFingerprint, signing.Envelope{Signatures: []signing.AdminSignature{{Admin: "cedar", Key: "the first key", SSHSig: []byte("x")}}}, "a fingerprint is"},
		{"an admin with no name", ruleSigEntry, signing.Envelope{Signatures: []signing.AdminSignature{{Key: keyA, SSHSig: []byte("x")}}}, "admin: a username has 1 to 26 characters"},
		{"an sshsig over its limit", ruleLimits, signing.Envelope{Signatures: []signing.AdminSignature{{Admin: "cedar", Key: keyA, SSHSig: make([]byte, 3073)}}}, "sshsig: 4100 characters is over the limit of 4096"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if v, err := tt.in.Value(signing.MaxTicket); err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Value = %#v, %v, want an error with %q\nrule: %s", v, err, tt.wantErr, tt.rule)
			}
		})
	}
}

// bundleSig returns the JSON of one bundle signature entry.
func bundleSig(keyID string) string {
	return fmt.Sprintf(`{"ed25519":%q,"key_id":%q}`, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 64)), keyID)
}

func TestParseOuterEnvelope(t *testing.T) {
	keyA := fingerprint(1)
	sig64 := bytes.Repeat([]byte{7}, 64)
	record := `{"payload":"e30=","signatures":[` + sigEntry("cedar", keyA, "U1NI") + `]}`
	file := func(chain, payload, sigs string) string {
		return `{"admins_chain":[` + chain + `],"payload":"` + payload + `","signatures":[` + sigs + `]}`
	}
	repeat := func(s string, n int) string { return strings.TrimSuffix(strings.Repeat(s+",", n), ",") }
	b64 := func(n int) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{'x'}, n)) }
	wantRecord := signing.Envelope{Payload: []byte("{}"), Signatures: []signing.AdminSignature{{Admin: "cedar", Key: keyA, SSHSig: []byte("SSH")}}}

	tests := []struct {
		name    string
		rule    string
		in      string
		wantErr string
		want    *signing.OuterEnvelope
	}{
		{
			name: "one record, one signature", rule: ruleStep1, in: file(record, "eyJmb3JtYXQiOjF9", bundleSig("build-2026-12")),
			want: &signing.OuterEnvelope{
				AdminsChain: []signing.Envelope{wantRecord},
				Payload:     []byte(`{"format":1}`),
				Signatures:  []signing.BundleSignature{{KeyID: "build-2026-12", Signature: sig64}},
			},
		},
		{
			name: "three records, four signatures", rule: ruleBundleSigs,
			in: file(repeat(record, 3), "e30=", bundleSig("a")+","+bundleSig("b")+","+bundleSig("b-2")+","+bundleSig("c")),
			want: &signing.OuterEnvelope{
				AdminsChain: []signing.Envelope{wantRecord, wantRecord, wantRecord},
				Payload:     []byte(`{}`),
				Signatures: []signing.BundleSignature{
					{KeyID: "a", Signature: sig64}, {KeyID: "b", Signature: sig64}, {KeyID: "b-2", Signature: sig64}, {KeyID: "c", Signature: sig64},
				},
			},
		},
		{
			// The file need not be in canonical form.
			name: "laid out for reading", rule: ruleBundleFile,
			in: "{\n  \"signatures\": [" + bundleSig("build-2026-12") + "],\n  \"payload\": \"e30=\",\n  \"admins_chain\": [\n    " + record + "\n  ]\n}",
			want: &signing.OuterEnvelope{
				AdminsChain: []signing.Envelope{wantRecord},
				Payload:     []byte(`{}`),
				Signatures:  []signing.BundleSignature{{KeyID: "build-2026-12", Signature: sig64}},
			},
		},
		{name: "no records", rule: ruleChain, in: file("", "e30=", bundleSig("build-2026-12")), wantErr: "admins_chain: no records, and a bundle has 1 to 1024"},

		{name: "not JSON", rule: ruleBundleFile, in: `bundle`, wantErr: "does not start with {"},
		{name: "an array", rule: ruleBundleFile, in: `[]`, wantErr: "does not start with {"},
		{name: "a space at the start", rule: ruleBundleFile, in: ` ` + file(record, "e30=", bundleSig("a")), wantErr: "does not start with {"},
		{name: "a newline at the end", rule: ruleBundleFile, in: file(record, "e30=", bundleSig("a")) + "\n", wantErr: "1 bytes after the object"},
		{name: "no admins_chain", rule: ruleOuterMember, in: `{"payload":"e30=","signatures":[` + bundleSig("a") + `]}`, wantErr: `missing member "admins_chain"`},
		{name: "no payload", rule: ruleEnvelope, in: `{"admins_chain":[],"signatures":[` + bundleSig("a") + `]}`, wantErr: `missing member "payload"`},
		{name: "no signatures", rule: ruleEnvelope, in: `{"admins_chain":[],"payload":"e30="}`, wantErr: `missing member "signatures"`},
		{name: "unknown member", rule: ruleEnvelope, in: `{"admins_chain":[],"payload":"e30=","signatures":[` + bundleSig("a") + `],"format":1}`, wantErr: `unknown member "format"`},
		{name: "member twice", rule: ruleEnvelope, in: `{"admins_chain":[],"payload":"e30=","payload":"e30=","signatures":[` + bundleSig("a") + `]}`, wantErr: `member "payload" appears twice`},
		{name: "a null", rule: ruleNoNulls, in: `{"admins_chain":null,"payload":"e30=","signatures":[` + bundleSig("a") + `]}`, wantErr: "null, which is not allowed here"},
		{name: "a float", rule: ruleNoFloats, in: `{"admins_chain":[1.5],"payload":"e30=","signatures":[` + bundleSig("a") + `]}`, wantErr: "number with a fraction"},
		{name: "a string that is not ASCII", rule: ruleASCII, in: file("", "e30=", `{"ed25519":"é","key_id":"a"}`), wantErr: "U+00E9, which is not printable ASCII"},

		{name: "admins_chain that is an object", rule: ruleOuterMember, in: `{"admins_chain":{},"payload":"e30=","signatures":[` + bundleSig("a") + `]}`, wantErr: "admins_chain: want an array, and this is an object"},
		{name: "a record that is a string", rule: ruleEnvelope, in: file(`"e30="`, "e30=", bundleSig("a")), wantErr: "admins_chain[0]: an envelope is an object, and this is a string"},
		{name: "a record with a third member", rule: ruleEnvelope, in: file(record+`,{"payload":"e30=","signatures":[],"admins_chain":[]}`, "e30=", bundleSig("a")), wantErr: `admins_chain[1]: unknown member "admins_chain"`},
		{name: "a record with a malformed signature entry", rule: ruleSigEntry, in: file(`{"payload":"e30=","signatures":[{"admin":"cedar"}]}`, "e30=", bundleSig("a")), wantErr: `admins_chain[0]: signatures[0]: missing member "key"; missing member "sshsig"`},
		{name: "a record signed like a bundle", rule: ruleSigEntry, in: file(`{"payload":"e30=","signatures":[`+bundleSig("a")+`]}`, "e30=", bundleSig("a")), wantErr: `admins_chain[0]: signatures[0]: unknown member "ed25519"`},
		{name: "one record", rule: ruleChain, in: file(`{"payload":"e30=","signatures":[]}`, "e30=", bundleSig("a"))},
		{name: "1,024 records", rule: ruleChain, in: file(repeat(`{"payload":"e30=","signatures":[]}`, 1024), "e30=", bundleSig("a"))},
		{name: "1,025 records", rule: ruleChain, in: file(repeat(`{"payload":"e30=","signatures":[]}`, 1025), "e30=", bundleSig("a")), wantErr: "admins_chain: 1025 records is over the limit of 1024"},
		{name: "a record payload at its limit", rule: ruleLimits, in: file(`{"payload":"`+b64(64<<10)+`","signatures":[]}`, "e30=", bundleSig("a"))},
		{name: "a record payload over its limit", rule: ruleLimits, in: file(`{"payload":"`+b64(64<<10+1)+`","signatures":[]}`, "e30=", bundleSig("a")), wantErr: "admins_chain[0]: payload: 65537 bytes is over the limit of 65536"},

		{name: "payload that is an object", rule: rulePayload, in: `{"admins_chain":[` + record + `],"payload":{"format":1},"signatures":[` + bundleSig("a") + `]}`, wantErr: "payload: want a string, and this is an object"},
		{name: "payload without padding", rule: ruleBase64, in: file(record, "e30", bundleSig("a")), wantErr: "payload: not base64"},
		{name: "payload with spare bits set", rule: ruleBase64, in: file(record, "e31=", bundleSig("a")), wantErr: "payload: base64 does not encode back to itself"},
		// Larger than a snapshot may be, and fine for the outer payload,
		// whose only limit is the size of the file.
		{name: "payload of 5 MiB", rule: ruleLimits, in: file(record, b64(5<<20), bundleSig("a"))},

		{name: "signatures that is an object", rule: ruleBundleSigs, in: `{"admins_chain":[` + record + `],"payload":"e30=","signatures":{}}`, wantErr: "signatures: want an array, and this is an object"},
		{name: "no signature entries", rule: ruleBundleSigs, in: file(record, "e30=", ""), wantErr: "signatures: 0 entries, and a bundle has 1 to 4"},
		{name: "five signature entries", rule: ruleBundleSigs, in: file(record, "e30=", bundleSig("a")+","+bundleSig("b")+","+bundleSig("c")+","+bundleSig("d")+","+bundleSig("e")), wantErr: "signatures: 5 entries, and a bundle has 1 to 4"},
		{name: "entries out of order", rule: ruleBundleSigs, in: file(record, "e30=", bundleSig("b")+","+bundleSig("a")), wantErr: "signatures[1]: out of order"},
		{name: "one key_id twice", rule: ruleBundleSigs, in: file(record, "e30=", bundleSig("a")+","+bundleSig("a")), wantErr: "signatures[1]: out of order"},
		{name: "entry that is a string", rule: ruleBundleSigs, in: file(record, "e30=", `"a"`), wantErr: "signatures[0]: a signature entry is an object, and this is a string"},
		{name: "entry with a third member", rule: ruleBundleSigs, in: file(record, "e30=", `{"ed25519":"`+b64(64)+`","key_id":"a","alg":"ed25519"}`), wantErr: `signatures[0]: unknown member "alg"`},
		{name: "entry without ed25519", rule: ruleBundleSigs, in: file(record, "e30=", `{"key_id":"a"}`), wantErr: `signatures[0]: missing member "ed25519"`},
		{name: "entry in the form of an admin signature", rule: ruleBundleSigs, in: file(record, "e30=", sigEntry("cedar", keyA, "U1NI")), wantErr: `signatures[0]: unknown member "admin"`},
		{name: "key_id that is an integer", rule: ruleBundleKeyID, in: file(record, "e30=", `{"ed25519":"`+b64(64)+`","key_id":1}`), wantErr: "signatures[0]: key_id: want a string, and this is an integer"},

		{name: "ed25519 that is an object", rule: ruleEd25519Sig, in: file(record, "e30=", `{"ed25519":{},"key_id":"a"}`), wantErr: "signatures[0]: ed25519: want a string, and this is an object"},

		{name: "key_id of one letter", rule: ruleBundleKeyID, in: file(record, "e30=", bundleSig("b"))},
		{name: "key_id of 32 characters", rule: ruleBundleKeyID, in: file(record, "e30=", bundleSig("b"+strings.Repeat("-", 31)))},
		{name: "key_id that is empty", rule: ruleBundleKeyID, in: file(record, "e30=", bundleSig("")), wantErr: "signatures[0]: key_id: a bundle key id has 1 to 32 characters"},
		{name: "key_id of 33 characters", rule: ruleBundleKeyID, in: file(record, "e30=", bundleSig("b"+strings.Repeat("0", 32))), wantErr: "signatures[0]: key_id: a bundle key id has 1 to 32 characters"},
		{name: "key_id that starts with a digit", rule: ruleBundleKeyID, in: file(record, "e30=", bundleSig("2026-build")), wantErr: "signatures[0]: key_id: a bundle key id is a small letter, then"},
		{name: "key_id that starts with a hyphen", rule: ruleBundleKeyID, in: file(record, "e30=", bundleSig("-build")), wantErr: "signatures[0]: key_id: a bundle key id is a small letter, then"},
		{name: "key_id with a capital", rule: ruleBundleKeyID, in: file(record, "e30=", bundleSig("Build")), wantErr: "signatures[0]: key_id: a bundle key id is a small letter, then"},
		{name: "key_id with an underscore", rule: ruleBundleKeyID, in: file(record, "e30=", bundleSig("build_1")), wantErr: "signatures[0]: key_id: a bundle key id is a small letter, then"},
		{name: "key_id with a space", rule: ruleBundleKeyID, in: file(record, "e30=", bundleSig("build 1")), wantErr: "signatures[0]: key_id: a bundle key id is a small letter, then"},
		{name: "key_id with a dot", rule: ruleBundleKeyID, in: file(record, "e30=", bundleSig("build.1")), wantErr: "signatures[0]: key_id: a bundle key id is a small letter, then"},

		{name: "signature of 63 bytes", rule: ruleEd25519Sig, in: file(record, "e30=", `{"ed25519":"`+b64(63)+`","key_id":"a"}`), wantErr: "signatures[0]: ed25519: 84 characters, and the base64 of 64 bytes has 88"},
		{name: "signature of 65 bytes, which is also 88 characters", rule: ruleEd25519Sig, in: file(record, "e30=", `{"ed25519":"`+b64(65)+`","key_id":"a"}`), wantErr: "signatures[0]: ed25519: the base64 of 65 bytes, not of 64"},
		{name: "signature without padding", rule: ruleEd25519Sig, in: file(record, "e30=", `{"ed25519":"`+strings.TrimRight(b64(64), "=")+`","key_id":"a"}`), wantErr: "signatures[0]: ed25519: 86 characters, and the base64 of 64 bytes has 88"},
		{name: "signature with spare bits set", rule: ruleEd25519Sig, in: file(record, "e30=", `{"ed25519":"`+b64(64)[:85]+`B==","key_id":"a"}`), wantErr: "signatures[0]: ed25519: base64 does not encode back to itself"},
		{name: "signature in hex", rule: ruleEd25519Sig, in: file(record, "e30=", `{"ed25519":"`+strings.Repeat("07", 64)+`","key_id":"a"}`), wantErr: "signatures[0]: ed25519: 128 characters, and the base64 of 64 bytes has 88"},
		{name: "signature that is empty", rule: ruleEd25519Sig, in: file(record, "e30=", `{"ed25519":"","key_id":"a"}`), wantErr: "signatures[0]: ed25519: 0 characters, and the base64 of 64 bytes has 88"},

		// What is parsed before any signature is checked is bounded in
		// count as well as in bytes.
		{name: "200,000 empty arrays in the chain", rule: ruleLimits, in: file(repeat(`[]`, 200_000), "e30=", bundleSig("a")), wantErr: "more than 134160 values"},
		{name: "200,000 members", rule: ruleLimits, in: `{` + func() string {
			var members []string
			for i := 0; i < 200_000; i++ {
				members = append(members, fmt.Sprintf(`"m%06d":0`, i))
			}
			return strings.Join(members, ",")
		}() + `}`, wantErr: "more than 134160 values"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := signing.ParseOuterEnvelope([]byte(tt.in))
			switch {
			case tt.wantErr == "" && err != nil:
				t.Fatalf("failed: %v\nrule: %s", err, tt.rule)
			case tt.wantErr == "":
				if tt.want != nil && !reflect.DeepEqual(got, *tt.want) {
					t.Fatalf("got  %#v\nwant %#v\nrule: %s", got, *tt.want, tt.rule)
				}
			case err == nil:
				t.Fatalf("accepted, want an error with %q\nrule: %s", tt.wantErr, tt.rule)
			case !strings.Contains(err.Error(), tt.wantErr):
				t.Fatalf("failed with %q, want an error with %q\nrule: %s", err, tt.wantErr, tt.rule)
			}
		})
	}
}

func TestParseOuterEnvelopeSize(t *testing.T) {
	// The size is checked before anything is parsed, so what the bytes are
	// does not matter.
	file := make([]byte, signing.MaxBundleFile+1)
	_, err := signing.ParseOuterEnvelope(file)
	if want := "67108865 bytes is over the limit of 67108864"; err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("a file one byte over the limit: %v, want an error with %q\nrule: %s", err, want, ruleStep1)
	}
	_, err = signing.ParseOuterEnvelope(file[:signing.MaxBundleFile])
	if want := "does not start with {"; err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("a file at the limit that is not JSON: %v, want an error with %q", err, want)
	}
	if _, err = signing.ParseOuterEnvelope(nil); err == nil {
		t.Error("an empty file was accepted")
	}
}

func TestOuterEnvelopeEncode(t *testing.T) {
	keyA := fingerprint(1)
	sig := func(id string) signing.BundleSignature {
		return signing.BundleSignature{KeyID: id, Signature: bytes.Repeat([]byte{7}, 64)}
	}
	record := signing.Envelope{
		Payload:    []byte(`{"domain":"bunkhouse-admins-v1"}`),
		Signatures: []signing.AdminSignature{{Admin: "cedar", Key: keyA, SSHSig: []byte("SSHSIG")}},
	}
	good := signing.OuterEnvelope{
		AdminsChain: []signing.Envelope{record, record},
		Payload:     []byte(`{"format":1}`),
		Signatures:  []signing.BundleSignature{sig("build-2026-09"), sig("build-2026-12")},
	}
	file, err := good.Encode()
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	recordText := `{"payload":"eyJkb21haW4iOiJidW5raG91c2UtYWRtaW5zLXYxIn0=","signatures":[{"admin":"cedar","key":"` + keyA + `","sshsig":"U1NIU0lH"}]}`
	sigText := "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBw=="
	want := `{"admins_chain":[` + recordText + `,` + recordText + `],"payload":"eyJmb3JtYXQiOjF9","signatures":[` +
		`{"ed25519":"` + sigText + `","key_id":"build-2026-09"},{"ed25519":"` + sigText + `","key_id":"build-2026-12"}]}`
	if string(file) != want {
		t.Errorf("Encode wrote\n%s\nwant\n%s", file, want)
	}
	if _, err := signing.Decode(file, signing.Rules{MaxBytes: signing.MaxBundleFile, Canonical: true}); err != nil {
		t.Errorf("the file is not in canonical form: %v", err)
	}
	back, err := signing.ParseOuterEnvelope(file)
	if err != nil || !reflect.DeepEqual(back, good) {
		t.Errorf("read back %#v, %v\nwant %#v", back, err, good)
	}

	// Nothing is written that a host would not read.
	manyRecords := signing.OuterEnvelope{Payload: good.Payload, Signatures: good.Signatures}
	for i := 0; i < signing.MaxChainRecords+1; i++ {
		manyRecords.AdminsChain = append(manyRecords.AdminsChain, signing.Envelope{Payload: []byte("{}")})
	}
	for _, tt := range []struct {
		name    string
		rule    string
		in      signing.OuterEnvelope
		wantErr string
	}{
		{"no signatures", ruleBundleSigs, signing.OuterEnvelope{AdminsChain: good.AdminsChain, Payload: good.Payload}, "signatures: 0 entries"},
		{"five signatures", ruleBundleSigs, signing.OuterEnvelope{AdminsChain: good.AdminsChain, Payload: good.Payload, Signatures: []signing.BundleSignature{sig("a"), sig("b"), sig("c"), sig("d"), sig("e")}}, "signatures: 5 entries"},
		{"signatures out of order", ruleBundleSigs, signing.OuterEnvelope{AdminsChain: good.AdminsChain, Payload: good.Payload, Signatures: []signing.BundleSignature{sig("b"), sig("a")}}, "signatures[1]: out of order"},
		{"a key id with a capital", ruleBundleKeyID, signing.OuterEnvelope{AdminsChain: good.AdminsChain, Payload: good.Payload, Signatures: []signing.BundleSignature{sig("Build")}}, "key_id: a bundle key id is"},
		{"a key id that is not UTF-8", ruleBundleKeyID, signing.OuterEnvelope{AdminsChain: good.AdminsChain, Payload: good.Payload, Signatures: []signing.BundleSignature{sig("b\xff")}}, "string is not UTF-8"},
		{"a signature of 32 bytes", ruleEd25519Sig, signing.OuterEnvelope{AdminsChain: good.AdminsChain, Payload: good.Payload, Signatures: []signing.BundleSignature{{KeyID: "a", Signature: make([]byte, 32)}}}, "ed25519: 44 characters"},
		{"a record whose signatures are out of order", ruleAdminSigs, signing.OuterEnvelope{
			AdminsChain: []signing.Envelope{{Payload: []byte("{}"), Signatures: []signing.AdminSignature{{Admin: "cedar", Key: keyA}, {Admin: "alder", Key: fingerprint(2)}}}},
			Payload:     good.Payload, Signatures: good.Signatures,
		}, "admins_chain[0]: signatures[1]: out of order"},
		{"a record payload over its limit", ruleLimits, signing.OuterEnvelope{
			AdminsChain: []signing.Envelope{{Payload: make([]byte, signing.MaxAdminsRecord+1)}},
			Payload:     good.Payload, Signatures: good.Signatures,
		}, "admins_chain[0]: payload: 65537 bytes is over the limit of 65536"},
		{"1,025 records", ruleChain, manyRecords, "admins_chain: 1025 records is over the limit of 1024"},
		{"no records", ruleChain, signing.OuterEnvelope{Payload: good.Payload, Signatures: good.Signatures}, "admins_chain: no records, and a bundle has 1 to 1024"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if file, err := tt.in.Encode(); err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Encode = %d bytes, %v, want an error with %q\nrule: %s", len(file), err, tt.wantErr, tt.rule)
			}
		})
	}
}
