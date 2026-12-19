package load_test

import (
	"os"
	"strings"
	"testing"

	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/signing"
)

const exampleID = "apr-01jf3k9t7q2m8x4v6b0n5c1d2e"

// exampleTicketFile returns the ticket file of C2's worked example, signed
// by the test keys: the vector of internal/signing in its fixed form.
func exampleTicketFile(t testing.TB) []byte {
	t.Helper()
	data, err := os.ReadFile("../../signing/testdata/ticket/example.envelope.json")
	if err != nil {
		t.Fatal(err)
	}
	obj, err := signing.Decode(data, signing.Rules{MaxBytes: signing.MaxBundleFile})
	if err != nil {
		t.Fatal(err)
	}
	e, err := signing.ParseEnvelope(obj, signing.MaxTicket)
	if err != nil {
		t.Fatal(err)
	}
	file, err := signed.WriteTicket(e)
	if err != nil {
		t.Fatal(err)
	}
	return file
}

// C1, "people/admin-keys/": "<username>.pub, in the same format as
// people/keys/<username>.pub, with 1 to 8 keys."
func TestAdminKeys(t *testing.T) {
	const f = "people/admin-keys/sarah.pub"
	m := example(t)
	m.WriteString(f, "# sarah's admin keys\n"+skEdKey+" yubikey 5\n\n"+edKey+"\n")
	p, findings := load.Load(m)
	expect(t, findings)
	if len(p.AdminKeys) != 1 || p.AdminKeys[0].Username != "sarah" || len(p.AdminKeys[0].Keys) != 2 ||
		p.AdminKeys[0].Keys[0].String() != skEdKey || p.AdminKeys[0].Keys[1].Pos.Line != 4 {
		t.Errorf("admin keys %+v", p.AdminKeys)
	}
	if len(p.AdminKeyFiles) != 1 || p.AdminKeyFiles[0] != "sarah" {
		t.Errorf("admin key files %v", p.AdminKeyFiles)
	}

	for _, c := range []struct {
		name, content string
		want          []string
	}{
		{"no key", "# none\n", []string{f + ":0 blocking 15"}},
		{"an empty file", "", []string{f + ":0 blocking 15"}},
		{"a key twice", edKey + "\n" + edKey + " again\n", []string{f + ":2 blocking 1"}},
		{"an RSA key", "ssh-rsa AAAA\n", []string{f + ":1 blocking 1"}},
		{"a key on two lines", "ssh-ed25519\n" + strings.TrimPrefix(edKey, "ssh-ed25519 ") + "\n", []string{f + ":1 blocking 1", f + ":2 blocking 1"}},
		{"a point of small order", smallOrderKey() + "\n", []string{f + ":1 blocking 1"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := example(t)
			m.WriteString(f, c.content)
			p, findings := load.Load(m)
			expect(t, findings, c.want...)
			if len(p.AdminKeys) != 0 || len(p.AdminKeyFiles) != 1 {
				t.Errorf("a file with a finding was kept: %+v", p.AdminKeys)
			}
		})
	}
}

// More than 8 distinct keys is over the limit (C1, Limits: "Keys in
// people/admin-keys/<username>.pub: 1 to 8").
func TestAdminKeysLimit(t *testing.T) {
	const f = "people/admin-keys/sarah.pub"
	var lines strings.Builder
	for i := range 9 {
		lines.WriteString(distinctKey(t, i) + "\n")
	}
	m := example(t)
	m.WriteString(f, lines.String())
	p, findings := load.Load(m)
	expect(t, findings, f+":0 blocking 15")
	if len(p.AdminKeys) != 0 {
		t.Error("a file of nine keys was kept")
	}
}

// distinctKey returns an ssh-ed25519 key line whose 32 bytes are the
// example's host key with its first byte changed by i: a different key for
// each i, none of small order.
func distinctKey(t testing.TB, i int) string {
	t.Helper()
	point, err := decode(strings.TrimPrefix(hostKey, "ed25519:"))
	if err != nil {
		t.Fatal(err)
	}
	point[0] ^= byte(i + 1)
	blob := append([]byte{0, 0, 0, 11}, "ssh-ed25519"...)
	blob = append(blob, 0, 0, 0, 32)
	return "ssh-ed25519 " + encode(append(blob, point...))
}

// C1, check 14: "Every file in approvals/ parses and is in its fixed form. A
// ticket file's name is its approval_id."
func TestTicketFiles(t *testing.T) {
	file := exampleTicketFile(t)
	path := "approvals/" + exampleID + ".json"

	m := example(t)
	m.WriteString(path, string(file))
	p, findings := load.Load(m)
	expect(t, findings)
	if len(p.Tickets) != 1 {
		t.Fatalf("tickets %+v", p.Tickets)
	}
	tf := p.Tickets[0]
	if tf.ID != exampleID || tf.File != path || string(tf.Data) != string(file) || tf.Ticket == nil ||
		tf.Ticket.Account != "sarah-admin" || len(tf.Envelope.Signatures) != 2 {
		t.Errorf("ticket file %+v", tf)
	}

	other := "apr-zzzzzzzzzzzzzzzzzzzzzzzzzz"
	for _, c := range []struct {
		name, path, content string
		parsed, envelope    bool
	}{
		{"named after another id", "approvals/" + other + ".json", string(file), true, true},
		{"not in the fixed form", path, strings.ReplaceAll(string(file), "  ", "\t"), false, false},
		{"not JSON", path, "x\n", false, false},
		{"a snapshot member", path, strings.Replace(string(file), `"ticket"`, `"snapshot"`, 1), false, false},
		{"a uid out of range", path, strings.Replace(string(file), `"uid": 25042`, `"uid": 24999`, 1), false, true},
		{"8 days", path, strings.Replace(string(file), `"expires_at": 1797514200`, `"expires_at": 1798191000`, 1), false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := example(t)
			m.WriteString(c.path, c.content)
			p, findings := load.Load(m)
			expect(t, findings, c.path+":0 blocking 14")
			if len(p.Tickets) != 1 || string(p.Tickets[0].Data) != c.content {
				t.Fatalf("the file was not kept: %+v", p.Tickets)
			}
			tf := p.Tickets[0]
			if (tf.Ticket != nil) != c.parsed || (tf.Envelope.Payload != nil) != c.envelope {
				t.Errorf("ticket %v, envelope %v", tf.Ticket != nil, tf.Envelope.Payload != nil)
			}
		})
	}
}

// C1, "approvals/": "approvals/revoked: one line per revoked ticket, holding
// its approval_id, sorted. The tool writes it".
func TestRevoked(t *testing.T) {
	const f = "approvals/revoked"
	m := example(t)
	m.WriteString(f, exampleID+"\napr-zzzzzzzzzzzzzzzzzzzzzzzzzz\n")
	p, findings := load.Load(m)
	expect(t, findings)
	if len(p.Revoked) != 2 || p.Revoked[0].V != exampleID || p.Revoked[1].Line != 2 {
		t.Errorf("revoked %+v", p.Revoked)
	}

	for _, c := range []struct {
		name, content string
		want          []string
	}{
		{"not sorted", "apr-zzzzzzzzzzzzzzzzzzzzzzzzzz\n" + exampleID + "\n", []string{f + ":2 blocking 10"}},
		{"a duplicate", exampleID + "\n" + exampleID + "\n", []string{f + ":2 blocking 10"}},
		{"a blank line", exampleID + "\n\n", []string{f + ":2 blocking 1"}},
		{"a comment", "# revoked\n" + exampleID + "\n", []string{f + ":1 blocking 1"}},
		{"not an id", "apr-1\n", []string{f + ":1 blocking 1"}},
		{"a trailing space", exampleID + " \n", []string{f + ":1 blocking 1"}},
		{"no final newline", exampleID, []string{f + ":1 blocking 1"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			m := example(t)
			m.WriteString(f, c.content)
			_, findings := load.Load(m)
			expect(t, findings, c.want...)
		})
	}
	// An empty file is no revocation.
	m = example(t)
	m.WriteString(f, "")
	p, findings = load.Load(m)
	expect(t, findings)
	if len(p.Revoked) != 0 {
		t.Error("an empty file revokes something")
	}
}
