package signing_test

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
)

// Each test below is one row of the table under "Admins chain" in C2, or one
// rule that the table names. A failing case is the payload of version 2 of
// the chain that passes, with one thing changed.

// S and I make the values the cases put into a payload.
type (
	S = signing.String
	I = signing.Int
)

// payloads returns the payloads of the three records of the chain that
// passes, and the records as they parse.
func payloads(t testing.TB) (bytes [3][]byte, records [3]*signing.AdminsRecord) {
	t.Helper()
	var prev *signing.AdminsRecord
	for i, build := range []func() *signing.AdminsRecord{
		func() *signing.AdminsRecord { return first(t) },
		func() *signing.AdminsRecord { return second(t, prev) },
		func() *signing.AdminsRecord { return third(t, prev) },
	} {
		payload, err := build().Payload()
		if err != nil {
			t.Fatalf("version %d: %v", i+1, err)
		}
		parsed, err := signing.ParseAdminsRecord(payload)
		if err != nil {
			t.Fatalf("version %d: %v", i+1, err)
		}
		bytes[i], records[i], prev = payload, parsed, parsed
	}
	return bytes, records
}

// A recordCase changes one thing in the tree of version 2.
type recordCase struct {
	name   string
	change func(obj signing.Object) signing.Value
	want   error // nil when the record must still parse
}

func runRecordCases(t *testing.T, cases []recordCase) {
	t.Helper()
	all, _ := payloads(t)
	good := all[1]
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			payload := bytesOf(t, c.change(tree(t, good)))
			if bytes.Equal(payload, good) {
				t.Fatal("the case changes nothing")
			}
			checkParse(t, payload, c.want, nil)
		})
	}
}

// checkParse parses payload and compares the outcome with want, and with why
// when there is one: a second error the failure must wrap, where a rule
// passes a reason on. A nil want means the record must parse.
func checkParse(t *testing.T, payload []byte, want, why error) {
	t.Helper()
	record, err := signing.ParseAdminsRecord(payload)
	if want == nil {
		if err != nil {
			t.Errorf("got %v, want the record to parse", err)
		}
		return
	}
	if !errors.Is(err, want) {
		t.Errorf("got %v, want %v", err, want)
	}
	if why != nil && !errors.Is(err, why) {
		t.Errorf("got %v, which does not wrap %v", err, why)
	}
	if record != nil {
		t.Error("an error and a record")
	}
	if err != nil {
		checkMessage(t, err)
	}
}

// checkMessage fails if an error message could forge a log line or runs on:
// what an attacker chose is quoted and cut short.
func checkMessage(t *testing.T, err error) {
	t.Helper()
	if message := err.Error(); len(message) > 600 || strings.ContainsAny(message, "\n\r\x00\x1b") {
		t.Errorf("the message has %d bytes, or holds a control character: %q", len(message), message)
	}
}

// The record of the example under "Admins chain" in C2 is version 3 of the
// chain that passes. Its payload is canonical, and it parses to what the
// example says.
func TestRecordExample(t *testing.T) {
	all, records := payloads(t)
	payload, r := all[2], records[2]

	for _, member := range []string{
		`{"admins":[{"keys":["sk-ecdsa-sha2-nistp256@openssh.com AAAA`,
		`"name":"priya"},{"keys":["sk-ssh-ed25519@openssh.com AAAA`,
		`"name":"tim"}],"bundle_keys":[{"ed25519":"`,
		`","id":"build-2026-12","not_after":1803859200}],"created_at":1797499800,"domain":"bunkhouse-admins-v1","epoch":1,"org_id":"org-7f3k2m9xq4","prev":"sha256:`,
		`","quorum":{"admins":2,"approval":1,"privileged":1},"ttl":{"login":604800,"privileged":86400},"version":3}`,
	} {
		if !bytes.Contains(payload, []byte(member)) {
			t.Errorf("the payload does not hold %s\n%s", member, payload)
		}
	}
	if _, err := signing.Decode(payload, signing.Rules{MaxBytes: signing.MaxAdminsRecord, Canonical: true}); err != nil {
		t.Errorf("the payload is not canonical: %v", err)
	}

	if r.Hash != signing.HashOf(payload) {
		t.Errorf("Hash is %s, and the hash of the payload is %s", r.Hash, signing.HashOf(payload))
	}
	if r.OrgID != "org-7f3k2m9xq4" || r.Version != 3 || r.Epoch != 1 || r.CreatedAt != 1797499800 {
		t.Errorf("org_id %q, version %d, epoch %d, created_at %d", r.OrgID, r.Version, r.Epoch, r.CreatedAt)
	}
	if r.Prev != records[1].Hash {
		t.Errorf("prev is %s, and the hash of version 2 is %s", r.Prev, records[1].Hash)
	}
	if r.Quorum != (signing.Quorum{Admins: 2, Privileged: 1, Approval: 1}) {
		t.Errorf("quorum %+v", r.Quorum)
	}
	if r.TTL != (signing.TTL{Login: 604800, Privileged: 86400}) {
		t.Errorf("ttl %+v", r.TTL)
	}
	if len(r.Admins) != 2 || r.Admins[0].Name != "priya" || r.Admins[1].Name != "tim" {
		t.Fatalf("admins %+v", r.Admins)
	}
	if keys := r.Admins[0].Keys; len(keys) != 1 || keys[0].Type() != sshsig.KeyTypeECDSASK {
		t.Errorf("priya's keys: %v", keys)
	}
	if keys := r.Admins[1].Keys; len(keys) != 2 || keys[0].Type() != sshsig.KeyTypeEd25519SK || keys[1].Type() != sshsig.KeyTypeEd25519SK {
		t.Errorf("tim's keys: %v", keys)
	}
	if len(r.BundleKeys) != 1 || r.BundleKeys[0].ID != "build-2026-12" || r.BundleKeys[0].NotAfter != 1803859200 || len(r.BundleKeys[0].Key) != 32 {
		t.Errorf("bundle_keys %+v", r.BundleKeys)
	}

	// Version 1 has no prev.
	if records[0].Prev != (signing.Hash{}) || bytes.Contains(all[0], []byte(`"prev"`)) {
		t.Errorf("version 1 has a prev: %s", all[0])
	}
}

// Value rules: "An object has exactly the members its table lists. An unknown
// member, a missing required member and a member that appears twice are all
// errors."
func TestRecordMembers(t *testing.T) {
	cases := []recordCase{
		{"an unknown member", func(o signing.Object) signing.Value { return set(o, S("x"), "comment") }, signing.ErrMembers},
		{"an unknown member of quorum", func(o signing.Object) signing.Value { return set(o, I(1), "quorum", "bundle") }, signing.ErrMembers},
		{"quorum without approval", func(o signing.Object) signing.Value { return drop(o, "quorum", "approval") }, signing.ErrMembers},
		{"an unknown member of ttl", func(o signing.Object) signing.Value { return set(o, I(300), "ttl", "sudo") }, signing.ErrMembers},
		{"ttl without login", func(o signing.Object) signing.Value { return drop(o, "ttl", "login") }, signing.ErrMembers},
		{"an unknown member of an admin", func(o signing.Object) signing.Value { return set(o, I(10042), "admins", 0, "uid") }, signing.ErrMembers},
		{"an admin without keys", func(o signing.Object) signing.Value { return drop(o, "admins", 1, "keys") }, signing.ErrMembers},
		{"an admin without a name", func(o signing.Object) signing.Value { return drop(o, "admins", 1, "name") }, signing.ErrMembers},
		{"an unknown member of a bundle key", func(o signing.Object) signing.Value { return set(o, I(0), "bundle_keys", 0, "not_before") }, signing.ErrMembers},
		{"a bundle key without not_after", func(o signing.Object) signing.Value { return drop(o, "bundle_keys", 0, "not_after") }, signing.ErrMembers},
		{"a bundle key without ed25519", func(o signing.Object) signing.Value { return drop(o, "bundle_keys", 1, "ed25519") }, signing.ErrMembers},
		{"a bundle key without id", func(o signing.Object) signing.Value { return drop(o, "bundle_keys", 1, "id") }, signing.ErrMembers},
	}
	for _, name := range []string{"domain", "org_id", "version", "epoch", "created_at", "quorum", "ttl", "admins", "bundle_keys"} {
		cases = append(cases, recordCase{"without " + name, func(o signing.Object) signing.Value { return drop(o, name) }, signing.ErrMembers})
	}
	runRecordCases(t, cases)

	// A member twice is refused by the decoder, before the table is read.
	all, _ := payloads(t)
	twice := bytes.Replace(all[1], []byte(`"epoch":1,`), []byte(`"epoch":1,"epoch":1,`), 1)
	if bytes.Equal(twice, all[1]) {
		t.Fatal("the case changes nothing")
	}
	checkParse(t, twice, signing.ErrPayload, nil)
}

// Each row gives its member a kind: a string, an integer, an array or an
// object.
func TestRecordValueKinds(t *testing.T) {
	var cases []recordCase
	for _, c := range []struct {
		to   signing.Value
		path []any
	}{
		{I(1), []any{"domain"}},
		{I(7), []any{"org_id"}},
		{S("2"), []any{"version"}},
		{I(0), []any{"prev"}},
		{S("1"), []any{"epoch"}},
		{S("2026-12-01T10:00:00Z"), []any{"created_at"}},
		{I(2), []any{"quorum"}},
		{signing.Array{I(2), I(1), I(1)}, []any{"quorum"}},
		{S("2"), []any{"quorum", "admins"}},
		{signing.Bool(true), []any{"quorum", "privileged"}},
		{S("1"), []any{"quorum", "approval"}},
		{S("7d"), []any{"ttl"}},
		{S("7d"), []any{"ttl", "login"}},
		{S("24h"), []any{"ttl", "privileged"}},
		{signing.Object{}, []any{"admins"}},
		{S("tim"), []any{"admins", 1}},
		{I(1), []any{"admins", 1, "name"}},
		{S("sk-ssh-ed25519@openssh.com AAAA"), []any{"admins", 1, "keys"}},
		{I(1), []any{"admins", 1, "keys", 0}},
		{signing.Object{}, []any{"admins", 1, "keys", 1}},
		{signing.Object{}, []any{"bundle_keys"}},
		{S("build-2026-12"), []any{"bundle_keys", 1}},
		{I(2026), []any{"bundle_keys", 1, "id"}},
		{I(0), []any{"bundle_keys", 1, "ed25519"}},
		{S("2027-03-01T00:00:00Z"), []any{"bundle_keys", 1, "not_after"}},
	} {
		name := fmt.Sprintf("%v as %T", c.path, c.to)
		cases = append(cases, recordCase{name, func(o signing.Object) signing.Value { return set(o, c.to, c.path...) }, signing.ErrValueKind})
	}
	runRecordCases(t, cases)
}

// domain: "bunkhouse-admins-v1".
func TestRecordDomain(t *testing.T) {
	var cases []recordCase
	for _, domain := range []string{"bunkhouse-admins-v2", "bunkhouse-approval-v1", "bunkhouse-privileged-v1", "bunkhouse-bundle-v1", "BUNKHOUSE-ADMINS-V1", "bunkhouse-admins-v1 ", ""} {
		cases = append(cases, recordCase{fmt.Sprintf("%q", domain), func(o signing.Object) signing.Value { return set(o, S(domain), "domain") }, signing.ErrDomain})
	}
	runRecordCases(t, cases)
}

// org_id: "org id", which "matches ^org-[a-z0-9]{10}$".
func TestRecordOrgID(t *testing.T) {
	var cases []recordCase
	for id, want := range map[string]error{
		"org-0000000000":             nil,
		"org-zzzzzzzzzz":             nil,
		"org-7f3k2m9xq":              signing.ErrOrgID, // nine characters
		"org-7f3k2m9xq44":            signing.ErrOrgID, // eleven
		"org-7F3K2M9XQ4":             signing.ErrOrgID,
		"org_7f3k2m9xq4":             signing.ErrOrgID,
		"ORG-7f3k2m9xq4":             signing.ErrOrgID,
		"org-7f3k2m9xq-":             signing.ErrOrgID,
		"org-7f3k2m9x q":             signing.ErrOrgID,
		"7f3k2m9xq4":                 signing.ErrOrgID,
		"":                           signing.ErrOrgID,
		strings.Repeat("org-", 5000): signing.ErrOrgID,
	} {
		name := id
		if len(name) > 20 {
			name = "20,000 characters"
		}
		cases = append(cases, recordCase{fmt.Sprintf("%q", name), func(o signing.Object) signing.Value { return set(o, S(id), "org_id") }, want})
	}
	runRecordCases(t, cases)
}

// version: "integer, 1 for the first record". prev: "hash of the previous
// record. Absent in version 1, required otherwise."
func TestRecordVersionAndPrev(t *testing.T) {
	const hash = "sha256:5d0c0f3e8a41152c8789140a1960f46a8d13bbc8b2c66881b19cea9b17687fd8"
	runRecordCases(t, []recordCase{
		{"version 0", func(o signing.Object) signing.Value { return set(o, I(0), "version") }, signing.ErrVersion},
		{"version 0 without prev", func(o signing.Object) signing.Value { return drop(set(o, I(0), "version"), "prev") }, signing.ErrVersion},
		{"version 1 with a prev", func(o signing.Object) signing.Value { return set(o, I(1), "version") }, signing.ErrPrev},
		{"version 1 without prev", func(o signing.Object) signing.Value { return drop(set(o, I(1), "version"), "prev") }, nil},
		{"version 2 without prev", func(o signing.Object) signing.Value { return drop(o, "prev") }, signing.ErrPrev},
		{"the highest version", func(o signing.Object) signing.Value { return set(o, I(signing.MaxInt), "version") }, nil},
		{"another hash as prev", func(o signing.Object) signing.Value { return set(o, S(hash), "prev") }, nil},
		{"prev in capitals", func(o signing.Object) signing.Value { return set(o, S(strings.ToUpper(hash)), "prev") }, signing.ErrPrev},
		{"prev with capital hex digits", func(o signing.Object) signing.Value {
			return set(o, S("sha256:"+strings.ToUpper(hash[7:])), "prev")
		}, signing.ErrPrev},
		{"prev without sha256:", func(o signing.Object) signing.Value { return set(o, S(hash[7:]), "prev") }, signing.ErrPrev},
		{"prev of 63 digits", func(o signing.Object) signing.Value { return set(o, S(hash[:len(hash)-1]), "prev") }, signing.ErrPrev},
		{"prev of 65 digits", func(o signing.Object) signing.Value { return set(o, S(hash+"0"), "prev") }, signing.ErrPrev},
		{"an empty prev", func(o signing.Object) signing.Value { return set(o, S(""), "prev") }, signing.ErrPrev},
	})
}

// epoch: "integer, at least 1".
func TestRecordEpoch(t *testing.T) {
	runRecordCases(t, []recordCase{
		{"epoch 0", func(o signing.Object) signing.Value { return set(o, I(0), "epoch") }, signing.ErrEpoch},
		{"epoch 2", func(o signing.Object) signing.Value { return set(o, I(2), "epoch") }, nil},
		{"the highest epoch", func(o signing.Object) signing.Value { return set(o, I(signing.MaxInt), "epoch") }, nil},
	})
}

// created_at: "Unix seconds". bundle_keys[].not_after: "Unix seconds, at most
// created_at + 7776000 (90 days)".
func TestRecordCreatedAtAndNotAfter(t *testing.T) {
	runRecordCases(t, []recordCase{
		{"not_after exactly 90 days after created_at", func(o signing.Object) signing.Value {
			return set(o, I(created2+7776000), "bundle_keys", 1, "not_after")
		}, nil},
		{"not_after one second more than 90 days after created_at", func(o signing.Object) signing.Value {
			return set(o, I(created2+7776001), "bundle_keys", 1, "not_after")
		}, signing.ErrNotAfter},
		{"the first key's not_after too late", func(o signing.Object) signing.Value {
			return set(o, I(created2+7776001), "bundle_keys", 0, "not_after")
		}, signing.ErrNotAfter},
		{"the highest not_after", func(o signing.Object) signing.Value {
			return set(o, I(signing.MaxInt), "bundle_keys", 1, "not_after")
		}, signing.ErrNotAfter},
		{"created_at a second earlier, which leaves one not_after too late", func(o signing.Object) signing.Value {
			return set(o, I(expiry12-7776000-1), "created_at")
		}, signing.ErrNotAfter},
		{"created_at 0", func(o signing.Object) signing.Value { return set(o, I(0), "created_at") }, signing.ErrNotAfter},
		// An expired key may stay listed: the table has no lower bound.
		{"a not_after before created_at", func(o signing.Object) signing.Value {
			return set(o, I(created2-1), "bundle_keys", 0, "not_after")
		}, nil},
		{"a not_after of 0", func(o signing.Object) signing.Value { return set(o, I(0), "bundle_keys", 0, "not_after") }, nil},
		{"the highest created_at", func(o signing.Object) signing.Value { return set(o, I(signing.MaxInt), "created_at") }, nil},
	})
}

// quorum: "admins, privileged, approval: each an integer from 1 to the number
// of admins". Version 2 has two admins.
func TestRecordQuorum(t *testing.T) {
	var cases []recordCase
	for _, which := range []string{"admins", "privileged", "approval"} {
		for n, want := range map[int64]error{0: signing.ErrQuorumRange, 1: nil, 2: nil, 3: signing.ErrQuorumRange, signing.MaxInt: signing.ErrQuorumRange} {
			if which == "admins" && n == 2 || which != "admins" && n == 1 {
				continue // the record as it is
			}
			cases = append(cases, recordCase{fmt.Sprintf("%s %d", which, n), func(o signing.Object) signing.Value { return set(o, I(n), "quorum", which) }, want})
		}
	}
	// The range follows the number of admins.
	cases = append(cases, recordCase{"quorum.admins 2 with one admin left", func(o signing.Object) signing.Value { return drop(o, "admins", 0) }, signing.ErrQuorumRange})
	runRecordCases(t, cases)
}

// ttl: "login, privileged in seconds: 300 ≤ privileged ≤ login ≤ 2592000".
func TestRecordTTL(t *testing.T) {
	ttl := func(login, privileged int64) func(signing.Object) signing.Value {
		return func(o signing.Object) signing.Value {
			return set(set(o, I(login), "ttl", "login"), I(privileged), "ttl", "privileged")
		}
	}
	runRecordCases(t, []recordCase{
		{"privileged 299", ttl(604800, 299), signing.ErrTTL},
		{"privileged 300", ttl(604800, 300), nil},
		{"privileged 0", ttl(604800, 0), signing.ErrTTL},
		{"both 300", ttl(300, 300), nil},
		{"both 299", ttl(299, 299), signing.ErrTTL},
		{"privileged equal to login", ttl(86400, 86400), nil},
		{"privileged one more than login", ttl(86400, 86401), signing.ErrTTL},
		{"login 2592000", ttl(2592000, 86400), nil},
		{"login 2592001", ttl(2592001, 86400), signing.ErrTTL},
		{"both 2592000", ttl(2592000, 2592000), nil},
		{"both 2592001", ttl(2592001, 2592001), signing.ErrTTL},
		{"the highest login", ttl(signing.MaxInt, 300), signing.ErrTTL},
	})
}

// adminEntry returns an entry of admins as a payload holds it.
func adminEntry(a signing.Admin) signing.Object {
	keys := make(signing.Array, 0, len(a.Keys))
	for _, key := range a.Keys {
		keys = append(keys, S(key.String()))
	}
	return signing.Object{{Name: "keys", Value: keys}, {Name: "name", Value: S(a.Name)}}
}

// manyAdmins returns n admins as a payload holds them, each with a key of its
// own, sorted by name.
func manyAdmins(t testing.TB, n int) signing.Array {
	t.Helper()
	admins := make(signing.Array, 0, n)
	for i := 0; i < n; i++ {
		admins = append(admins, adminEntry(newPerson(t, fmt.Sprintf("admin%02d", i), sshsig.KeyTypeEd25519SK).Entry()))
	}
	return admins
}

// admins: "1 to 32 entries, sorted by name".
func TestRecordAdmins(t *testing.T) {
	runRecordCases(t, []recordCase{
		{"no admins", func(o signing.Object) signing.Value { return set(o, signing.Array{}, "admins") }, signing.ErrAdminsCount},
		{"32 admins", func(o signing.Object) signing.Value { return set(o, manyAdmins(t, 32), "admins") }, nil},
		{"33 admins", func(o signing.Object) signing.Value { return set(o, manyAdmins(t, 33), "admins") }, signing.ErrAdminsCount},
		{"tim before priya", func(o signing.Object) signing.Value {
			return set(o, signing.Array{get(o, "admins", 1), get(o, "admins", 0)}, "admins")
		}, signing.ErrAdminsOrder},
		// Value rules: two entries with one name "break this rule whichever
		// comes first, and no parser gets to choose between them".
		{"two admins named tim", func(o signing.Object) signing.Value { return set(o, S("tim"), "admins", 0, "name") }, signing.ErrAdminsOrder},
		{"two admins named priya", func(o signing.Object) signing.Value { return set(o, S("priya"), "admins", 1, "name") }, signing.ErrAdminsOrder},
		// Strings are compared by their bytes: a digit sorts before a letter.
		{"t0m and then tim", func(o signing.Object) signing.Value { return set(o, S("t0m"), "admins", 0, "name") }, nil},
		{"tim and then t0m", func(o signing.Object) signing.Value {
			return set(set(o, S("tim"), "admins", 0, "name"), S("t0m"), "admins", 1, "name")
		}, signing.ErrAdminsOrder},
		{"ti and then tim", func(o signing.Object) signing.Value { return set(o, S("ti"), "admins", 0, "name") }, nil},
		{"tim-x and then tim", func(o signing.Object) signing.Value { return set(o, S("tim-x"), "admins", 0, "name") }, signing.ErrAdminsOrder},
	})
}

// admins[].name: "follows the username pattern. It is a label (C1)."
func TestRecordAdminName(t *testing.T) {
	var cases []recordCase
	for name, want := range map[string]error{
		strings.Repeat("u", 26): nil,
		"u_1-x":                 nil,
		strings.Repeat("u", 27): signing.ErrAdminName,
		"Tim":                   signing.ErrAdminName,
		"tim smith":             signing.ErrAdminName,
		"tim.smith":             signing.ErrAdminName,
		"7tom":                  signing.ErrAdminName,
		"_tim":                  signing.ErrAdminName,
		"":                      signing.ErrAdminName,
		// C1 refuses the -admin ending in usernames and managed groups
		// "and nowhere else", and an admin's name is a label. The admin of
		// a signature entry takes it too.
		"tim-admin": nil,
	} {
		cases = append(cases, recordCase{fmt.Sprintf("%q", name), func(o signing.Object) signing.Value { return set(o, S(name), "admins", 1, "name") }, want})
	}
	runRecordCases(t, cases)
}

// sshString returns b as the SSH wire format holds a string: its length, then
// its bytes.
func sshString(b []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
}

// admins[].keys: "1 to 4 SSH keys of the two sk- types, sorted. No key appears
// twice in the record." And Encodings: "SSH key: in a payload, the key type,
// one space, and the base64 of the key's binary form. No comment and no
// options ... For admins' signing keys, only the two sk- types."
func TestRecordAdminKeys(t *testing.T) {
	tomKeys := tim(t).Entry().Keys
	priyaKey := priya(t).Entry().Keys[0]
	five := newPerson(t, "five", sshsig.KeyTypeEd25519SK, sshsig.KeyTypeEd25519SK, sshsig.KeyTypeECDSASK, sshsig.KeyTypeEd25519SK, sshsig.KeyTypeECDSASK).Entry()
	keysOf := func(a signing.Admin, n int) signing.Array {
		return adminEntry(signing.Admin{Keys: a.Keys[:n]})[0].Value.(signing.Array)
	}
	tomKey := tomKeys[0].String()
	keyType, encoded, _ := strings.Cut(tomKey, " ")
	blob, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(encoded, "=") {
		t.Fatal("this test needs a key whose base64 ends in padding")
	}
	_, priyaEncoded, _ := strings.Cut(priyaKey.String(), " ")
	// An RSA key, which may neither log in nor sign policy.
	rsa := "ssh-rsa " + base64.StdEncoding.EncodeToString(append(sshString([]byte("ssh-rsa")), sshString([]byte{1, 0, 1})...))

	twice := func(b []byte) string { return base64.StdEncoding.EncodeToString(append(append([]byte{}, b...), b...)) }
	runRecordCases(t, []recordCase{
		{"no keys", func(o signing.Object) signing.Value { return set(o, signing.Array{}, "admins", 1, "keys") }, signing.ErrAdminKeysCount},
		{"four keys", func(o signing.Object) signing.Value { return set(o, keysOf(five, 4), "admins", 1, "keys") }, nil},
		{"five keys", func(o signing.Object) signing.Value { return set(o, keysOf(five, 5), "admins", 1, "keys") }, signing.ErrAdminKeysCount},
		{"tim's keys the other way round", func(o signing.Object) signing.Value {
			return set(o, signing.Array{get(o, "admins", 1, "keys", 1), get(o, "admins", 1, "keys", 0)}, "admins", 1, "keys")
		}, signing.ErrAdminKeysOrder},
		{"one key twice under one admin", func(o signing.Object) signing.Value {
			return set(o, get(o, "admins", 1, "keys", 0), "admins", 1, "keys", 1)
		}, signing.ErrAdminKeysOrder},
		// Admin signatures: "A key may appear only once in an admins
		// record, so one key cannot count for two admins."
		{"one key under two admins", func(o signing.Object) signing.Value {
			return set(o, get(o, "admins", 1, "keys", 0), "admins", 0, "keys", 1)
		}, signing.ErrAdminKeyTwice},
		{"an ECDSA key in tim's place", func(o signing.Object) signing.Value {
			return set(o, signing.Array{S(five.Keys[0].String())}, "admins", 1, "keys")
		}, nil},
	})

	// Test vectors: "an SSH key of each allowed type in its one accepted
	// form, and rejected forms: a comment, two spaces, unpadded base64, a
	// trailing key, a type that does not match". Each is put in the place of
	// tim's first key, and the error also says why the key was refused.
	all, _ := payloads(t)
	for _, c := range []struct {
		name, key string
		why       error
	}{
		{"a comment", tomKey + " yubikey-1", sshsig.ErrKeyForm},
		{"two spaces", keyType + "  " + encoded, sshsig.ErrKeyForm},
		{"a space in front", " " + tomKey, sshsig.ErrKeyType},
		{"unpadded base64", strings.TrimRight(tomKey, "="), sshsig.ErrKeyForm},
		{"a trailing key", keyType + " " + twice(blob), sshsig.ErrKeyMalformed},
		{"a trailing byte", keyType + " " + base64.StdEncoding.EncodeToString(append(append([]byte{}, blob...), 0)), sshsig.ErrKeyMalformed},
		{"a type that does not match", keyType + " " + priyaEncoded, sshsig.ErrKeyMalformed},
		{"a key cut short", keyType + " " + base64.StdEncoding.EncodeToString(blob[:len(blob)-3]), sshsig.ErrKeyMalformed},
		{"the type alone", keyType, sshsig.ErrKeyForm},
		{"the base64 alone", encoded, sshsig.ErrKeyForm},
		{"an empty string", "", sshsig.ErrKeyForm},
		{"an option in front", "no-touch-required " + tomKey, sshsig.ErrKeyType},
		// "Allowed types for login keys: ... The same four for admins'
		// signing keys".
		{"an ssh-rsa key", rsa, sshsig.ErrKeyType},
		{"the type in capitals", strings.ToUpper(keyType) + " " + encoded, sshsig.ErrKeyType},
	} {
		t.Run(c.name, func(t *testing.T) {
			checkParse(t, bytesOf(t, set(tree(t, all[1]), S(c.key), "admins", 1, "keys", 0)), signing.ErrAdminKey, c.why)
		})
	}

	// Encodings: "a key string with a newline and a second key after it
	// fails to parse and rejects the payload". Canonical bytes cannot hold a
	// newline in a string, so this one is written by hand.
	twoKeys := bytes.Replace(all[1], []byte(tomKey), []byte(tomKey+`\n`+tomKeys[1].String()), 1)
	if bytes.Equal(twoKeys, all[1]) {
		t.Fatal("the case changes nothing")
	}
	checkParse(t, twoKeys, signing.ErrPayload, nil)
}

// manyBundleKeys returns n bundle keys as a payload holds them, sorted by id.
func manyBundleKeys(n int) signing.Array {
	keys := make(signing.Array, 0, n)
	for i := 0; i < n; i++ {
		keys = append(keys, bundleKeyEntry(bundleKey(fmt.Sprintf("build-%02d", i), expiry09)))
	}
	return keys
}

func bundleKeyEntry(k signing.BundleKey) signing.Object {
	return signing.Object{
		{Name: "ed25519", Value: S(base64.StdEncoding.EncodeToString(k.Key))},
		{Name: "id", Value: S(k.ID)},
		{Name: "not_after", Value: I(k.NotAfter)},
	}
}

// bundle_keys: "1 to 8 entries, sorted by id. No ed25519 value appears
// twice."
func TestRecordBundleKeys(t *testing.T) {
	runRecordCases(t, []recordCase{
		{"no bundle keys", func(o signing.Object) signing.Value { return set(o, signing.Array{}, "bundle_keys") }, signing.ErrBundleKeysCount},
		{"one bundle key", func(o signing.Object) signing.Value { return drop(o, "bundle_keys", 0) }, nil},
		{"eight bundle keys", func(o signing.Object) signing.Value { return set(o, manyBundleKeys(8), "bundle_keys") }, nil},
		{"nine bundle keys", func(o signing.Object) signing.Value { return set(o, manyBundleKeys(9), "bundle_keys") }, signing.ErrBundleKeysCount},
		{"build-2026-12 before build-2026-09", func(o signing.Object) signing.Value {
			return set(o, signing.Array{get(o, "bundle_keys", 1), get(o, "bundle_keys", 0)}, "bundle_keys")
		}, signing.ErrBundleKeysOrder},
		{"one id twice", func(o signing.Object) signing.Value {
			return set(o, S("build-2026-09"), "bundle_keys", 1, "id")
		}, signing.ErrBundleKeysOrder},
		{"one ed25519 value under two ids", func(o signing.Object) signing.Value {
			return set(o, get(o, "bundle_keys", 0, "ed25519"), "bundle_keys", 1, "ed25519")
		}, signing.ErrBundleKeyTwice},
		{"one key listed twice, whole", func(o signing.Object) signing.Value {
			return set(o, get(o, "bundle_keys", 0), "bundle_keys", 1)
		}, signing.ErrBundleKeysOrder},
	})
}

// bundle_keys[].id: "bundle key id", which "matches ^[a-z][a-z0-9-]{0,31}$".
func TestRecordBundleKeyID(t *testing.T) {
	var cases []recordCase
	for id, want := range map[string]error{
		"z":                     nil,
		strings.Repeat("z", 32): nil,
		"z-9":                   nil,
		strings.Repeat("z", 33): signing.ErrBundleKeyID,
		"Build-2026-12":         signing.ErrBundleKeyID,
		"build_2026_12":         signing.ErrBundleKeyID,
		"2026-12":               signing.ErrBundleKeyID,
		"-build":                signing.ErrBundleKeyID,
		"build 2026":            signing.ErrBundleKeyID,
		"":                      signing.ErrBundleKeyID,
	} {
		cases = append(cases, recordCase{fmt.Sprintf("%q", id), func(o signing.Object) signing.Value { return set(o, S(id), "bundle_keys", 1, "id") }, want})
	}
	runRecordCases(t, cases)
}

// bundle_keys[].ed25519: "Ed25519 key", which "is the base64 of 32 bytes (44
// characters)".
func TestRecordBundleKeyEd25519(t *testing.T) {
	b64 := func(n int) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x5a}, n)) }
	var cases []recordCase
	for name, c := range map[string]struct {
		value string
		want  error
	}{
		"another key":           {b64(32), nil},
		"31 bytes":              {b64(31), signing.ErrBundleKeyValue},
		"33 bytes":              {b64(33), signing.ErrBundleKeyValue},
		"64 bytes":              {b64(64), signing.ErrBundleKeyValue},
		"unpadded":              {strings.TrimRight(b64(32), "="), signing.ErrBundleKeyValue},
		"the URL alphabet":      {strings.Repeat("_", 43) + "=", signing.ErrBundleKeyValue},
		"spare bits that are 1": {b64(32)[:42] + "p=", signing.ErrBundleKeyValue},
		"hex":                   {strings.Repeat("5a", 32), signing.ErrBundleKeyValue},
		"with the host key tag": {"ed25519:" + b64(32), signing.ErrBundleKeyValue},
		"empty":                 {"", signing.ErrBundleKeyValue},
	} {
		cases = append(cases, recordCase{name, func(o signing.Object) signing.Value { return set(o, S(c.value), "bundle_keys", 1, "ed25519") }, c.want})
	}
	runRecordCases(t, cases)
}

// Encodings: "An Ed25519 key is never a point of small order ... Example: an
// admins record lists 32 zero bytes as a bundle key. Without this rule that
// would be a bundle key that everyone holds. With it the record is rejected."
// Every one of the fourteen byte forms is refused, by ParseEd25519Key.
func TestRecordBundleKeyOfSmallOrder(t *testing.T) {
	all, _ := payloads(t)
	for _, key := range smallOrderKeys(t) {
		checkParse(t, bytesOf(t, set(tree(t, all[1]), S(base64.StdEncoding.EncodeToString(key)), "bundle_keys", 1, "ed25519")), signing.ErrBundleKeyValue, nil)
	}
}

// Encodings: "The same holds for the Ed25519 key inside an SSH key of type
// ssh-ed25519 or sk-ssh-ed25519@openssh.com." A signing key of either type
// whose point is of small order, in any of the fourteen byte forms, rejects
// the record.
func TestRecordAdminKeyOfSmallOrder(t *testing.T) {
	all, _ := payloads(t)
	for _, point := range smallOrderKeys(t) {
		for _, keyType := range []string{sshsig.KeyTypeEd25519SK, sshsig.KeyTypeEd25519} {
			wire := append(sshString([]byte(keyType)), sshString(point)...)
			if keyType == sshsig.KeyTypeEd25519SK {
				wire = append(wire, sshString([]byte("ssh:"))...)
			}
			key := keyType + " " + base64.StdEncoding.EncodeToString(wire)
			if _, err := sshsig.ParsePublicKey(key); err != nil {
				t.Fatalf("the key does not parse, so this tests nothing: %v", err)
			}
			// Priya's only key, so that the order of keys is no matter.
			checkParse(t, bytesOf(t, set(tree(t, all[1]), signing.Array{S(key)}, "admins", 0, "keys")), signing.ErrAdminKey, signing.ErrAdminKeySmallOrder)
		}
	}
}

// Value rules and Limits, as they bear on a record: "One admins record
// payload: 64 KiB", no null, no float, printable ASCII, nothing before or
// after the object. And: "It does not check that a payload is in canonical
// form; it checks the signature over the bytes it was given."
func TestRecordPayloadRules(t *testing.T) {
	all, records := payloads(t)
	good := all[1]

	// The same record laid out for reading, and with a member moved.
	var indented bytes.Buffer
	if err := json.Indent(&indented, good, "", "  "); err != nil {
		t.Fatal(err)
	}
	const last = `,"version":2}`
	if !bytes.HasSuffix(good, []byte(last)) {
		t.Fatalf("the payload does not end in %s", last)
	}
	moved := append([]byte(`{"version":2,`), good[1:len(good)-len(last)]...)
	moved = append(moved, '}')
	for name, payload := range map[string][]byte{"laid out for reading": indented.Bytes(), "with version first": moved} {
		r, err := signing.ParseAdminsRecord(payload)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if r.Hash != signing.HashOf(payload) || r.Hash == records[1].Hash {
			t.Errorf("%s: Hash is %s, and it is the hash of the bytes as given, %s", name, r.Hash, signing.HashOf(payload))
		}
		r.Hash = records[1].Hash
		if describe(r) != describe(records[1]) {
			t.Errorf("%s: parsed as\n%s\nwant\n%s", name, describe(r), describe(records[1]))
		}
	}

	// padded returns the record with spaces before its last byte, n bytes
	// in all.
	padded := func(n int) []byte {
		p := append([]byte{}, good[:len(good)-1]...)
		p = append(p, bytes.Repeat([]byte{' '}, n-len(good))...)
		return append(p, '}')
	}
	checkParse(t, padded(signing.MaxAdminsRecord), nil, nil)
	checkParse(t, padded(signing.MaxAdminsRecord+1), signing.ErrPayload, nil)

	for name, payload := range map[string][]byte{
		"nothing":                  nil,
		"an empty object":          []byte(`{}`),
		"an array":                 []byte(`[]`),
		"a byte before the object": append([]byte(" "), good...),
		"a byte after the object":  append(append([]byte{}, good...), '\n'),
		"a byte order mark":        append([]byte("\xef\xbb\xbf"), good...),
		"a float":                  bytes.Replace(good, []byte(`"epoch":1,`), []byte(`"epoch":1.0,`), 1),
		"an exponent":              bytes.Replace(good, []byte(`"epoch":1,`), []byte(`"epoch":1e0,`), 1),
		"a leading zero":           bytes.Replace(good, []byte(`"epoch":1,`), []byte(`"epoch":01,`), 1),
		"a sign":                   bytes.Replace(good, []byte(`"epoch":1,`), []byte(`"epoch":-1,`), 1),
		"an integer over 2^53 - 1": bytes.Replace(good, []byte(`"epoch":1,`), []byte(`"epoch":9007199254740992,`), 1),
		"a null":                   bytes.Replace(good, []byte(`"epoch":1,`), []byte(`"epoch":null,`), 1),
		"a name outside ASCII":     bytes.Replace(good, []byte(`"name":"priya"`), []byte(`"name":"prïya"`), 1),
		"cut short":                good[:len(good)-1],
	} {
		t.Run(name, func(t *testing.T) {
			if bytes.Equal(payload, good) {
				t.Fatal("the case changes nothing")
			}
			want := signing.ErrPayload
			if name == "an empty object" {
				want = signing.ErrMembers
			}
			checkParse(t, payload, want, nil)
		})
	}
}

// Payload writes the canonical bytes of a record, which parse back to the
// same record, and refuses a record that breaks its table.
func TestRecordPayload(t *testing.T) {
	all, records := payloads(t)
	for i, r := range records {
		again, err := r.Payload()
		if err != nil {
			t.Fatalf("version %d: %v", i+1, err)
		}
		if !bytes.Equal(again, all[i]) {
			t.Errorf("version %d: written again it is\n%s\nwant\n%s", i+1, again, all[i])
		}
		// Payload does not read Hash.
		other := *r
		other.Hash = signing.Hash{1}
		if again, err := other.Payload(); err != nil || !bytes.Equal(again, all[i]) {
			t.Errorf("version %d with another Hash: %v", i+1, err)
		}
	}

	for name, c := range map[string]struct {
		change func(r *signing.AdminsRecord)
		want   error
	}{
		"version 1 with a Prev":           {func(r *signing.AdminsRecord) { r.Version = 1 }, signing.ErrPrev},
		"version 0":                       {func(r *signing.AdminsRecord) { r.Version = 0 }, signing.ErrVersion},
		"a negative created_at":           {func(r *signing.AdminsRecord) { r.CreatedAt = -1 }, signing.ErrPayload},
		"a version over 2^53 - 1":         {func(r *signing.AdminsRecord) { r.Version = signing.MaxInt + 1 }, signing.ErrPayload},
		"no admins":                       {func(r *signing.AdminsRecord) { r.Admins = nil }, signing.ErrAdminsCount},
		"an admin with a nil key":         {func(r *signing.AdminsRecord) { r.Admins[0].Keys = []*sshsig.PublicKey{nil} }, signing.ErrAdminKey},
		"an admin with a zero key":        {func(r *signing.AdminsRecord) { r.Admins[0].Keys = []*sshsig.PublicKey{{}} }, signing.ErrAdminKey},
		"admins out of order":             {func(r *signing.AdminsRecord) { r.Admins[0], r.Admins[1] = r.Admins[1], r.Admins[0] }, signing.ErrAdminsOrder},
		"a quorum of 0":                   {func(r *signing.AdminsRecord) { r.Quorum.Approval = 0 }, signing.ErrQuorumRange},
		"a bundle key of 31 bytes":        {func(r *signing.AdminsRecord) { r.BundleKeys[0].Key = r.BundleKeys[0].Key[:31] }, signing.ErrBundleKeyValue},
		"a bundle key with no key":        {func(r *signing.AdminsRecord) { r.BundleKeys[0].Key = nil }, signing.ErrBundleKeyValue},
		"a not_after that is too late":    {func(r *signing.AdminsRecord) { r.BundleKeys[1].NotAfter = r.CreatedAt + 7776001 }, signing.ErrNotAfter},
		"an org_id of another form":       {func(r *signing.AdminsRecord) { r.OrgID = "acme" }, signing.ErrOrgID},
		"an admin name with a newline":    {func(r *signing.AdminsRecord) { r.Admins[1].Name = "tim\n" }, signing.ErrPayload},
		"an admin name outside ASCII":     {func(r *signing.AdminsRecord) { r.Admins[1].Name = "tøm" }, signing.ErrPayload},
		"a record of more than 64 KiB":    {func(r *signing.AdminsRecord) { r.OrgID = strings.Repeat("o", signing.MaxAdminsRecord) }, signing.ErrPayload},
		"an epoch of 0":                   {func(r *signing.AdminsRecord) { r.Epoch = 0 }, signing.ErrEpoch},
		"a ttl.privileged over the login": {func(r *signing.AdminsRecord) { r.TTL.Privileged = r.TTL.Login + 1 }, signing.ErrTTL},
	} {
		t.Run(name, func(t *testing.T) {
			_, fresh := payloads(t)
			r := fresh[1]
			c.change(r)
			payload, err := r.Payload()
			if !errors.Is(err, c.want) {
				t.Errorf("got %v, want %v", err, c.want)
			}
			if payload != nil {
				t.Errorf("an error and a payload: %s", payload)
			}
			if err != nil {
				checkMessage(t, err)
			}
		})
	}

	// Version 1 with no Prev is written without the member.
	if payload, err := first(t).Payload(); err != nil || bytes.Contains(payload, []byte("prev")) {
		t.Errorf("version 1: %v\n%s", err, payload)
	}
}

// The numbers of the table, by name.
func TestRecordConstants(t *testing.T) {
	for _, c := range []struct {
		row       string
		got, want int64
	}{
		{"admins: 1 to 32 entries", signing.MaxAdmins, 32},
		{"admins[].keys: 1 to 4 SSH keys", signing.MaxAdminKeys, 4},
		{"bundle_keys: 1 to 8 entries", signing.MaxBundleKeys, 8},
		{"ttl: 300 ≤ privileged", signing.MinTTL, 300},
		{"ttl: login ≤ 2592000, which is 30 days", signing.MaxTTL, 30 * 86400},
		{"not_after: at most created_at + 7776000 (90 days)", signing.MaxBundleKeyLife, 90 * 86400},
	} {
		if c.got != c.want {
			t.Errorf("%s: the constant is %d", c.row, c.got)
		}
	}
	if signing.AdminsDomain != "bunkhouse-admins-v1" {
		t.Errorf("AdminsDomain is %q", signing.AdminsDomain)
	}
}

// admins[].keys: "1 to 4 SSH keys of the four allowed types, or of the two sk-
// types when require_security_keys is present". And require_security_keys:
// "optional. When present it is true, and every admin key in the record is
// of an sk- type."
func TestRecordRequireSecurityKeys(t *testing.T) {
	plain := newPerson(t, "pat", sshsig.KeyTypeEd25519, sshsig.KeyTypeECDSA).Entry()
	plainKeys := adminEntry(plain)[0].Value
	mixed := newPerson(t, "pat", sshsig.KeyTypeEd25519SK, sshsig.KeyTypeECDSA).Entry()
	mixedKeys := adminEntry(mixed)[0].Value
	runRecordCases(t, []recordCase{
		{"plain keys", func(o signing.Object) signing.Value { return set(o, plainKeys, "admins", 1, "keys") }, nil},
		{"a plain key beside a security key", func(o signing.Object) signing.Value { return set(o, mixedKeys, "admins", 1, "keys") }, nil},
		{"required, with security keys", func(o signing.Object) signing.Value { return set(o, signing.Bool(true), "require_security_keys") }, nil},
		{"required, with plain keys", func(o signing.Object) signing.Value {
			return set(set(o, plainKeys, "admins", 1, "keys"), signing.Bool(true), "require_security_keys")
		}, signing.ErrNotSecurityKey},
		{"required, with a plain key beside a security key", func(o signing.Object) signing.Value {
			return set(set(o, mixedKeys, "admins", 1, "keys"), signing.Bool(true), "require_security_keys")
		}, signing.ErrNotSecurityKey},
		{"false", func(o signing.Object) signing.Value { return set(o, signing.Bool(false), "require_security_keys") }, signing.ErrRequireSecurityKeys},
		{"the string true", func(o signing.Object) signing.Value { return set(o, S("true"), "require_security_keys") }, signing.ErrValueKind},
		{"the integer 1", func(o signing.Object) signing.Value { return set(o, I(1), "require_security_keys") }, signing.ErrValueKind},
	})

	// The setting goes through Payload and back.
	all, records := payloads(t)
	r := *records[1]
	r.RequireSecurityKeys = true
	payload, err := r.Payload()
	if err != nil {
		t.Fatal(err)
	}
	if want := bytesOf(t, set(tree(t, all[1]), signing.Bool(true), "require_security_keys")); !bytes.Equal(payload, want) {
		t.Errorf("Payload wrote\n%s\nwant\n%s", payload, want)
	}
	back, err := signing.ParseAdminsRecord(payload)
	if err != nil || !back.RequireSecurityKeys {
		t.Errorf("read back: %v, %v", back, err)
	}
	// Payload refuses to write a record that requires security keys and
	// lists a plain key.
	r.Admins = append([]signing.Admin{plain}, r.Admins...)
	r.Admins[0].Name = "aaron"
	if _, err := r.Payload(); !errors.Is(err, signing.ErrNotSecurityKey) {
		t.Errorf("Payload with a plain key: got %v, want %v", err, signing.ErrNotSecurityKey)
	}
}
