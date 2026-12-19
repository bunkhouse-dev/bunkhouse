package derive_test

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"bunkhouse.io/internal/policy/derive"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/memsource"
	"bunkhouse.io/internal/signing"
)

// Keys for admin key files: the example's admin key and one of the
// security-key fixtures of internal/signing/sshsig.
const (
	edKey   = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd"
	skEdKey = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIEjifRGcd7hlf5EoK5u/EmVfX9ZbmKXnyaG+NwN5C3gMAAAABHNzaDo="
)

// withAdmins returns the example with a second person, sarah (uid 10042,
// removed), and an admin key file for tim and for sarah. Comments are
// dropped and keys sorted (C2, step 4).
func withAdmins(t *testing.T) *memsource.Mem {
	t.Helper()
	m := example(t)
	edit(t, m, "people/people.yaml", "    status: \"active\"\n",
		"    status: \"active\"\n  sarah:\n    uid: 10042\n    subid_start: 1881800704\n    name: \"Sarah\"\n    status: \"removed\"\n    removed_at: \"2026-12-17T09:00:00Z\"\n")
	m.WriteString("people/admin-keys/tim.pub", "# tim's admin key\n"+skEdKey+" yubikey\n"+edKey+" laptop\n")
	m.WriteString("people/admin-keys/sarah.pub", skEdKey2+"\n")
	return m
}

// skEdKey2 is a second security key, so that no key is under two accounts.
const skEdKey2 = "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBG0OHRgCYRxMg1T9Uf+Fk1GM0ooldvJvXWgF6G4Yt5abqQDAhtB90afdnTsUBK7wGWO6bO6eB2oThHohSE9PYfcAAAAEc3NoOg=="

// loadedLoose loads a tree with no blocking finding from load alone, whose
// cross-file checks are not made.
func loadedLoose(t *testing.T, m *memsource.Mem) *load.Policy {
	t.Helper()
	p, findings := load.Load(m)
	if load.Blocked(findings) {
		t.Fatalf("the tree does not load: %v", findings)
	}
	return p
}

// sinceOf returns each account's name and since.
func sinceOf(s *signing.Snapshot) string {
	var out []string
	for _, a := range s.AdminAccounts {
		out = append(out, a.Name+" "+strconv.FormatInt(a.Since, 10))
	}
	return strings.Join(out, ", ")
}

// C2, step 4: "admin_accounts: one entry per people/admin-keys/<username>.pub.
// The name is <username>-admin, the UID is that person's uid in
// people/people.yaml plus 15000, and the keys are the file's keys, parsed and
// re-rendered without their comments. The person's status is not looked at."
func TestSnapshotAdminAccounts(t *testing.T) {
	p := loadedLoose(t, withAdmins(t))
	head := signing.HashOf([]byte("head"))
	s, err := derive.Snapshot(p, head, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.SignedAt = createdAt
	payload, err := s.Payload()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(payload), `{"admin_accounts":[{"dotfiles":[],"keys":["`+skEdKey2+`"],"name":"sarah-admin","since":1,"uid":25042},`+
		`{"dotfiles":[],"keys":["`+skEdKey+`","`+edKey+`"],"name":"tim-admin","since":1,"uid":25000}],`) {
		t.Errorf("payload %s", payload)
	}
	if _, err := signing.ParseSnapshot(payload); err != nil {
		t.Fatal(err)
	}

	// A person missing from people.yaml is incomplete.
	m := withAdmins(t)
	m.WriteString("people/admin-keys/amy.pub", edKey+"\n")
	if _, err := derive.Snapshot(loadedLoose(t, m), head, nil); !errors.Is(err, derive.ErrIncomplete) {
		t.Errorf("an admin key file of nobody: %v", err)
	}
	// So is a file that did not load.
	m = withAdmins(t)
	m.WriteString("people/admin-keys/tim.pub", "# none\n")
	p, _ = load.Load(m)
	if _, err := derive.Snapshot(p, head, nil); !errors.Is(err, derive.ErrIncomplete) {
		t.Errorf("an admin key file that did not load: %v", err)
	}
}

// since, by C2's step 4 and its three modes.
func TestSnapshotSince(t *testing.T) {
	head := signing.HashOf([]byte("head"))
	// The base, numbered 1, has tim-admin only.
	m := example(t)
	m.WriteString("people/admin-keys/tim.pub", edKey+"\n")
	first, err := derive.Snapshot(loadedLoose(t, m), head, nil)
	if err != nil {
		t.Fatal(err)
	}
	base := parse(t, first)

	// Authoring with sarah-admin added: tim-admin's since is copied from
	// the base, and sarah-admin's is the new policy_serial.
	p := loadedLoose(t, withAdmins(t))
	s, err := derive.Snapshot(p, head, base)
	if err != nil {
		t.Fatal(err)
	}
	if s.PolicySerial != 2 || sinceOf(s) != "sarah-admin 2, tim-admin 1" {
		t.Errorf("authoring: %d, %s", s.PolicySerial, sinceOf(s))
	}
	same, err := derive.SnapshotWith(p, head, base, derive.SinceRule{})
	if err != nil || sinceOf(same) != sinceOf(s) {
		t.Errorf("Snapshot is not SnapshotWith a zero rule: %v", err)
	}
	two := parse(t, s)

	// A reinstatement of tim-admin: the new policy_serial.
	r, err := derive.SnapshotWith(p, head, two, derive.SinceRule{Reinstate: []string{"tim-admin"}})
	if err != nil {
		t.Fatal(err)
	}
	if sinceOf(r) != "sarah-admin 2, tim-admin 3" {
		t.Errorf("reinstated: %s", sinceOf(r))
	}
	if derive.SameContent(two, r) {
		t.Error("a reinstatement is not a change of content")
	}
	if _, err := derive.SnapshotWith(p, head, two, derive.SinceRule{Reinstate: []string{"amy-admin"}}); !errors.Is(err, derive.ErrSinceRule) {
		t.Errorf("reinstating an account that does not exist: %v", err)
	}

	// Check mode: since comes from the signed snapshot for every account
	// it has, whatever the base says, and is the new policy_serial for one
	// it lacks.
	signed := parse(t, r)
	c, err := derive.SnapshotWith(p, head, base, derive.SinceRule{Signed: signed})
	if err != nil {
		t.Fatal(err)
	}
	if sinceOf(c) != "sarah-admin 2, tim-admin 3" {
		t.Errorf("check: %s", sinceOf(c))
	}
	c, err = derive.SnapshotWith(p, head, nil, derive.SinceRule{Signed: base})
	if err != nil {
		t.Fatal(err)
	}
	if sinceOf(c) != "sarah-admin 1, tim-admin 1" {
		t.Errorf("check against a snapshot without sarah-admin: %s", sinceOf(c))
	}
	if _, err := derive.SnapshotWith(p, head, base, derive.SinceRule{Signed: signed, Reinstate: []string{"tim-admin"}}); !errors.Is(err, derive.ErrSinceRule) {
		t.Errorf("both: %v", err)
	}
}

// C2, step 6: "revoked_approvals: one entry per line of approvals/revoked",
// and step 7 sorts them.
func TestSnapshotRevokedApprovals(t *testing.T) {
	m := example(t)
	m.WriteString("approvals/revoked", "apr-01jf3k9t7q2m8x4v6b0n5c1d2e\napr-zzzzzzzzzzzzzzzzzzzzzzzzzz\n")
	s, err := derive.Snapshot(loadedLoose(t, m), signing.HashOf(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(s.RevokedApprovals, " ") != "apr-01jf3k9t7q2m8x4v6b0n5c1d2e apr-zzzzzzzzzzzzzzzzzzzzzzzzzz" {
		t.Errorf("revoked_approvals %v", s.RevokedApprovals)
	}
	if _, err := s.Payload(); err != nil {
		t.Error(err)
	}
}

// parse writes s with a signed_at and parses it, as a base or a signed file
// is.
func parse(t *testing.T, s *signing.Snapshot) *signing.Snapshot {
	t.Helper()
	s.SignedAt = createdAt
	payload, err := s.Payload()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := signing.ParseSnapshot(payload)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}
