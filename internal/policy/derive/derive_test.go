package derive_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"bunkhouse.io/internal/policy/derive"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/policy/source/memsource"
	"bunkhouse.io/internal/signing"
)

// createdAt is the moment the tests sign at: the day the example was
// written, within 90 days of its bundle key's not_after.
var createdAt = time.Date(2026, 12, 17, 9, 30, 0, 0, time.UTC).Unix()

// example returns a copy of the first-login example directory.
func example(t *testing.T) *memsource.Mem {
	t.Helper()
	d, err := dirsource.Open("../testdata/first-login")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	m, err := memsource.Copy(d, load.MaxFileSize)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func loaded(t *testing.T, m *memsource.Mem) *load.Policy {
	t.Helper()
	p, findings := load.Load(m)
	if load.Blocked(findings) {
		t.Fatalf("the tree does not load: %v", findings)
	}
	return p
}

func edit(t *testing.T, m *memsource.Mem, path, old, new string) {
	t.Helper()
	data, _ := m.Read(path)
	if !strings.Contains(string(data), old) {
		t.Fatalf("%s does not hold %q", path, old)
	}
	m.WriteString(path, strings.Replace(string(data), old, new, 1))
}

// record returns the example's record as version 1.
func record(t *testing.T, p *load.Policy) *signing.AdminsRecord {
	t.Helper()
	r, err := derive.Record(p.Admins)
	if err != nil {
		t.Fatal(err)
	}
	r.Version, r.CreatedAt = 1, createdAt
	payload, err := r.Payload()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := signing.ParseAdminsRecord(payload)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func TestRecord(t *testing.T) {
	r := record(t, loaded(t, example(t)))
	if r.OrgID != "org-7f3k2m9xq4" || r.Epoch != 1 || r.Quorum != (signing.Quorum{Admins: 1, Privileged: 1, Approval: 1}) {
		t.Errorf("header: %+v", r)
	}
	// 7d and 24h, in seconds.
	if r.TTL != (signing.TTL{Login: 604800, Privileged: 86400}) {
		t.Errorf("ttl: %+v", r.TTL)
	}
	// "A key line may end with a comment, which is for people and is left
	// out of the signed record."
	if len(r.Admins) != 1 || r.Admins[0].Name != "tim" || len(r.Admins[0].Keys) != 1 ||
		r.Admins[0].Keys[0].String() != "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd" {
		t.Errorf("admins: %+v", r.Admins)
	}
	if len(r.BundleKeys) != 1 || r.BundleKeys[0].ID != "build-2026-12" ||
		r.BundleKeys[0].NotAfter != time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC).Unix() {
		t.Errorf("bundle keys: %+v", r.BundleKeys)
	}
}

func TestSameRecord(t *testing.T) {
	m := example(t)
	a := record(t, loaded(t, m))
	// Version, prev and created_at are not content.
	b := *a
	b.Version, b.Prev, b.CreatedAt = 2, a.Hash, a.CreatedAt+60
	if !derive.SameRecord(a, &b) {
		t.Error("records that differ only in version, prev and created_at are not the same")
	}
	edit(t, m, "admins.yaml", "privileged: 24h", "privileged: 12h")
	c := record(t, loaded(t, m))
	if derive.SameRecord(a, c) {
		t.Error("a change of ttl.privileged is not seen")
	}
	// Sorted output: an admin added before tim comes first.
	edit(t, m, "admins.yaml", "admins:\n", "admins:\n  amy:\n    keys:\n      - \""+ecdsaKey(t)+"\"\n")
	d := record(t, loaded(t, m))
	if len(d.Admins) != 2 || d.Admins[0].Name != "amy" || derive.SameRecord(c, d) {
		t.Errorf("admins: %+v", d.Admins)
	}
}

func TestSnapshotFirstLogin(t *testing.T) {
	p := loaded(t, example(t))
	head := record(t, p)
	s, err := derive.Snapshot(p, head.Hash, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.SignedAt = createdAt
	payload, err := s.Payload()
	if err != nil {
		t.Fatal(err)
	}
	// The first snapshot: "policy_serial 1, with every list empty" at init;
	// here the example's host and tag are in it.
	want := `{"admin_accounts":[],"admins_head":"` + head.Hash.String() + `","domain":"bunkhouse-privileged-policy-v1","epoch":1,` +
		`"hosts":[{"age_recipient":"age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq","enrolled_at":1797499800,` +
		`"host_key":"ed25519:E3jd1jkxuRiV/iJRKjvVm4bmwiIXj6Y+J33UcEyjn5E=","name":"dev-1","tags":["dev"]}],` +
		`"org_id":"org-7f3k2m9xq4","policy_serial":1,"prev":null,"revoked_approvals":[],"secrets":[],"signed_at":1797499800,` +
		`"tags":[{"kind":"delegated","name":"dev"}]}`
	if string(payload) != want {
		t.Errorf("payload:\n%s\nwant:\n%s", payload, want)
	}

	// The next snapshot replaces it: "prev is the hash of the base's
	// snapshot, and policy_serial is that snapshot's plus one, always."
	base, err := signing.ParseSnapshot(payload)
	if err != nil {
		t.Fatal(err)
	}
	next, err := derive.Snapshot(p, head.Hash, base)
	if err != nil {
		t.Fatal(err)
	}
	if next.PolicySerial != 2 || next.Prev != base.Hash {
		t.Errorf("next: policy_serial %d, prev %s", next.PolicySerial, next.Prev)
	}
	// Same content: this is a bump.
	if !derive.SameContent(base, next) {
		t.Error("an unchanged tree derives other content")
	}
}

func TestSnapshotProtectedTag(t *testing.T) {
	m := example(t)
	m.WriteString("machines/gpu.yaml", "schema: 1\nallowed_local_groups: [video, render]\naddons: [postgres-roles, mysql-roles]\n"+
		"shared_folders:\n  - path: /srv/b\n    group: group:engineering\n  - path: /data/a\n    group: group:engineering\n    needs_mount: /data\n")
	m.WriteString("retired-ids", string(must(m.Read("retired-ids")))+"tag gpu protected 2026-12-17\n")
	p := loaded(t, m)
	s, err := derive.Snapshot(p, signing.HashOf([]byte("head")), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Payload(); err != nil {
		t.Fatal(err)
	}
	gpu := s.Tags[1]
	// "A file without kind is protected. For a protected tag, admin_only
	// defaults to false ... allowed_local_groups and addons default to
	// empty"; every array is sorted.
	if gpu.Name != "gpu" || gpu.Kind != signing.Protected || gpu.AdminOnly ||
		!slices.Equal(gpu.AllowedLocalGroups, []string{"render", "video"}) ||
		!slices.Equal(gpu.Addons, []string{"mysql-roles", "postgres-roles"}) {
		t.Errorf("gpu: %+v", gpu)
	}
	// shared_folders: the GID of each group from groups.yaml, sorted by
	// path.
	if !slices.Equal(gpu.SharedFolders, []signing.SharedFolder{
		{Path: "/data/a", Group: "engineering", GID: 40100, NeedsMount: "/data"},
		{Path: "/srv/b", Group: "engineering", GID: 40100},
	}) {
		t.Errorf("gpu's shared folders: %+v", gpu.SharedFolders)
	}

	before, _ := s.Payload()
	parsed, _ := signing.ParseSnapshot(before)
	m.WriteString("machines/gpu.yaml", "schema: 1\nadmin_only: true\n")
	changed, err := derive.Snapshot(loaded(t, m), parsed.AdminsHead, nil)
	if err != nil {
		t.Fatal(err)
	}
	if derive.SameContent(parsed, changed) {
		t.Error("making a tag admin_only is not a change of content")
	}
}

// ecdsaKey returns a new ecdsa-sha2-nistp256 key as a key line holds it.
func ecdsaKey(t *testing.T) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(pub)), "\n")
}

func must(b []byte, ok bool) []byte {
	if !ok {
		panic("no such file")
	}
	return b
}
