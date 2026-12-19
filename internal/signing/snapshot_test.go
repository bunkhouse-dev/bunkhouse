package signing_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/signingtest"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/signing/sshsig/sshsigtest"
)

// The vector of the snapshot: the example under "Privileged snapshot" in C2,
// numbered 18, with what C2 cuts short filled in (see example), and the first
// snapshot of an organisation that it is built on, through sixteen snapshots
// that change nothing but their number, prev and signed_at.
//
// The directory holds the payloads of the first snapshot and of the example
// (first.json, example.json, with no newline at the end), their hashes and
// the hash of snapshot 17, which is the example's prev (hashes.txt), and the
// example's envelope as a bundle's privileged member holds it, signed by
// priya and tim under version 3 of the test chain (example.envelope.json).
const snapshotDir = "testdata/snapshot"

func snapshotFiles(t *testing.T) map[string][]byte {
	t.Helper()
	snaps := line(t, headHash(t), 18)
	first, seventeen, ex := snaps[0], snaps[16], snaps[17]
	envelope, err := envelope(t, ex, priya(t), tim(t)).Value(signing.MaxSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	return map[string][]byte{
		"first.json":            first.Payload,
		"example.json":          ex.Payload,
		"example.envelope.json": bytesOf(t, envelope),
		"hashes.txt":            fmt.Appendf(nil, "1 %s\n17 %s\n18 %s\n", first.Hash, seventeen.Hash, ex.Hash),
	}
}

// The files in testdata are the ones the seeds make, byte for byte.
func TestVectorSnapshotIsCurrent(t *testing.T) {
	files := snapshotFiles(t)
	if *updateVectors {
		if err := os.MkdirAll(snapshotDir, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, content := range files {
			if err := os.WriteFile(filepath.Join(snapshotDir, name), content, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	again := snapshotFiles(t)
	for name, want := range files {
		if !bytes.Equal(again[name], want) {
			t.Errorf("%s differs between two runs", name)
		}
		got, err := os.ReadFile(filepath.Join(snapshotDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s/%s is not what the seeds make; run go test ./internal/signing -run TestVector -update", snapshotDir, name)
		}
	}
}

func readSnapshotFile(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(snapshotDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The example, read from its file alone, parses to what C2's example says,
// is canonical, has the hash hashes.txt gives, and passes under the head with
// the signatures of its envelope.
func TestSnapshotExample(t *testing.T) {
	payload := readSnapshotFile(t, "example.json")
	hashes := strings.Fields(string(readSnapshotFile(t, "hashes.txt")))
	s, err := signing.ParseSnapshot(payload)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Hash.String(); got != hashes[5] {
		t.Errorf("the hash is %s, and hashes.txt says %s", got, hashes[5])
	}
	if got := s.Prev.String(); got != hashes[3] {
		t.Errorf("prev is %s, and hashes.txt says 17 is %s", got, hashes[3])
	}
	if _, err := signing.Decode(payload, signing.Rules{MaxBytes: signing.MaxSnapshot, Canonical: true}); err != nil {
		t.Errorf("the payload is not canonical: %v", err)
	}
	if s.Ref() != (signing.SnapshotRef{PolicySerial: 18, Hash: signing.HashOf(payload)}) {
		t.Errorf("Ref is %+v", s.Ref())
	}

	want := example(t, s.Prev, headHash(t))
	want.Hash = s.Hash
	if got, want := describeSnapshot(s), describeSnapshot(want); got != want {
		t.Errorf("the example parses to\n%s\nwant\n%s", got, want)
	}

	// What a reader of C2 sees in the example, member by member, in the
	// canonical order.
	for _, part := range []string{
		`{"admin_accounts":[{"dotfiles":[],"keys":["sk-ecdsa-sha2-nistp256@openssh.com AAAA`,
		`"],"name":"priya-admin","since":3,"uid":25007},{"dotfiles":[],"keys":["sk-ssh-ed25519@openssh.com AAAA`,
		`"],"name":"sarah-admin","since":12,"uid":25042},{"dotfiles":[{"hash":"sha256:`,
		`","mode":420,"path":".bashrc"}],"keys":["sk-ssh-ed25519@openssh.com AAAA`,
		`"],"name":"tim-admin","since":2,"uid":25001}],"admins_head":"sha256:`,
		`","domain":"bunkhouse-privileged-policy-v1","epoch":1,"hosts":[{"age_recipient":"age1`,
		`","enrolled_at":1797413400,"host_key":"ed25519:`,
		`","name":"dev-1","tags":["dev"]},`,
		`"name":"inf-1","tags":["inference"]}],"org_id":"org-7f3k2m9xq4","policy_serial":18,"prev":"sha256:`,
		`","revoked_approvals":[],"secrets":[{"generation":1,"gid":40112,"group":"ml-readers","home_link":".aws/credentials","name":"aws-research","readers":"group","restart":"manual","services":[],"tags":["gpu"]},` +
			`{"env_var":"HF_TOKEN","generation":1,"gid":40107,"group":"ml-research","name":"hf-token","readers":"group","restart":"manual","services":[],"tags":["gpu"]},` +
			`{"generation":1,"name":"models-deploy-key","readers":"root","restart":"auto","services":["model-server.service"],"tags":["inference"]}],"signed_at":1797499800,` +
			`"tags":[{"kind":"delegated","name":"dev"},{"addons":["postgres-roles"],"admin_only":false,"allowed_local_groups":["render"],"kind":"protected","name":"gpu","standing_admins":["tim-admin"]},` +
			`{"addons":[],"admin_only":true,"allowed_local_groups":[],"kind":"protected","name":"inference","standing_admins":["priya-admin","tim-admin"]}]}`,
	} {
		if !bytes.Contains(payload, []byte(part)) {
			t.Errorf("the payload does not contain %s", part)
		}
	}

	// The envelope, as a bundle holds it, passes under version 3.
	obj, err := signing.Decode(readSnapshotFile(t, "example.envelope.json"), signing.Rules{MaxBytes: signing.MaxBundleFile})
	if err != nil {
		t.Fatal(err)
	}
	e, err := signing.ParseEnvelope(obj, signing.MaxSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(e.Payload, payload) {
		t.Error("the envelope holds another payload")
	}
	head := testChain(t).records[2]
	tally, err := signing.VerifyAdminSigned(e.Payload, signing.SnapshotDomain, e.Signatures, signing.Judge{
		Admins: head.Admins, Quorum: head.Quorum.Privileged, Domain: signing.SnapshotDomain,
	})
	if err != nil || strings.Join(tally.Signers, " ") != "priya tim" {
		t.Errorf("the envelope: %v, signed by %v", err, tally.Signers)
	}
}

// C2: "The first snapshot of an organisation, written by bunkhouse init, has
// policy_serial 1, a null prev and five empty lists."
func TestSnapshotFirst(t *testing.T) {
	payload := readSnapshotFile(t, "first.json")
	s, err := signing.ParseSnapshot(payload)
	if err != nil {
		t.Fatal(err)
	}
	if s.PolicySerial != 1 || s.Prev != (signing.Hash{}) {
		t.Errorf("policy_serial %d, prev %s", s.PolicySerial, s.Prev)
	}
	if s.Hosts != nil || s.Tags != nil || s.AdminAccounts != nil || s.Secrets != nil || s.RevokedApprovals != nil {
		t.Error("a list is not empty")
	}
	if !bytes.Contains(payload, []byte(`"admin_accounts":[],`)) || !bytes.Contains(payload, []byte(`"hosts":[],`)) ||
		!bytes.Contains(payload, []byte(`"policy_serial":1,"prev":null,"revoked_approvals":[],"secrets":[],`)) ||
		!bytes.HasSuffix(payload, []byte(`"tags":[]}`)) {
		t.Errorf("the payload is %s", payload)
	}
}

// A host does not require canonical form (C2, Value rules): the example laid
// out for reading, with its members in another order, parses to the same
// snapshot, and its hash is of the bytes as given.
func TestSnapshotNotCanonical(t *testing.T) {
	payload := readSnapshotFile(t, "example.json")
	want, err := signing.ParseSnapshot(payload)
	if err != nil {
		t.Fatal(err)
	}
	loose := bytes.ReplaceAll(payload, []byte(`,"`), []byte(",\n  \""))
	loose = bytes.Replace(loose, []byte(`{"admin_accounts"`), []byte(`{ "signed_at": 1797499800, "admin_accounts"`), 1)
	loose = bytes.Replace(loose, []byte(",\n  \"signed_at\":1797499800"), nil, 1)
	got, err := signing.ParseSnapshot(loose)
	if err != nil {
		t.Fatal(err)
	}
	if got.Hash != signing.HashOf(loose) || got.Hash == want.Hash {
		t.Error("the hash is not of the bytes given")
	}
	got.Hash = want.Hash
	if !reflect.DeepEqual(got, want) {
		t.Error("the layout changed what the snapshot says")
	}
}

// A snapCase changes one thing in the tree of the example.
type snapCase struct {
	name   string
	change func(obj signing.Object) signing.Value
	want   error  // nil when the snapshot must still parse
	says   string // a part of the message, which names the rule
}

func runSnapCases(t *testing.T, cases []snapCase) {
	t.Helper()
	good := readSnapshotFile(t, "example.json")
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			payload := bytesOf(t, c.change(snapTree(t, good)))
			if bytes.Equal(payload, good) {
				t.Fatal("the case changes nothing")
			}
			checkSnapshot(t, payload, c.want, c.says)
		})
	}
}

func checkSnapshot(t *testing.T, payload []byte, want error, says string) {
	t.Helper()
	s, err := signing.ParseSnapshot(payload)
	if want == nil {
		if err != nil {
			t.Errorf("got %v, want the snapshot to parse", err)
		}
		return
	}
	if !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
	if !strings.Contains(err.Error(), says) {
		t.Errorf("got %q, which does not say %q", err, says)
	}
	if s != nil {
		t.Error("an error and a snapshot")
	}
	checkMessage(t, err)
}

// describeSnapshot writes a snapshot out for comparing two of them: every field, with
// the keys as the strings a payload holds.
func describeSnapshot(s *signing.Snapshot) string {
	c := *s
	c.AdminAccounts = nil
	out := fmt.Sprintf("%+v\n", c)
	for _, a := range s.AdminAccounts {
		keys := a.Keys
		a.Keys = nil
		out += fmt.Sprintf("%+v\n", a)
		for _, key := range keys {
			out += "  " + key.String() + "\n"
		}
	}
	return out
}

// sortedNames returns an array of strings.
func sortedNames(list ...string) signing.Array {
	a := make(signing.Array, 0, len(list))
	for _, s := range list {
		a = append(a, signing.String(s))
	}
	return a
}

// counted returns n strings that f makes from 0..n-1, in order.
func counted(n int, f func(i int) string) signing.Array {
	a := make(signing.Array, 0, n)
	for i := range n {
		a = append(a, signing.String(f(i)))
	}
	return a
}

// Header rows, and the value rules under them.
func TestSnapshotHeader(t *testing.T) {
	runSnapCases(t, []snapCase{
		{"an unknown member", func(o signing.Object) signing.Value { return set(o, S("x"), "comment") }, signing.ErrMembers, `unknown member "comment"`},
		{"no hosts", func(o signing.Object) signing.Value { return drop(o, "hosts") }, signing.ErrMembers, `missing member "hosts"`},
		{"no prev", func(o signing.Object) signing.Value { return drop(o, "prev") }, signing.ErrMembers, `missing member "prev"`},
		{"the domain of an admins record", func(o signing.Object) signing.Value { return set(o, S(signing.AdminsDomain), "domain") }, signing.ErrDomain, "bunkhouse-admins-v1"},
		{"the domain as a number", func(o signing.Object) signing.Value { return set(o, I(1), "domain") }, signing.ErrValueKind, "domain"},
		{"an org_id in capitals", func(o signing.Object) signing.Value { return set(o, S("org-7F3K2M9XQ4"), "org_id") }, signing.ErrOrgID, "org-"},
		{"epoch 0", func(o signing.Object) signing.Value { return set(o, I(0), "epoch") }, signing.ErrEpoch, "0"},
		{"epoch as a string", func(o signing.Object) signing.Value { return set(o, S("1"), "epoch") }, signing.ErrValueKind, "epoch"},
		{"admins_head not a hash", func(o signing.Object) signing.Value { return set(o, S("sha256:5d0c"), "admins_head") }, signing.ErrAdminsHead, "sha256:5d0c"},
		{"policy_serial 0", func(o signing.Object) signing.Value { return set(o, I(0), "policy_serial") }, signing.ErrPolicySerial, "0"},
		{"a null prev in 18", func(o signing.Object) signing.Value { return set(o, signing.Null{}, "prev") }, signing.ErrSnapshotPrev, "null"},
		{"a prev in 1", func(o signing.Object) signing.Value { return set(o, I(1), "policy_serial") }, signing.ErrSnapshotPrev, "numbered 1 has a prev"},
		{"prev not a hash", func(o signing.Object) signing.Value { return set(o, S("sha256:41d7"), "prev") }, signing.ErrSnapshotPrev, "sha256:41d7"},
		{"prev as a number", func(o signing.Object) signing.Value { return set(o, I(17), "prev") }, signing.ErrValueKind, "prev"},
		{"signed_at as a string", func(o signing.Object) signing.Value { return set(o, S("now"), "signed_at") }, signing.ErrValueKind, "signed_at"},
		{"a list as an object", func(o signing.Object) signing.Value { return set(o, signing.Object{}, "revoked_approvals") }, signing.ErrValueKind, "revoked_approvals"},
	})
	// Canonical refuses to write an integer past 2^53 - 1, so that case is
	// written by hand: Decode refuses it.
	payload := bytes.Replace(readSnapshotFile(t, "example.json"), []byte(`"policy_serial":18`), []byte(`"policy_serial":9007199254740992`), 1)
	checkSnapshot(t, payload, signing.ErrPayload, "2^53")

	// "No nulls, with one exception: prev in the first snapshot".
	good := readSnapshotFile(t, "example.json")
	for name, payload := range map[string][]byte{
		"a null signed_at":          bytes.Replace(good, []byte(`"signed_at":1797499800`), []byte(`"signed_at":null`), 1),
		"a null inside a list":      bytes.Replace(good, []byte(`"revoked_approvals":[]`), []byte(`"revoked_approvals":[null]`), 1),
		"a member twice":            bytes.Replace(good, []byte(`"epoch":1,`), []byte(`"epoch":1,"epoch":1,`), 1),
		"a byte after the object":   append(bytes.Clone(good), ' ', '1'),
		"a character outside ASCII": bytes.Replace(good, []byte(`"dev-1"`), []byte(`"dev-\u00e9"`), 1),
		"a float":                   bytes.Replace(good, []byte(`"signed_at":1797499800`), []byte(`"signed_at":1797499800.0`), 1),
	} {
		t.Run(name, func(t *testing.T) { checkSnapshot(t, payload, signing.ErrPayload, "byte") })
	}

	// Limits: "Snapshot payload: 4 MiB", checked before anything is decoded.
	big := append(bytes.Repeat([]byte(" "), signing.MaxSnapshot-len(good)), good...)
	big[0] = '{'
	big[len(big)-len(good)] = ' '
	if _, err := signing.ParseSnapshot(big); err != nil {
		t.Errorf("a payload of exactly 4 MiB: %v", err)
	}
	checkSnapshot(t, append(big, ' '), signing.ErrPayload, "over the limit")
}

func TestSnapshotHosts(t *testing.T) {
	hosts := func(o signing.Object) signing.Array { return get(o, "hosts").(signing.Array) }
	runSnapCases(t, []snapCase{
		{"out of order", func(o signing.Object) signing.Value {
			h := hosts(o)
			return set(o, signing.Array{h[1], h[0], h[2]}, "hosts")
		}, signing.ErrSnapshotHosts, "sorted by name"},
		{"one name twice", func(o signing.Object) signing.Value { return set(o, S("dev-1"), "hosts", 1, "name") }, signing.ErrSnapshotHosts, "sorted by name"},
		{"a name with a capital", func(o signing.Object) signing.Value { return set(o, S("Dev-1"), "hosts", 0, "name") }, signing.ErrSnapshotHosts, "Dev-1"},
		{"an unknown member", func(o signing.Object) signing.Value { return set(o, S("x"), "hosts", 0, "ssh_host_key") }, signing.ErrMembers, "ssh_host_key"},
		{"no enrolled_at", func(o signing.Object) signing.Value { return drop(o, "hosts", 0, "enrolled_at") }, signing.ErrMembers, "enrolled_at"},
		{"a host that is a string", func(o signing.Object) signing.Value { return set(o, S("dev-1"), "hosts", 0) }, signing.ErrValueKind, "hosts[0]"},
		{"a host key without its prefix", func(o signing.Object) signing.Value {
			return set(o, S(strings.TrimPrefix(string(get(o, "hosts", 0, "host_key").(S)), "ed25519:")), "hosts", 0, "host_key")
		}, signing.ErrSnapshotHosts, "ed25519:"},
		{"a host key of small order", func(o signing.Object) signing.Value {
			return set(o, S("ed25519:"+signing.EncodeBase64(make([]byte, 32))), "hosts", 0, "host_key")
		}, signing.ErrSnapshotHosts, "small order"},
		{"a host key of 31 bytes", func(o signing.Object) signing.Value {
			return set(o, S("ed25519:"+signing.EncodeBase64(signingtest.HostKey("x")[:31])), "hosts", 0, "host_key")
		}, signing.ErrSnapshotHosts, "host_key"},
		{"two hosts with one host key", func(o signing.Object) signing.Value {
			return set(o, get(o, "hosts", 0, "host_key"), "hosts", 2, "host_key")
		}, signing.ErrSnapshotHosts, "host key of \"dev-1\""},
		{"two hosts with one age recipient", func(o signing.Object) signing.Value {
			return set(o, get(o, "hosts", 0, "age_recipient"), "hosts", 1, "age_recipient")
		}, signing.ErrSnapshotHosts, "age recipient of \"dev-1\""},
		{"an age recipient with a capital", func(o signing.Object) signing.Value {
			return set(o, S(strings.ToUpper(string(get(o, "hosts", 0, "age_recipient").(S)))), "hosts", 0, "age_recipient")
		}, signing.ErrSnapshotHosts, "age recipient"},
		{"an age recipient one character short", func(o signing.Object) signing.Value {
			r := string(get(o, "hosts", 0, "age_recipient").(S))
			return set(o, S(r[:len(r)-1]), "hosts", 0, "age_recipient")
		}, signing.ErrSnapshotHosts, "age1"},
		{"an age recipient with a b", func(o signing.Object) signing.Value {
			r := string(get(o, "hosts", 0, "age_recipient").(S))
			return set(o, S(r[:10]+"b"+r[11:]), "hosts", 0, "age_recipient")
		}, signing.ErrSnapshotHosts, "bech32"},
		{"no tags", func(o signing.Object) signing.Value { return set(o, signing.Array{}, "hosts", 0, "tags") }, signing.ErrSnapshotHosts, "1 to 16"},
		{"seventeen tags", func(o signing.Object) signing.Value {
			return set(o, counted(17, func(i int) string { return fmt.Sprintf("t%02d", i) }), "hosts", 0, "tags")
		}, signing.ErrSnapshotHosts, "1 to 16"},
		{"a tag not in tags", func(o signing.Object) signing.Value { return set(o, sortedNames("build"), "hosts", 0, "tags") }, signing.ErrSnapshotHosts, "not in tags"},
		{"tags out of order", func(o signing.Object) signing.Value {
			return set(o, sortedNames("inference", "gpu"), "hosts", 1, "tags")
		}, signing.ErrSnapshotHosts, "sorted"},
		{"a tag twice", func(o signing.Object) signing.Value { return set(o, sortedNames("gpu", "gpu"), "hosts", 1, "tags") }, signing.ErrSnapshotHosts, "no duplicates"},
		{"tags of both kinds", func(o signing.Object) signing.Value { return set(o, sortedNames("dev", "gpu"), "hosts", 1, "tags") }, signing.ErrSnapshotHosts, "one kind"},
		{"two protected tags", func(o signing.Object) signing.Value {
			return set(o, sortedNames("gpu", "inference"), "hosts", 1, "tags")
		}, nil, ""},
		{"a tag that is a number", func(o signing.Object) signing.Value { return set(o, signing.Array{I(1)}, "hosts", 1, "tags") }, signing.ErrValueKind, "tags[0]"},
		{"enrolled_at as a string", func(o signing.Object) signing.Value { return set(o, S("x"), "hosts", 0, "enrolled_at") }, signing.ErrValueKind, "enrolled_at"},
	})
}

func TestSnapshotTags(t *testing.T) {
	tags := func(o signing.Object) signing.Array { return get(o, "tags").(signing.Array) }
	runSnapCases(t, []snapCase{
		{"out of order", func(o signing.Object) signing.Value {
			g := tags(o)
			return set(o, signing.Array{g[1], g[0], g[2]}, "tags")
		}, signing.ErrSnapshotTags, "sorted by name"},
		{"a name with an underscore", func(o signing.Object) signing.Value { return set(o, S("de_v"), "tags", 0, "name") }, signing.ErrSnapshotTags, "de_v"},
		{"a third kind", func(o signing.Object) signing.Value { return set(o, S("admin"), "tags", 0, "kind") }, signing.ErrSnapshotTags, "protected or delegated"},
		{"a kind that is a boolean", func(o signing.Object) signing.Value { return set(o, signing.Bool(true), "tags", 1, "kind") }, signing.ErrValueKind, "kind"},
		{"no kind", func(o signing.Object) signing.Value { return drop(o, "tags", 1, "kind") }, signing.ErrMembers, `"kind"`},
		{"a delegated tag with admin_only", func(o signing.Object) signing.Value { return set(o, signing.Bool(false), "tags", 0, "admin_only") }, signing.ErrMembers, "admin_only"},
		{"a delegated tag with addons", func(o signing.Object) signing.Value { return set(o, signing.Array{}, "tags", 0, "addons") }, signing.ErrMembers, "addons"},
		{"a protected tag without addons", func(o signing.Object) signing.Value { return drop(o, "tags", 1, "addons") }, signing.ErrMembers, "addons"},
		{"a protected tag without admin_only", func(o signing.Object) signing.Value { return drop(o, "tags", 1, "admin_only") }, signing.ErrMembers, "admin_only"},
		{"a protected tag made delegated", func(o signing.Object) signing.Value { return set(o, S("delegated"), "tags", 1, "kind") }, signing.ErrMembers, "unknown member"},
		{"admin_only as a string", func(o signing.Object) signing.Value { return set(o, S("false"), "tags", 1, "admin_only") }, signing.ErrValueKind, "admin_only"},
		{"a standing admin with no account", func(o signing.Object) signing.Value {
			return set(o, sortedNames("sam-admin", "tim-admin"), "tags", 1, "standing_admins")
		}, signing.ErrSnapshotTags, "not in admin_accounts"},
		{"standing admins out of order", func(o signing.Object) signing.Value {
			return set(o, sortedNames("tim-admin", "priya-admin"), "tags", 2, "standing_admins")
		}, signing.ErrSnapshotTags, "sorted"},
		{"no standing admins", func(o signing.Object) signing.Value { return set(o, signing.Array{}, "tags", 1, "standing_admins") }, nil, ""},
		{"a refused local group", func(o signing.Object) signing.Value {
			return set(o, sortedNames("docker", "render"), "tags", 1, "allowed_local_groups")
		}, signing.ErrSnapshotTags, "refused local group"},
		{"incus-admin, which is refused", func(o signing.Object) signing.Value {
			return set(o, sortedNames("incus-admin"), "tags", 1, "allowed_local_groups")
		}, signing.ErrSnapshotTags, "refused local group"},
		{"a local group ending in -admin", func(o signing.Object) signing.Value {
			return set(o, sortedNames("plugdev-admin"), "tags", 1, "allowed_local_groups")
		}, nil, ""},
		{"a local group starting with an underscore", func(o signing.Object) signing.Value {
			return set(o, sortedNames("_ssh"), "tags", 1, "allowed_local_groups")
		}, nil, ""},
		{"a local group with a capital", func(o signing.Object) signing.Value {
			return set(o, sortedNames("Render"), "tags", 1, "allowed_local_groups")
		}, signing.ErrSnapshotTags, "Render"},
		{"sixteen local groups", func(o signing.Object) signing.Value {
			return set(o, counted(16, func(i int) string { return fmt.Sprintf("g%02d", i) }), "tags", 1, "allowed_local_groups")
		}, nil, ""},
		{"seventeen local groups", func(o signing.Object) signing.Value {
			return set(o, counted(17, func(i int) string { return fmt.Sprintf("g%02d", i) }), "tags", 1, "allowed_local_groups")
		}, signing.ErrSnapshotTags, "over the limit of 16"},
		{"local groups on an admin-only tag", func(o signing.Object) signing.Value {
			return set(o, sortedNames("render"), "tags", 2, "allowed_local_groups")
		}, signing.ErrSnapshotTags, "admin_only"},
		{"admin_only with local groups", func(o signing.Object) signing.Value { return set(o, signing.Bool(true), "tags", 1, "admin_only") }, signing.ErrSnapshotTags, "admin_only"},
		{"local groups out of order", func(o signing.Object) signing.Value {
			return set(o, sortedNames("video", "render"), "tags", 1, "allowed_local_groups")
		}, signing.ErrSnapshotTags, "sorted"},
		{"an add-on of the team's own", func(o signing.Object) signing.Value { return set(o, sortedNames("redis-roles"), "tags", 1, "addons") }, nil, ""},
		{"an add-on name that is not a name", func(o signing.Object) signing.Value { return set(o, sortedNames("Redis_roles"), "tags", 1, "addons") }, signing.ErrSnapshotTags, "add-on name"},
		{"both add-ons", func(o signing.Object) signing.Value {
			return set(o, sortedNames("mysql-roles", "postgres-roles"), "tags", 1, "addons")
		}, nil, ""},
		{"add-ons out of order", func(o signing.Object) signing.Value {
			return set(o, sortedNames("postgres-roles", "mysql-roles"), "tags", 1, "addons")
		}, signing.ErrSnapshotTags, "sorted"},
		{"a tag that is a string", func(o signing.Object) signing.Value { return set(o, S("dev"), "tags", 0) }, signing.ErrValueKind, "tags[0]"},
	})
}

// folder is one entry of shared_folders, with the members given after path,
// group and gid.
func folder(path, group string, gid int64, more ...signing.Member) signing.Object {
	return append(signing.Object{{Name: "gid", Value: I(gid)}, {Name: "group", Value: S(group)}, {Name: "path", Value: S(path)}}, more...)
}

func TestSnapshotSharedFolders(t *testing.T) {
	ro := []signing.Member{{Name: "read_only_for", Value: S("ml-readers")}, {Name: "read_only_gid", Value: I(40112)}}
	mount := signing.Member{Name: "needs_mount", Value: S("/data")}
	with := func(entries ...signing.Value) func(o signing.Object) signing.Value {
		return func(o signing.Object) signing.Value {
			return set(o, signing.Array(entries), "tags", 1, "shared_folders")
		}
	}
	sixteen := make([]signing.Value, 0, 17)
	for i := range 17 {
		sixteen = append(sixteen, folder(fmt.Sprintf("/data/f%02d", i), "ml-research", 40107))
	}
	runSnapCases(t, []snapCase{
		{"one folder", with(folder("/data/ml-research", "ml-research", 40107)), nil, ""},
		{"with needs_mount and read_only_for", with(folder("/data/ml-research", "ml-research", 40107, append(ro, mount)...)), nil, ""},
		{"a folder that is the mount", with(folder("/data/ml", "ml-research", 40107, signing.Member{Name: "needs_mount", Value: S("/data/ml")})), nil, ""},
		{"sixteen folders", with(sixteen[:16]...), nil, ""},
		{"seventeen folders", with(sixteen...), signing.ErrSnapshotTags, "1 to 16"},
		{"an empty list", with(), signing.ErrSnapshotTags, "left out"},
		{"on a delegated tag", func(o signing.Object) signing.Value {
			return set(o, signing.Array{folder("/data/x", "ml-research", 40107)}, "tags", 0, "shared_folders")
		}, signing.ErrMembers, "shared_folders"},
		{"on an admin-only tag", func(o signing.Object) signing.Value {
			return set(o, signing.Array{folder("/data/x", "ml-research", 40107)}, "tags", 2, "shared_folders")
		}, signing.ErrSnapshotTags, "admin_only"},
		{"under /home", with(folder("/home/ml", "ml-research", 40107)), signing.ErrSnapshotTags, "/data, /srv"},
		{"a root itself", with(folder("/data", "ml-research", 40107)), signing.ErrSnapshotTags, "not one of them itself"},
		{"with ..", with(folder("/data/../etc", "ml-research", 40107)), signing.ErrSnapshotTags, "normal form"},
		{"out of order", with(folder("/srv/b", "ml-research", 40107), folder("/data/a", "ml-research", 40107)), signing.ErrSnapshotTags, "sorted by path"},
		{"twice", with(folder("/data/a", "ml-research", 40107), folder("/data/a", "ml-research", 40107)), signing.ErrSnapshotTags, "sorted by path"},
		{"one inside another", with(folder("/data/a", "ml-research", 40107), folder("/data/a/b", "ml-research", 40107)), signing.ErrSnapshotTags, "inside"},
		{"a sibling with a longer name", with(folder("/data/a", "ml-research", 40107), folder("/data/a-b", "ml-research", 40107)), nil, ""},
		{"a GID outside the range", with(folder("/data/a", "ml-research", 40099)), signing.ErrSnapshotTags, "40100-59999"},
		{"a group that is no name", with(folder("/data/a", "ML", 40107)), signing.ErrSnapshotTags, "group"},
		{"no gid", with(signing.Object{{Name: "group", Value: S("ml-research")}, {Name: "path", Value: S("/data/a")}}), signing.ErrMembers, "gid"},
		{"read_only_for without its GID", with(folder("/data/a", "ml-research", 40107, ro[0])), signing.ErrSnapshotTags, "both or neither"},
		{"read-only for its own group", with(folder("/data/a", "ml-research", 40107,
			signing.Member{Name: "read_only_for", Value: S("ml-research")}, signing.Member{Name: "read_only_gid", Value: I(40107)})), signing.ErrSnapshotTags, "own group"},
		{"needs_mount below the folder", with(folder("/data/a", "ml-research", 40107, signing.Member{Name: "needs_mount", Value: S("/data/a/b")})), signing.ErrSnapshotTags, "above it"},
		{"a member C2 does not give", with(folder("/data/a", "ml-research", 40107, signing.Member{Name: "mode", Value: I(504)})), signing.ErrMembers, "mode"},
	})
}

// A snapshot with shared folders is written and read back the same.
func TestSnapshotSharedFoldersRoundTrip(t *testing.T) {
	s, err := signing.ParseSnapshot(readSnapshotFile(t, "example.json"))
	if err != nil {
		t.Fatal(err)
	}
	s.Tags[1].SharedFolders = []signing.SharedFolder{
		{Path: "/data/ml-research", Group: "ml-research", GID: 40107, NeedsMount: "/data", ReadOnlyFor: "ml-readers", ReadOnlyGID: 40112},
		{Path: "/scratch/ml", Group: "ml-research", GID: 40107},
	}
	payload, err := s.Payload()
	if err != nil {
		t.Fatal(err)
	}
	back, err := signing.ParseSnapshot(payload)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back.Tags[1].SharedFolders, s.Tags[1].SharedFolders) {
		t.Errorf("got %+v", back.Tags[1].SharedFolders)
	}
	if !strings.Contains(string(payload), `"shared_folders":[{"gid":40107,"group":"ml-research","needs_mount":"/data","path":"/data/ml-research","read_only_for":"ml-readers","read_only_gid":40112},`) {
		t.Errorf("the payload: %s", payload)
	}
}

func TestSnapshotAdminAccounts(t *testing.T) {
	accounts := func(o signing.Object) signing.Array { return get(o, "admin_accounts").(signing.Array) }
	key := func(name, typ string) S { return S(loginKeys(t, name, typ)[0].String()) }
	runSnapCases(t, []snapCase{
		{"out of order", func(o signing.Object) signing.Value {
			a := accounts(o)
			return set(o, signing.Array{a[1], a[0], a[2]}, "admin_accounts")
		}, signing.ErrAdminAccounts, "sorted by name"},
		{"a name without -admin", func(o signing.Object) signing.Value { return set(o, S("priya"), "admin_accounts", 0, "name") }, signing.ErrAdminAccounts, "-admin"},
		{"a name of a username that ends in -admin", func(o signing.Object) signing.Value {
			return set(o, S("priya-admin-admin"), "admin_accounts", 0, "name")
		}, signing.ErrAdminAccounts, "priya-admin-admin"},
		// C2, Identity: "A host rejects a snapshot with an admin account
		// name that starts with bunkhouse- or systemd-, such as
		// systemd-admin."
		{"systemd-admin", func(o signing.Object) signing.Value { return set(o, S("systemd-admin"), "admin_accounts", 2, "name") }, signing.ErrAdminAccounts, "systemd-"},
		{"bunkhouse-admin", func(o signing.Object) signing.Value {
			return set(o, S("bunkhouse-admin"), "admin_accounts", 0, "name")
		}, signing.ErrAdminAccounts, "bunkhouse-"},
		{"systemd-x-admin", func(o signing.Object) signing.Value {
			return set(o, S("systemd-x-admin"), "admin_accounts", 2, "name")
		}, signing.ErrAdminAccounts, "systemd-"},
		{"a name that holds systemd- further in", func(o signing.Object) signing.Value {
			return set(o, S("sarah-systemd-admin"), "admin_accounts", 1, "name")
		}, nil, ""},
		{"bunkhouse-x-admin", func(o signing.Object) signing.Value {
			return set(o, S("bunkhouse-x-admin"), "admin_accounts", 0, "name")
		}, signing.ErrAdminAccounts, "bunkhouse-"},
		{"an unknown member", func(o signing.Object) signing.Value { return set(o, S("/bin/zsh"), "admin_accounts", 0, "shell") }, signing.ErrMembers, "shell"},
		{"uid 24999", func(o signing.Object) signing.Value { return set(o, I(24999), "admin_accounts", 0, "uid") }, signing.ErrAdminAccounts, "25000-39999"},
		{"uid 40000", func(o signing.Object) signing.Value { return set(o, I(40000), "admin_accounts", 0, "uid") }, signing.ErrAdminAccounts, "25000-39999"},
		{"uid 25000", func(o signing.Object) signing.Value { return set(o, I(25000), "admin_accounts", 0, "uid") }, nil, ""},
		{"uid 39999", func(o signing.Object) signing.Value { return set(o, I(39999), "admin_accounts", 0, "uid") }, nil, ""},
		{"two accounts with one uid", func(o signing.Object) signing.Value { return set(o, I(25007), "admin_accounts", 2, "uid") }, signing.ErrAdminAccounts, `uid of "priya-admin"`},
		{"since 0", func(o signing.Object) signing.Value { return set(o, I(0), "admin_accounts", 0, "since") }, signing.ErrAdminAccounts, "since"},
		// C2, fixtures: "a snapshot with a since above its own policy_serial".
		{"since above the policy_serial", func(o signing.Object) signing.Value { return set(o, I(19), "admin_accounts", 0, "since") }, signing.ErrAdminAccounts, "policy_serial 18"},
		{"since equal to the policy_serial", func(o signing.Object) signing.Value { return set(o, I(18), "admin_accounts", 0, "since") }, nil, ""},
		{"no keys", func(o signing.Object) signing.Value { return set(o, signing.Array{}, "admin_accounts", 0, "keys") }, signing.ErrAdminAccounts, "1 to 8"},
		{"nine keys", func(o signing.Object) signing.Value {
			var keys []string
			for i := range 9 {
				keys = append(keys, loginKeys(t, fmt.Sprintf("many%d", i), sshsig.KeyTypeEd25519)[0].String())
			}
			return set(o, sortedNames(sortStrings(keys)...), "admin_accounts", 0, "keys")
		}, signing.ErrAdminAccounts, "1 to 8"},
		{"a plain ssh-ed25519 key", func(o signing.Object) signing.Value {
			return set(o, signing.Array{key("plain", sshsig.KeyTypeEd25519)}, "admin_accounts", 0, "keys")
		}, nil, ""},
		{"an RSA key", func(o signing.Object) signing.Value {
			return set(o, signing.Array{S("ssh-rsa " + signing.EncodeBase64(sshString([]byte("ssh-rsa"))))}, "admin_accounts", 0, "keys")
		}, signing.ErrAdminAccounts, "keys[0]"},
		{"a key with a comment", func(o signing.Object) signing.Value {
			return set(o, signing.Array{S(string(get(o, "admin_accounts", 0, "keys", 0).(S)) + " priya@laptop")}, "admin_accounts", 0, "keys")
		}, signing.ErrAdminAccounts, "keys[0]"},
		{"a key of small order", func(o signing.Object) signing.Value {
			blob := append(sshString([]byte(sshsig.KeyTypeEd25519)), sshString(make([]byte, 32))...)
			return set(o, signing.Array{S(sshsig.KeyTypeEd25519 + " " + signing.EncodeBase64(blob))}, "admin_accounts", 0, "keys")
		}, signing.ErrAdminKeySmallOrder, "small order"},
		{"keys out of order", func(o signing.Object) signing.Value {
			k := get(o, "admin_accounts", 2, "keys").(signing.Array)
			return set(o, signing.Array{k[1], k[0]}, "admin_accounts", 2, "keys")
		}, signing.ErrAdminAccounts, "sorted"},
		{"one key under two accounts", func(o signing.Object) signing.Value {
			return set(o, get(o, "admin_accounts", 1, "keys"), "admin_accounts", 0, "keys")
		}, signing.ErrAdminAccounts, `also a key of "priya-admin"`},
		{"a key that is a number", func(o signing.Object) signing.Value { return set(o, signing.Array{I(1)}, "admin_accounts", 0, "keys") }, signing.ErrValueKind, "keys[0]"},
		{"no dotfiles member", func(o signing.Object) signing.Value { return drop(o, "admin_accounts", 0, "dotfiles") }, signing.ErrMembers, "dotfiles"},
		{"a dotfile path with ..", func(o signing.Object) signing.Value {
			return set(o, S("../.bashrc"), "admin_accounts", 2, "dotfiles", 0, "path")
		}, signing.ErrAdminAccounts, ".."},
		{"an absolute dotfile path", func(o signing.Object) signing.Value {
			return set(o, S("/etc/sudoers"), "admin_accounts", 2, "dotfiles", 0, "path")
		}, signing.ErrAdminAccounts, "relative"},
		{"a dotfile path with an empty segment", func(o signing.Object) signing.Value {
			return set(o, S(".config//x"), "admin_accounts", 2, "dotfiles", 0, "path")
		}, signing.ErrAdminAccounts, "relative"},
		{"a dotfile path of nine segments", func(o signing.Object) signing.Value {
			return set(o, S("a/b/c/d/e/f/g/h/i"), "admin_accounts", 2, "dotfiles", 0, "path")
		}, signing.ErrAdminAccounts, "9 segments"},
		{"a dotfile path of eight segments", func(o signing.Object) signing.Value {
			return set(o, S("a/b/c/d/e/f/g/h"), "admin_accounts", 2, "dotfiles", 0, "path")
		}, nil, ""},
		{"a dotfile path with a space", func(o signing.Object) signing.Value {
			return set(o, S("my file"), "admin_accounts", 2, "dotfiles", 0, "path")
		}, signing.ErrAdminAccounts, "character"},
		{"a segment of 65 characters", func(o signing.Object) signing.Value {
			return set(o, S(strings.Repeat("a", 65)), "admin_accounts", 2, "dotfiles", 0, "path")
		}, signing.ErrAdminAccounts, "1 to 64"},
		// C2: "neither .ssh/authorized_keys nor .ssh/authorized_keys2".
		{"authorized_keys", func(o signing.Object) signing.Value {
			return set(o, S(".ssh/authorized_keys"), "admin_accounts", 2, "dotfiles", 0, "path")
		}, signing.ErrAdminAccounts, `".ssh/authorized_keys"`},
		{"authorized_keys2", func(o signing.Object) signing.Value {
			return set(o, S(".ssh/authorized_keys2"), "admin_accounts", 2, "dotfiles", 0, "path")
		}, signing.ErrAdminAccounts, `".ssh/authorized_keys2"`},
		{"authorized_keys beside .bashrc", func(o signing.Object) signing.Value {
			f := get(o, "admin_accounts", 2, "dotfiles", 0)
			return set(o, signing.Array{f, set(f, S(".ssh/authorized_keys"), "path")}, "admin_accounts", 2, "dotfiles")
		}, signing.ErrAdminAccounts, "dotfiles[1].path"},
		{"other files under .ssh", func(o signing.Object) signing.Value {
			f := get(o, "admin_accounts", 2, "dotfiles", 0)
			return set(o, signing.Array{
				set(f, S(".ssh/authorized_keys.d"), "path"),
				set(f, S(".ssh/authorized_keys3"), "path"),
				set(f, S(".ssh/config"), "path"),
				set(f, S("authorized_keys"), "path"),
			}, "admin_accounts", 2, "dotfiles")
		}, nil, ""},
		{"mode 0600", func(o signing.Object) signing.Value {
			return set(o, I(0o600), "admin_accounts", 2, "dotfiles", 0, "mode")
		}, signing.ErrAdminAccounts, "420 or 493"},
		{"mode 493", func(o signing.Object) signing.Value {
			return set(o, I(493), "admin_accounts", 2, "dotfiles", 0, "mode")
		}, nil, ""},
		{"a hash in capitals", func(o signing.Object) signing.Value {
			return set(o, S(strings.ToUpper(string(get(o, "admin_accounts", 2, "dotfiles", 0, "hash").(S)))), "admin_accounts", 2, "dotfiles", 0, "hash")
		}, signing.ErrAdminAccounts, "hash"},
		{"two dotfiles out of order", func(o signing.Object) signing.Value {
			f := get(o, "admin_accounts", 2, "dotfiles", 0)
			return set(o, signing.Array{f, set(f, S(".bash"), "path")}, "admin_accounts", 2, "dotfiles")
		}, signing.ErrAdminAccounts, "sorted by path"},
		{"one dotfile twice", func(o signing.Object) signing.Value {
			f := get(o, "admin_accounts", 2, "dotfiles", 0)
			return set(o, signing.Array{f, f}, "admin_accounts", 2, "dotfiles")
		}, signing.ErrAdminAccounts, "sorted by path"},
		{"thirty-three dotfiles", func(o signing.Object) signing.Value {
			f := get(o, "admin_accounts", 2, "dotfiles", 0)
			var files signing.Array
			for i := range 33 {
				files = append(files, set(f, S(fmt.Sprintf("f%02d", i)), "path"))
			}
			return set(o, files, "admin_accounts", 2, "dotfiles")
		}, signing.ErrAdminAccounts, "over the limit of 32"},
		{"a dotfile with an unknown member", func(o signing.Object) signing.Value {
			return set(o, S("x"), "admin_accounts", 2, "dotfiles", 0, "content")
		}, signing.ErrMembers, "content"},
	})
}

// sortStrings returns list sorted.
func sortStrings(list []string) []string {
	out := append([]string(nil), list...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func TestSnapshotSecrets(t *testing.T) {
	secrets := func(o signing.Object) signing.Array { return get(o, "secrets").(signing.Array) }
	runSnapCases(t, []snapCase{
		{"out of order", func(o signing.Object) signing.Value {
			s := secrets(o)
			return set(o, signing.Array{s[1], s[0], s[2]}, "secrets")
		}, signing.ErrSnapshotSecrets, "sorted by name"},
		{"a name with a dot", func(o signing.Object) signing.Value { return set(o, S("hf.token"), "secrets", 1, "name") }, signing.ErrSnapshotSecrets, "hf.token"},
		{"generation 0", func(o signing.Object) signing.Value { return set(o, I(0), "secrets", 1, "generation") }, signing.ErrSnapshotSecrets, "at least 1"},
		{"no tags", func(o signing.Object) signing.Value { return set(o, signing.Array{}, "secrets", 1, "tags") }, signing.ErrSnapshotSecrets, "1 or more"},
		{"a tag not in tags", func(o signing.Object) signing.Value { return set(o, sortedNames("cpu"), "secrets", 1, "tags") }, signing.ErrSnapshotSecrets, "not in tags"},
		{"tags of both kinds", func(o signing.Object) signing.Value { return set(o, sortedNames("dev", "gpu"), "secrets", 1, "tags") }, nil, ""},
		{"tags out of order", func(o signing.Object) signing.Value { return set(o, sortedNames("gpu", "dev"), "secrets", 1, "tags") }, signing.ErrSnapshotSecrets, "sorted"},
		{"readers signed", func(o signing.Object) signing.Value { return set(o, S("signed"), "secrets", 2, "readers") }, signing.ErrSnapshotSecrets, "reserved"},
		{"readers everyone", func(o signing.Object) signing.Value { return set(o, S("everyone"), "secrets", 2, "readers") }, signing.ErrSnapshotSecrets, "root or group"},
		{"a root secret with a group", func(o signing.Object) signing.Value { return set(o, S("ml-research"), "secrets", 2, "group") }, signing.ErrSnapshotSecrets, "has group"},
		{"a root secret with a gid", func(o signing.Object) signing.Value { return set(o, I(40107), "secrets", 2, "gid") }, signing.ErrSnapshotSecrets, "has gid"},
		{"a root secret with env_var", func(o signing.Object) signing.Value { return set(o, S("DEPLOY_KEY"), "secrets", 2, "env_var") }, signing.ErrSnapshotSecrets, "has env_var"},
		{"a root secret with home_link", func(o signing.Object) signing.Value { return set(o, S(".ssh/deploy"), "secrets", 2, "home_link") }, signing.ErrSnapshotSecrets, "has home_link"},
		{"a group secret without gid", func(o signing.Object) signing.Value { return drop(o, "secrets", 1, "gid") }, signing.ErrSnapshotSecrets, "lacks group or gid"},
		{"a group secret without group", func(o signing.Object) signing.Value { return drop(o, "secrets", 1, "group") }, signing.ErrSnapshotSecrets, "lacks group or gid"},
		{"a group made root", func(o signing.Object) signing.Value {
			return drop(drop(drop(set(o, S("root"), "secrets", 1, "readers"), "secrets", 1, "group"), "secrets", 1, "gid"), "secrets", 1, "env_var")
		}, nil, ""},
		{"a group ending in -admin", func(o signing.Object) signing.Value { return set(o, S("ml-admin"), "secrets", 1, "group") }, signing.ErrSnapshotSecrets, "-admin"},
		{"gid 40099", func(o signing.Object) signing.Value { return set(o, I(40099), "secrets", 1, "gid") }, signing.ErrSnapshotSecrets, "40100-59999"},
		{"gid 60000", func(o signing.Object) signing.Value { return set(o, I(60000), "secrets", 1, "gid") }, signing.ErrSnapshotSecrets, "40100-59999"},
		{"gid as a string", func(o signing.Object) signing.Value { return set(o, S("40107"), "secrets", 1, "gid") }, signing.ErrValueKind, "gid"},
		{"env_var PATH", func(o signing.Object) signing.Value { return set(o, S("PATH"), "secrets", 1, "env_var") }, signing.ErrSnapshotSecrets, "PATH"},
		{"env_var LD_PRELOAD", func(o signing.Object) signing.Value { return set(o, S("LD_PRELOAD"), "secrets", 1, "env_var") }, signing.ErrSnapshotSecrets, "LD_"},
		{"env_var in small letters", func(o signing.Object) signing.Value { return set(o, S("hf_token"), "secrets", 1, "env_var") }, signing.ErrSnapshotSecrets, "capital"},
		{"env_var starting with a digit", func(o signing.Object) signing.Value { return set(o, S("1TOKEN"), "secrets", 1, "env_var") }, signing.ErrSnapshotSecrets, "capital"},
		{"env_var of 65 characters", func(o signing.Object) signing.Value {
			return set(o, S(strings.Repeat("A", 65)), "secrets", 1, "env_var")
		}, signing.ErrSnapshotSecrets, "1 to 64"},
		{"env_var empty", func(o signing.Object) signing.Value { return set(o, S(""), "secrets", 1, "env_var") }, signing.ErrSnapshotSecrets, "1 to 64"},
		{"env_var _X9", func(o signing.Object) signing.Value { return set(o, S("_X9"), "secrets", 1, "env_var") }, nil, ""},
		{"home_link of five segments", func(o signing.Object) signing.Value { return set(o, S("a/b/c/d/e"), "secrets", 0, "home_link") }, signing.ErrSnapshotSecrets, "5 segments"},
		{"home_link of four segments", func(o signing.Object) signing.Value { return set(o, S("a/b/c/d"), "secrets", 0, "home_link") }, nil, ""},
		{"home_link with ..", func(o signing.Object) signing.Value { return set(o, S("../x"), "secrets", 0, "home_link") }, signing.ErrSnapshotSecrets, "relative"},
		{"home_link empty", func(o signing.Object) signing.Value { return set(o, S(""), "secrets", 0, "home_link") }, signing.ErrSnapshotSecrets, "relative"},
		{"a service that is not a .service", func(o signing.Object) signing.Value {
			return set(o, sortedNames("model-server.socket"), "secrets", 2, "services")
		}, signing.ErrSnapshotSecrets, ".service"},
		{"a service with a slash", func(o signing.Object) signing.Value {
			return set(o, sortedNames("a/b.service"), "secrets", 2, "services")
		}, signing.ErrSnapshotSecrets, "unit name"},
		{"a service named .service", func(o signing.Object) signing.Value { return set(o, sortedNames(".service"), "secrets", 2, "services") }, signing.ErrSnapshotSecrets, "1 to 200"},
		{"a service of 200 characters and .service", func(o signing.Object) signing.Value {
			return set(o, sortedNames(strings.Repeat("a", 200)+".service"), "secrets", 2, "services")
		}, nil, ""},
		{"a service of 201 characters and .service", func(o signing.Object) signing.Value {
			return set(o, sortedNames(strings.Repeat("a", 201)+".service"), "secrets", 2, "services")
		}, signing.ErrSnapshotSecrets, "1 to 200"},
		{"a templated service", func(o signing.Object) signing.Value {
			return set(o, sortedNames("worker@1.service"), "secrets", 2, "services")
		}, nil, ""},
		{"services on a group secret", func(o signing.Object) signing.Value {
			return set(o, sortedNames("x.service"), "secrets", 1, "services")
		}, nil, ""},
		{"seventeen services", func(o signing.Object) signing.Value {
			return set(o, counted(17, func(i int) string { return fmt.Sprintf("s%02d.service", i) }), "secrets", 2, "services")
		}, signing.ErrSnapshotSecrets, "over the limit of 16"},
		{"services out of order", func(o signing.Object) signing.Value {
			return set(o, sortedNames("b.service", "a.service"), "secrets", 2, "services")
		}, signing.ErrSnapshotSecrets, "sorted"},
		{"restart always", func(o signing.Object) signing.Value { return set(o, S("always"), "secrets", 2, "restart") }, signing.ErrSnapshotSecrets, "manual or auto"},
		{"no restart", func(o signing.Object) signing.Value { return drop(o, "secrets", 2, "restart") }, signing.ErrMembers, "restart"},
		{"an unknown member", func(o signing.Object) signing.Value { return set(o, S("x"), "secrets", 2, "scope") }, signing.ErrMembers, "scope"},
		{"a secret that is a string", func(o signing.Object) signing.Value { return set(o, S("x"), "secrets", 2) }, signing.ErrValueKind, "secrets[2]"},
		{"readers as a number", func(o signing.Object) signing.Value { return set(o, I(0), "secrets", 2, "readers") }, signing.ErrValueKind, "readers"},
	})
}

func TestSnapshotRevokedApprovals(t *testing.T) {
	const a, b = "apr-01jf3k9t7q2m8x4v6b0n5c1d2e", "apr-01jf3k9t7q2m8x4v6b0n5c1d2f"
	runSnapCases(t, []snapCase{
		{"two ids", func(o signing.Object) signing.Value { return set(o, sortedNames(a, b), "revoked_approvals") }, nil, ""},
		{"out of order", func(o signing.Object) signing.Value { return set(o, sortedNames(b, a), "revoked_approvals") }, signing.ErrRevokedApprovals, "sorted"},
		{"a duplicate", func(o signing.Object) signing.Value { return set(o, sortedNames(a, a), "revoked_approvals") }, signing.ErrRevokedApprovals, "no duplicates"},
		{"an i, which Crockford's base32 leaves out", func(o signing.Object) signing.Value {
			return set(o, sortedNames("apr-01jf3k9t7q2m8x4v6b0n5c1d2i"), "revoked_approvals")
		}, signing.ErrRevokedApprovals, "Crockford"},
		{"one character short", func(o signing.Object) signing.Value { return set(o, sortedNames(a[:len(a)-1]), "revoked_approvals") }, signing.ErrRevokedApprovals, "Crockford"},
		{"a number", func(o signing.Object) signing.Value { return set(o, signing.Array{I(1)}, "revoked_approvals") }, signing.ErrValueKind, "revoked_approvals[0]"},
	})
}

// Payload writes what ParseSnapshot reads: for every snapshot of the vector,
// Payload of the parse is the bytes again.
func TestSnapshotRoundTrip(t *testing.T) {
	for _, name := range []string{"first.json", "example.json"} {
		payload := readSnapshotFile(t, name)
		s, err := signing.ParseSnapshot(payload)
		if err != nil {
			t.Fatal(err)
		}
		again, err := s.Payload()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(again, payload) {
			t.Errorf("%s: Payload does not give back the bytes", name)
		}
	}
}

// Payload refuses a snapshot that a host would refuse, and what it cannot
// write: no tool signs bytes a host rejects.
func TestSnapshotPayloadRefuses(t *testing.T) {
	head, prev := headHash(t), signing.HashOf([]byte("17"))
	for _, c := range []struct {
		name   string
		change func(s *signing.Snapshot)
		want   error
	}{
		{"a prev in the first snapshot", func(s *signing.Snapshot) { s.PolicySerial = 1 }, signing.ErrSnapshotPrev},
		{"no prev in 18", func(s *signing.Snapshot) { s.Prev = signing.Hash{} }, signing.ErrSnapshotPrev},
		{"a delegated tag with admin_only", func(s *signing.Snapshot) { s.Tags[0].AdminOnly = true }, signing.ErrMembers},
		{"a delegated tag with add-ons", func(s *signing.Snapshot) { s.Tags[0].Addons = []string{"mysql-roles"} }, signing.ErrMembers},
		{"a root secret with a group", func(s *signing.Snapshot) { s.Secrets[2].Group = "ml" }, signing.ErrSnapshotSecrets},
		{"a root secret with a gid", func(s *signing.Snapshot) { s.Secrets[2].GID = 40200 }, signing.ErrSnapshotSecrets},
		{"a group secret with no group", func(s *signing.Snapshot) { s.Secrets[0].Group = "" }, signing.ErrSnapshotSecrets},
		{"a root secret with an env_var", func(s *signing.Snapshot) { s.Secrets[2].EnvVar = "X" }, signing.ErrSnapshotSecrets},
		{"a negative signed_at", func(s *signing.Snapshot) { s.SignedAt = -1 }, signing.ErrPayload},
		{"a tag of no kind", func(s *signing.Snapshot) { s.Tags[0].Kind = "" }, signing.ErrSnapshotTags},
		{"hosts out of order", func(s *signing.Snapshot) { s.Hosts[0], s.Hosts[1] = s.Hosts[1], s.Hosts[0] }, signing.ErrSnapshotHosts},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := example(t, prev, head)
			c.change(s)
			payload, err := s.Payload()
			if !errors.Is(err, c.want) || payload != nil {
				t.Errorf("got %v and %d bytes, want %v", err, len(payload), c.want)
			}
		})
	}
	// A delegated tag that carries nothing more is written with name and
	// kind only.
	s := example(t, prev, head)
	payload, err := s.Payload()
	if err != nil || !bytes.Contains(payload, []byte(`{"kind":"delegated","name":"dev"}`)) {
		t.Errorf("the delegated tag: %v", err)
	}
}

// Every admin account's keys are of the login types, plain keys too: the
// test-support software key signs with each.
func TestSnapshotLoginKeyTypes(t *testing.T) {
	head, prev := headHash(t), signing.HashOf([]byte("17"))
	s := example(t, prev, head)
	var keys []*sshsig.PublicKey
	for i, typ := range []string{sshsig.KeyTypeEd25519SK, sshsig.KeyTypeECDSASK, sshsig.KeyTypeEd25519, sshsig.KeyTypeECDSA} {
		keys = append(keys, sshsigtest.NewSoftKeyFromSeed(t, typ, "ssh:", fmt.Sprintf("types/%d", i)).Public())
	}
	sortKeys(keys)
	s.AdminAccounts[1].Keys = keys
	got := finish(t, s)
	if len(got.AdminAccounts[1].Keys) != 4 {
		t.Errorf("%d keys", len(got.AdminAccounts[1].Keys))
	}
}

func sortKeys(keys []*sshsig.PublicKey) {
	for i := range keys {
		for j := i + 1; j < len(keys); j++ {
			if keys[j].String() < keys[i].String() {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
}

// Every value of the example, replaced by a value of another kind, is
// refused: an object where the table says array, a string where it says
// integer, and so on, at every depth.
func TestSnapshotEveryValueKind(t *testing.T) {
	good := readSnapshotFile(t, "example.json")
	root := snapTree(t, good)
	var paths [][]any
	var walk func(v signing.Value, path []any)
	walk = func(v signing.Value, path []any) {
		if len(path) > 0 {
			paths = append(paths, slices.Clone(path))
		}
		switch v := v.(type) {
		case signing.Object:
			for _, m := range v {
				walk(m.Value, append(path, m.Name))
			}
		case signing.Array:
			for i, e := range v {
				walk(e, append(path, i))
			}
		}
	}
	walk(root, nil)
	other := func(v signing.Value) signing.Value {
		switch v.(type) {
		case signing.String:
			return I(1)
		case signing.Int:
			return S("1")
		case signing.Bool:
			return S("true")
		case signing.Array:
			return signing.Object{}
		case signing.Object:
			return signing.Array{}
		}
		return I(1)
	}
	for _, path := range paths {
		t.Run(fmt.Sprint(path...), func(t *testing.T) {
			payload := bytesOf(t, set(root, other(get(root, path...)), path...))
			s, err := signing.ParseSnapshot(payload)
			if err == nil || s != nil {
				t.Fatalf("got %v", err)
			}
			if !errors.Is(err, signing.ErrValueKind) && !errors.Is(err, signing.ErrMembers) {
				t.Errorf("got %v, want the wrong kind of value", err)
			}
			checkMessage(t, err)
		})
	}
}
