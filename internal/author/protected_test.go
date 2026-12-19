package author

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/build/history/dirhistory"
	"bunkhouse.io/internal/build/location/dirloc"
	"bunkhouse.io/internal/build/publish"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/signing/sshsig/sshsigtest"
)

// protectedOrg is an organisation that init started, with tim (and priya
// when asked for) as admins, and a proposed change on top of it: the
// first-login example, the protected tag inference with the host inf-1,
// and people/admin-keys/tim.pub, which registers tim-admin.
type protectedOrg struct {
	t          *testing.T
	w          *world
	tim, priya string // the paths of their signing keys
	dir, base  string // the change, and the accepted policy
	first      signing.Anchor
	bundleKey  ed25519.PrivateKey // build-1
}

// infHost is inf-1's entry in machines/enrolled.yaml.
func infHost(t *testing.T, name string) string {
	t.Helper()
	sum := sha256.Sum256([]byte("bunkhouse test host key: " + name))
	pub := ed25519.NewKeyFromSeed(sum[:]).Public().(ed25519.PublicKey)
	recipient := map[string]string{
		"inf-1": "age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj",
		"inf-2": "age19ljhmg68e43yx9fgm2k9lwefquc0la5y4lzvlshdjzv47kxt8d6qr9vf4p",
	}[name]
	return "  " + name + ":\n    host_key: \"ed25519:" + signing.EncodeBase64(pub) + "\"\n    age_recipient: " + recipient +
		"\n    tags: [tag:inference]\n    enrolled_at: 2026-12-17T09:30:00Z\n"
}

func newProtectedOrg(t *testing.T, quorum string, withPriya bool) *protectedOrg {
	t.Helper()
	w := newWorld(t)
	o := &protectedOrg{t: t, w: w, tim: w.key("tim", sshsig.KeyTypeEd25519), dir: filepath.Join(t.TempDir(), "policy")}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	o.bundleKey = priv
	args := []string{"init", "--dir", o.dir, "--admin", "tim=" + o.tim, "--key", o.tim, "--bundle-key", "build-1=" + signing.EncodeBase64(pub), "--yes"}
	if withPriya {
		o.priya = w.key("priya", sshsig.KeyTypeEd25519)
		args = append(args, "--admin", "priya="+o.priya)
	}
	if quorum != "" {
		args = append(args, "--quorum", quorum)
	}
	r := w.must(w.run("tim", "", initCommand, args...))
	if withPriya && (strings.HasPrefix(quorum, "2") || strings.Contains(quorum, ",2,")) {
		r = w.must(w.run("priya", "", initCommand, "init", "--cosign", "--dir", o.dir, "--key", o.priya, "--yes"))
	}
	o.first = w.printedAnchor(r)
	o.base = copyDir(t, o.dir)
	addFirstLogin(t, o.dir)
	o.write("machines/inference.yaml", "schema: 1\nkind: protected\n")
	o.appendTo("machines/enrolled.yaml", infHost(t, "inf-1"))
	o.write("people/admin-keys/tim.pub", accountKey(t, "tim-admin")+" tim@laptop\n")
	return o
}

// accountKey is a login key for an admin account, the same on every run.
func accountKey(t *testing.T, name string) string {
	return sshsigtest.NewSoftKeyFromSeed(t, sshsig.KeyTypeEd25519, "", "account/"+name).Public().String()
}

func (o *protectedOrg) write(name, data string) {
	o.t.Helper()
	path := filepath.Join(o.dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		o.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		o.t.Fatal(err)
	}
}

func (o *protectedOrg) appendTo(name, data string) {
	o.t.Helper()
	old, err := os.ReadFile(filepath.Join(o.dir, name))
	if err != nil {
		o.t.Fatal(err)
	}
	o.write(name, string(old)+data)
}

// run runs a command on the change as admin, from the base.
func (o *protectedOrg) run(admin string, command string, args ...string) result {
	o.t.Helper()
	key := map[string]string{"tim": o.tim, "priya": o.priya}[admin]
	all := append([]string{command, "--base", o.base, "--dir", o.dir, "--key", key, "--yes", "--anchor", o.first.String()}, args...)
	return o.w.run(admin, "", map[string]func(deps) cli.Command{"sign": signCommand, "approve": approveCommand}[command], all...)
}

// accept makes the change the accepted policy.
func (o *protectedOrg) accept() { o.base = copyDir(o.t, o.dir) }

// head is the last record of the change's chain.
func (o *protectedOrg) head() *signing.SignedRecord {
	o.t.Helper()
	files := readDir(o.t, o.dir)
	r, err := signing.ParseSignedRecord(files.chain[len(files.chain)-1])
	if err != nil {
		o.t.Fatal(err)
	}
	return r
}

// snapshot is the change's snapshot.
func (o *protectedOrg) snapshot() *signing.Snapshot {
	o.t.Helper()
	s, err := signing.ParseSnapshot(readDir(o.t, o.dir).snapshot.Payload)
	if err != nil {
		o.t.Fatal(err)
	}
	return s
}

// tickets are the approval ids of the ticket files in the change.
func (o *protectedOrg) tickets() []string {
	o.t.Helper()
	entries, _ := os.ReadDir(filepath.Join(o.dir, "approvals"))
	var ids []string
	for _, e := range entries {
		if id, ok := strings.CutSuffix(e.Name(), ".json"); ok {
			ids = append(ids, id)
		}
	}
	return ids
}

// ticket reads the change's ticket file for id.
func (o *protectedOrg) ticket(id string) (*signing.Ticket, signing.Envelope) {
	o.t.Helper()
	data, err := os.ReadFile(filepath.Join(o.dir, "approvals", id+".json"))
	if err != nil {
		o.t.Fatal(err)
	}
	e, err := signed.ReadTicket(data)
	if err != nil {
		o.t.Fatal(err)
	}
	t, err := signing.WellFormedTicket(e)
	if err != nil {
		o.t.Fatal(err)
	}
	return t, e
}

// newTicket approves and returns the id of the one ticket file it wrote.
func (o *protectedOrg) newTicket(admin string, args ...string) (string, result) {
	o.t.Helper()
	before := o.tickets()
	r := o.w.must(o.run(admin, "approve", args...))
	for _, id := range o.tickets() {
		if !slices.Contains(before, id) {
			return id, r
		}
	}
	o.t.Fatalf("approve wrote no ticket file:\n%s", r.stdout)
	return "", r
}

func wantIn(t *testing.T, what, got string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("%s does not say %q:\n%s", what, w, got)
		}
	}
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// zeroes is a random source that gives only zero bytes.
type zeroes struct{}

func (zeroes) Read(b []byte) (int, error) {
	clear(b)
	return len(b), nil
}

// remembered finds a snapshot among those tim's tools have verified.
func (o *protectedOrg) remembered(h signing.Hash) ([]byte, bool) {
	return o.w.store("tim").Find(o.first.OrgID, h)
}

// sign --reinstate sets since to the new policy_serial, and refuses an
// account whose owner the files show as not active. A co-signer accepts the
// reinstatement.
func TestSignReinstate(t *testing.T) {
	o := newProtectedOrg(t, "1,2,1", true)
	o.w.must(o.run("tim", "sign"))
	o.w.must(o.run("priya", "sign", "--cosign"))
	o.accept()

	if r := o.run("tim", "sign", "--reinstate", "priya"); r.code == 0 || !strings.Contains(r.stderr, "priya-admin cannot be reinstated: its owner \"priya\" is not active") {
		t.Errorf("reinstating a person who is not in the files: %+v", r)
	}
	if r := o.run("tim", "sign", "--cosign", "--reinstate", "tim"); r.code != 2 {
		t.Errorf("--cosign with --reinstate: %+v", r)
	}
	r := o.w.must(o.run("tim", "sign", "--reinstate", "tim"))
	wantIn(t, "sign", r.stdout, "~ admin account tim-admin is reinstated: since 2 -> 3, and every hold on it ends", "Snapshot 3: 1 of the 2")
	if s := o.snapshot(); s.PolicySerial != 3 || s.AdminAccounts[0].Since != 3 {
		t.Errorf("snapshot %d: %+v", s.PolicySerial, s.AdminAccounts)
	}
	r = o.w.must(o.run("priya", "sign", "--cosign"))
	wantIn(t, "co-sign", r.stdout, "is reinstated: since 2 -> 3", "Snapshot 3: 2 of the 2")
	o.accept()

	// A removed person's account is not reinstated.
	editFile(t, o.dir, "people/people.yaml", `status: "active"`, "status: \"removed\"\n    removed_at: \"2026-12-17T09:00:00Z\"")
	r = o.run("tim", "sign", "--reinstate", "tim-admin")
	if r.code == 0 || !strings.Contains(r.stderr, "tim-admin cannot be reinstated: its owner \"tim\" is not active") {
		t.Errorf("reinstating a removed person: %+v", r)
	}
}

// build publishes the change as the accepted policy, as a first publish at
// the world's clock, and returns the approval ids of the tickets the
// bundle carries.
func (o *protectedOrg) build() []string {
	o.t.Helper()
	h, err := dirhistory.Open(o.dir)
	if err != nil {
		o.t.Fatal(err)
	}
	loc, err := dirloc.New(filepath.Join(o.t.TempDir(), "bundle.json"))
	if err != nil {
		o.t.Fatal(err)
	}
	if _, err := publish.Publish(context.Background(), publish.Options{History: h, Anchor: o.first, Location: loc, Key: o.bundleKey,
		Mode: publish.FirstPublish, Clock: func() time.Time { return o.w.now }}); err != nil {
		o.t.Fatalf("build: %v", err)
	}
	file, _, err := loc.Read(context.Background(), signing.MaxBundleFile)
	if err != nil {
		o.t.Fatal(err)
	}
	env, err := signing.ParseOuterEnvelope(file)
	if err != nil {
		o.t.Fatal(err)
	}
	p, err := outer.Parse(env.Payload)
	if err != nil {
		o.t.Fatal(err)
	}
	ids := []string{}
	for _, e := range p.Approvals {
		t, err := signing.ParseTicket(e.Payload)
		if err != nil {
			o.t.Fatal(err)
		}
		ids = append(ids, t.ApprovalID)
	}
	return ids
}
