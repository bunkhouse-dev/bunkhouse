package setup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/build"
	"bunkhouse.io/internal/build/bundlekey"
	"bunkhouse.io/internal/build/publish"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/derive"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/sopsfile"
)

// approve finishes the job as sign does: in a working copy on the default
// branch of local Git, the ticket is committed there, and so is a
// revocation with what sign wrote for it.
func TestApproveLocalGit(t *testing.T) {
	w := newWorld(t)
	w.clock = func() time.Time { return time.Now().UTC().Truncate(time.Second) }
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	_, account := w.key("tim", "id_admin", sshsig.KeyTypeEd25519)
	_, bundleSeed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(w.root, "policy")
	w.must(w.run(false, "", "--yes", "--host", "git", "--admin", "tim="+pub, "--dir", dir, "--name", "Ana Okafor",
		"--bundle-key", "build-1="+bundlekey.Public(bundleSeed)))

	// tim's admin account, standing on the protected tag inference.
	os.MkdirAll(filepath.Join(dir, "people/admin-keys"), 0o755)
	os.MkdirAll(filepath.Join(dir, "machines"), 0o755)
	os.WriteFile(filepath.Join(dir, "people/admin-keys/tim.pub"), []byte(keyLine(account, "tim@laptop")+"\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "machines/inference.yaml"), []byte("schema: 1\nkind: protected\nstanding_admins: [user:tim]\n"), 0o644)
	r := w.must(w.command(dir, "", "sign", "--yes"))
	if !strings.Contains(r.stdout, "+ admin account tim-admin (uid") || !strings.Contains(r.stdout, "standing admins tim-admin") {
		t.Errorf("sign:\n%s", r)
	}

	// --tag takes the name with or without tag:, as tag add does.
	r = w.must(w.command(dir, "", "approve", "tim", "--tag", "tag:inference", "--for", "1h", "--reason", "debug", "--yes"))
	id := regexp.MustCompile(`Ticket (apr-[0-9a-z]{26}): 1 of the 1`).FindStringSubmatch(r.stdout)
	if id == nil || !strings.Contains(r.stdout, "Committed on main") {
		t.Fatalf("approve:\n%s", r)
	}
	if log := w.git(dir, "log", "-1", "--format=%B"); !strings.HasPrefix(log, "Approve "+id[1]+" for tim-admin on tag inference\n\nWritten by bunkhouse approve.") {
		t.Errorf("the commit:\n%s", log)
	}
	if st := w.git(dir, "status", "--porcelain"); st != "" {
		t.Errorf("approve left behind:\n%s", st)
	}

	r = w.must(w.command(dir, "", "approve", "--revoke", id[1], "--yes"))
	if !strings.Contains(r.stdout, "+ revoked ticket "+id[1]) || !strings.Contains(r.stdout, "Committed on main") {
		t.Errorf("approve --revoke:\n%s", r)
	}
	if log := w.git(dir, "log", "-1", "--format=%B"); !strings.HasPrefix(log, "Revoke "+id[1]+"; signed snapshot") {
		t.Errorf("the commit:\n%s", log)
	}
	if st := w.git(dir, "status", "--porcelain"); st != "" {
		t.Errorf("revoke left behind:\n%s", st)
	}
	if got := w.git(dir, "show", "HEAD:approvals/revoked"); got != id[1] {
		t.Errorf("approvals/revoked is %q", got)
	}
}

// cli H10, for admin accounts and tickets: bunkhouse sign signs an admin
// account and a standing admin, bunkhouse approve a ticket, and bunkhouse
// build publishes a bundle that carries the ticket, which a host's verifier
// accepts and keeps. And for secrets and dotfiles: sign accepts a secret,
// team dotfiles, a person's own dotfiles and admin dotfiles, saying what
// each does, and the bundle carries them and passes outer.Parse and
// publish.Verify.
func TestReviewCliH10Build(t *testing.T) {
	w := newWorld(t)
	w.clock = func() time.Time { return time.Now().UTC().Truncate(time.Second) }
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	sarahPub, _ := w.key("sarah", "id_ed25519", sshsig.KeyTypeEd25519)
	_, tomAdmin := w.key("tim", "id_admin", sshsig.KeyTypeEd25519)
	_, sarahAdmin := w.key("sarah", "id_admin", sshsig.KeyTypeEd25519)
	_, bundleSeed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(w.root, "policy")
	r := w.must(w.run(false, "", "--yes", "--host", "git", "--admin", "tim="+pub, "--dir", dir, "--name", "Ana Okafor",
		"--bundle-key", "build-1="+bundlekey.Public(bundleSeed)))
	anchor, err := signing.ParseAnchor(anchorRE.FindString(r.stdout))
	if err != nil {
		t.Fatalf("%v\n%s", err, r)
	}
	w.must(w.command("", "", "person", "add", "sarah", "Sarah Chen", "--key", sarahPub, "--group", "eng"))

	os.MkdirAll(filepath.Join(dir, "people/admin-keys"), 0o755)
	os.MkdirAll(filepath.Join(dir, "machines"), 0o755)
	os.WriteFile(filepath.Join(dir, "people/admin-keys/tim.pub"), []byte(keyLine(tomAdmin, "tim@laptop")+"\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "people/admin-keys/sarah.pub"), []byte(keyLine(sarahAdmin, "sarah@laptop")+"\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "machines/inference.yaml"), []byte("schema: 1\nkind: protected\nlogin: [group:eng]\nstanding_admins: [user:tim]\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "machines/enrolled.yaml"), []byte("schema: 1\nhosts:\n  inf-1:\n    host_key: \""+verifytest.HostKey("inf-1")+
		"\"\n    age_recipient: "+ageRecipient+"\n    tags: [tag:inference]\n    enrolled_at: "+w.clock().Format(time.RFC3339)+"\n"), 0o644)
	os.MkdirAll(filepath.Join(dir, "secrets"), 0o755)
	os.MkdirAll(filepath.Join(dir, "dotfiles"), 0o755)
	os.MkdirAll(filepath.Join(dir, "people/dotfiles/sarah"), 0o755)
	os.MkdirAll(filepath.Join(dir, "people/admin-dotfiles/tim"), 0o755)
	os.WriteFile(filepath.Join(dir, "secrets/access.yaml"), []byte("schema: 1\nsecrets:\n  hf-token:\n    generation: 1\n    machines:\n      - \"tag:inference\"\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "dotfiles/.bashrc"), []byte("[ -f /etc/bashrc ] && . /etc/bashrc\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "people/dotfiles/sarah/.vimrc"), []byte("set number\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "people/admin-dotfiles/tim/.bashrc"), []byte("set -o vi\n"), 0o644)
	if runtime.GOOS == "windows" {
		w.git(dir, "add", "-A") // the dotfiles' modes come from Git's index there
	}
	r = w.must(w.command(dir, "", "sign", "--yes"))
	for _, want := range []string{"+ admin account sarah-admin (uid", "+ admin account tim-admin (uid", "+ tag inference (protected): standing admins tim-admin", "Committed on main",
		"+ secret hf-token goes to tags inference (machines inf-1), read by root only",
		"people/admin-dotfiles/tim/.bashrc, new for tim-admin (mode 644):\n      --- /dev/null\n      +++ people/admin-dotfiles/tim/.bashrc (this change)\n      @@ -0,0 +1 @@\n      +set -o vi\n"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("sign does not say %q:\n%s", want, r)
		}
	}
	r = w.must(w.command(dir, "", "approve", "sarah", "--tag", "inference", "--for", "1h", "--reason", "debug OOM on inf-1", "--yes"))
	if !strings.Contains(r.stdout, "Committed on main") {
		t.Errorf("approve:\n%s", r)
	}

	sealed := sealSecret(t, dir, "hf-token", []byte("hf_value"))
	w.git(dir, "add", "secrets")
	w.git(dir, "commit", "--quiet", "-m", "Give hf-token its value")

	keyFile := w.writeFile("bundle.key", base64.StdEncoding.EncodeToString(bundleSeed.Seed()))
	out := filepath.Join(w.root, "published")
	os.MkdirAll(out, 0o755)
	var stdout, stderr bytes.Buffer
	env := &cli.Env{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr}
	p := &cli.Program{Name: "bunkhouse", Commands: build.Commands()}
	if code := p.Run(context.Background(), env, []string{"build", "--policy", dir, "--publish", "dir:" + out, "--first-publish",
		"--anchor", anchor.String(), "--bundle-key-file", keyFile}); code != cli.ExitOK {
		t.Fatalf("build: exit %d\n%s%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "tickets: 1 live, in approvals") {
		t.Errorf("build:\n%s", stdout.String())
	}
	wall := time.Now().Unix()
	c, err := verify.Verifier{Snapshots: verify.Signed{}, Tickets: verify.SignedTickets{}}.Verify(mustRead(t, filepath.Join(out, "bundle.json")), verify.State{
		Pin:  anchor.Pin(),
		Held: verify.Held{Hash: anchor.SnapshotHash, PolicySerial: anchor.PolicySerial},
	}, wall, wall)
	if err != nil {
		t.Fatalf("the host refuses the bundle: %v", err)
	}
	if len(c.Payload.Approvals) != 1 || len(c.Tickets) != 1 || c.Tickets[0].Account != "sarah-admin" {
		t.Fatalf("the bundle carries %d tickets, and the host keeps %v", len(c.Payload.Approvals), c.Tickets)
	}
	tk, err := signing.ParseTicket(c.Payload.Approvals[0].Payload)
	if err != nil || tk.Account != "sarah-admin" || tk.Target.Tag != "inference" {
		t.Errorf("the ticket: %+v, %v", tk, err)
	}
	var accounts []string
	for _, a := range c.Snapshot.AdminAccounts {
		accounts = append(accounts, a.Name)
	}
	if !slices.Equal(accounts, []string{"sarah-admin", "tim-admin"}) {
		t.Errorf("admin accounts %v", accounts)
	}
	i := slices.IndexFunc(c.Snapshot.Tags, func(tag verify.Tag) bool { return tag.Name == "inference" })
	if i < 0 || !slices.Equal(c.Snapshot.Tags[i].StandingAdmins, []string{"tim-admin"}) {
		t.Errorf("tags %+v", c.Snapshot.Tags)
	}

	// The secret and every kind of dotfiles, as the builder's own
	// verification and outer.Parse read them.
	file := mustRead(t, filepath.Join(out, "bundle.json"))
	chain, err := signed.ReadChain(mustRead(t, filepath.Join(dir, "admins.chain.json")))
	if err != nil {
		t.Fatal(err)
	}
	records, err := signing.ToolWalk(chain, wall)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := publish.Verify(file, chain, records, anchor.OrgID); err != nil {
		t.Errorf("publish.Verify: %v", err)
	}
	bundle, err := signing.ParseOuterEnvelope(file)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := outer.Parse(bundle.Payload)
	if err != nil {
		t.Fatalf("outer.Parse: %v", err)
	}
	if len(payload.Secrets) != 1 || payload.Secrets[0].Name != "hf-token" || !bytes.Equal(payload.Secrets[0].SOPS, sealed) {
		t.Errorf("secrets %+v", payload.Secrets)
	}
	if len(payload.Dotfiles) != 1 || len(payload.OwnDotfiles) != 1 || payload.OwnDotfiles[0].Username != "sarah" ||
		len(payload.AdminDotfiles) != 1 || string(payload.AdminDotfiles[0].Content) != "set -o vi\n" {
		t.Errorf("dotfiles %+v, own %+v, admin %+v", payload.Dotfiles, payload.OwnDotfiles, payload.AdminDotfiles)
	}
}

// sealSecret writes secrets/<name>.sops.yaml in dir as bunkhouse secret set
// does: for the scope of the entry in the signed snapshot, encrypted to the
// machines and people expected to read it.
func sealSecret(t *testing.T, dir, name string, value []byte) []byte {
	t.Helper()
	env, err := signed.ReadSnapshot(mustRead(t, filepath.Join(dir, "privileged.sig.json")))
	if err != nil {
		t.Fatal(err)
	}
	s, err := signing.ParseSnapshot(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(s.Secrets, func(e signing.SnapshotSecret) bool { return e.Name == name })
	if i < 0 {
		t.Fatalf("the snapshot has no secret %s", name)
	}
	scope, err := signing.SecretScope(s.OrgID, s.Secrets[i])
	if err != nil {
		t.Fatal(err)
	}
	src, err := dirsource.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := load.Load(src)
	hosts, laptops, err := derive.ExpectedRecipients(s, p, name)
	if err != nil {
		t.Fatal(err)
	}
	b, err := sopsfile.Seal(sopsfile.Document{Scope: scope, Value: value}, append(hosts, laptops...), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "secrets", name+".sops.yaml"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	return b
}
