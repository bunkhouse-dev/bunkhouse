package setup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/build"
	"bunkhouse.io/internal/build/bundlekey"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
)

// C1, "requests/": a request grants nothing. omar has an admin account and
// asks for admin on the protected tag prod, where he is no standing admin;
// an admin signs another change on top of the request, and the build of
// that state passes its checks and publishes a bundle in which omar-admin
// has no source on prod: no ticket and no standing entry. The request is in
// no part of the bundle.
func TestRequestGrantsNothing(t *testing.T) {
	w := newWorld(t)
	w.clock = func() time.Time { return time.Now().UTC().Truncate(time.Second) }
	w.person, w.env["USER"] = "ana", "ana"
	pub, _ := w.key("ana", "id_ed25519", sshsig.KeyTypeEd25519)
	omarPub, _ := w.key("omar", "id_ed25519", sshsig.KeyTypeEd25519)
	_, omarAdmin := w.key("omar", "id_admin", sshsig.KeyTypeEd25519)
	_, bundleSeed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(w.root, "policy")
	r := w.must(w.run(false, "", "--yes", "--host", "git", "--admin", "ana="+pub, "--dir", dir, "--name", "Ana Okafor",
		"--bundle-key", "build-1="+bundlekey.Public(bundleSeed)))
	anchor, err := signing.ParseAnchor(anchorRE.FindString(r.stdout))
	if err != nil {
		t.Fatalf("%v\n%s", err, r)
	}
	w.must(w.command(dir, "", "person", "add", "omar", "Omar Haddad", "--key", omarPub))
	w.must(w.command(dir, "", "person", "admin-key", "omar", "--key", w.writeFile("omar-admin.pub", keyLine(omarAdmin, "omar@laptop")+"\n"), "--yes"))
	w.must(w.command(dir, "", "tag", "add", "prod", "--protected", "--login", "user:omar", "--yes"))
	os.WriteFile(filepath.Join(dir, "machines/enrolled.yaml"), []byte("schema: 1\nhosts:\n  prod-1:\n    host_key: \""+verifytest.HostKey("prod-1")+
		"\"\n    age_recipient: "+ageRecipient+"\n    tags: [tag:prod]\n    enrolled_at: "+w.clock().Format(time.RFC3339)+"\n"), 0o644)
	w.must(w.command(dir, "", "sign", "--yes"))

	const id = "req-01jf3k9t7q2m8x4v6b0n5c1d2e"
	request := load.RenderRequest(load.Request{Person: "omar", Tag: "prod", For: 4 * 3600, Reason: "fix the disk", AskedAt: w.clock()})
	os.MkdirAll(filepath.Join(dir, "requests"), 0o755)
	os.WriteFile(filepath.Join(dir, load.RequestFile(id)), request, 0o644)
	w.git(dir, "add", "requests")
	w.git(dir, "commit", "--quiet", "-m", "omar asks for admin on prod for 4h: fix the disk")
	// A signed change on top of the request: the snapshot is derived with
	// the request in the tree.
	w.must(w.command(dir, "", "tag", "add", "staging", "--protected", "--yes"))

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
	if !strings.Contains(stdout.String(), "tickets: 0 live, in approvals") {
		t.Errorf("build:\n%s", stdout.String())
	}
	file := mustRead(t, filepath.Join(out, "bundle.json"))
	if bytes.Contains(file, []byte(id)) || bytes.Contains(file, []byte("fix the disk")) {
		t.Error("the bundle carries the request")
	}
	wall := time.Now().Unix()
	c, err := verify.Verifier{Snapshots: verify.Signed{}, Tickets: verify.SignedTickets{}}.Verify(file, verify.State{
		Pin:  anchor.Pin(),
		Held: verify.Held{Hash: anchor.SnapshotHash, PolicySerial: anchor.PolicySerial},
	}, wall, wall)
	if err != nil {
		t.Fatalf("the host refuses the bundle: %v", err)
	}
	// C3, "Active or locked", condition 4: a source is a standing entry on
	// one of the host's tags, or a ticket being honoured. omar-admin has
	// neither.
	if len(c.Payload.Approvals) != 0 || len(c.Tickets) != 0 {
		t.Errorf("the bundle carries tickets: %d, kept %v", len(c.Payload.Approvals), c.Tickets)
	}
	if !slices.ContainsFunc(c.Snapshot.AdminAccounts, func(a verify.AdminAccount) bool { return a.Name == "omar-admin" }) {
		t.Errorf("omar-admin is not in the snapshot: %+v", c.Snapshot.AdminAccounts)
	}
	for _, tag := range c.Snapshot.Tags {
		if slices.Contains(tag.StandingAdmins, "omar-admin") {
			t.Errorf("omar-admin is a standing admin of %s", tag.Name)
		}
	}
}
