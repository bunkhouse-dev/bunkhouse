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
	"bunkhouse.io/internal/policyhost/github/fakegithub"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
)

// ageRecipient is a well-formed age recipient for machine entries.
const ageRecipient = "age1zvkyg2lqzraa2lnjvqej32nkuu0ues2s82hzrye869xeexvn73equnujwj"

// people is the people file of dir.
func people(t *testing.T, dir string) string {
	return string(mustRead(t, filepath.Join(dir, "people/people.yaml")))
}

// With local Git and no review: each command commits on the default
// branch, or adds to the branch the person is on.
func TestPersonLocalGit(t *testing.T) {
	w := newWorld(t)
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	sarahPub, _ := w.key("sarah", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "policy")
	w.must(w.run(false, "", "--yes", "--host", "git", "--admin", "tim="+pub, "--dir", dir, "--name", "Ana Okafor"))
	if p := people(t, dir); !strings.Contains(p, `name: "Ana Okafor"`) {
		t.Errorf("init's person:\n%s", p)
	}

	// From anywhere: the directory init set up. Options and arguments in
	// any order.
	r := w.must(w.command("", "", "person", "add", "sarah", "--group", "eng", "Sarah Chen", "--key", sarahPub))
	if !strings.Contains(r.stdout, "No signature is needed") || !strings.Contains(r.stdout, "Committed on main") {
		t.Errorf("person add:\n%s", r)
	}
	if log := w.git(dir, "log", "-1", "--format=%s"); log != "Add the person sarah" {
		t.Errorf("commit %q", log)
	}
	if p := people(t, dir); !strings.Contains(p, "sarah:\n    uid: 10001\n    subid_start: 1879113728\n") {
		t.Errorf("people.yaml:\n%s", p)
	}
	if g := string(mustRead(t, filepath.Join(dir, "groups.yaml"))); !strings.Contains(g, "eng:") || !strings.Contains(g, "gid: 40100") {
		t.Errorf("groups.yaml:\n%s", g)
	}
	if st := w.git(dir, "status", "--porcelain"); st != "" {
		t.Errorf("left behind:\n%s", st)
	}

	// Work in progress is never committed by accident.
	os.WriteFile(filepath.Join(dir, "shares.yaml"), []byte("schema: 1\n"), 0o644)
	if r := w.command(dir, "", "person", "add", "bob", "Bob", "--key", sarahPub); r.code == 0 || !strings.Contains(r.stderr, "not committed") {
		t.Errorf("with work in progress: %s", r)
	}
	os.Remove(filepath.Join(dir, "shares.yaml"))

	// --write-only writes and commits nothing.
	head := w.git(dir, "rev-parse", "HEAD")
	r = w.must(w.command(dir, "", "person", "remove", "sarah", "--write-only"))
	if w.git(dir, "rev-parse", "HEAD") != head || !strings.Contains(people(t, dir), "status: \"removed\"") || !strings.Contains(r.stdout, "Wrote people/people.yaml") {
		t.Errorf("write-only: %s", r)
	}
	w.git(dir, "checkout", "--quiet", "--", ".")

	// On a branch of their own, a command adds to it.
	w.git(dir, "checkout", "--quiet", "-b", "offboarding")
	w.must(w.command(dir, "", "person", "remove", "sarah"))
	if b := w.git(dir, "symbolic-ref", "--short", "HEAD"); b != "offboarding" {
		t.Errorf("on %s", b)
	}
	if log := w.git(dir, "log", "-1", "--format=%s", "offboarding"); log != "Remove the person sarah" {
		t.Errorf("commit %q", log)
	}
	if log := w.git(dir, "log", "-1", "--format=%s", "main"); log != "Add the person sarah" {
		t.Errorf("main moved: %q", log)
	}

	// A refused change leaves nothing behind.
	w.git(dir, "checkout", "--quiet", "main")
	if r := w.command(dir, "", "person", "add", "sarah", "Sarah again", "--key", sarahPub); r.code == 0 || !strings.Contains(r.stderr, "sarah") {
		t.Errorf("a second sarah: %s", r)
	}
	if st := w.git(dir, "status", "--porcelain"); st != "" {
		t.Errorf("left behind:\n%s", st)
	}

	// Usage.
	for _, args := range [][]string{
		{"person", "add", "sarah"},
		{"person", "add", "sarah", "Sarah"},
		{"person", "remove"},
		{"machine", "add"},
		{"machine", "add", "--tags", "tag:Bad"},
	} {
		if r := w.command(dir, "", args...); r.code != cli.ExitUsage {
			t.Errorf("%q: %s", args, r)
		}
	}
}

// On GitHub with review: the change goes on a branch of its own, pushed,
// and a pull request is opened; the working copy stays on main.
func TestPersonGitHub(t *testing.T) {
	w := newWorld(t)
	tomPub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	_, sarahKey := w.key("sarah", "id_ed25519", sshsig.KeyTypeEd25519)
	w.gh.Keys["sarah"] = []string{sarahKey.Public().String(), "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7"}
	dir := filepath.Join(w.root, "tim", "policy")
	// No starter kind: this follows a tag from before it exists.
	w.must(w.run(false, "", "--yes", "--no-starter-tag", "--admin", "tim="+tomPub, "--dir", dir))
	bare := w.gh.GitDirs["tim/bunkhouse-policy"]
	before := w.git(bare, "rev-parse", "main")

	r := w.must(w.command(dir, "", "person", "add", "sarah", "Sarah Chen", "--github", "sarah"))
	rp := w.gh.Repo("tim", "bunkhouse-policy")
	if len(rp.Pulls) != 1 || rp.Pulls[0].Head != "bunkhouse/add-sarah" || rp.Pulls[0].Base != "main" || rp.Pulls[0].Title != "Add the person sarah" {
		t.Fatalf("pull requests: %+v\n%s", rp.Pulls, r)
	}
	if !strings.Contains(r.stdout, "https://github.com/tim/bunkhouse-policy/pull/1") || !strings.Contains(r.stdout, "Left out 1 of sarah's GitHub keys") {
		t.Errorf("output:\n%s", r)
	}
	if w.git(bare, "rev-parse", "main") != before {
		t.Error("main moved on GitHub")
	}
	keys := w.git(bare, "show", "bunkhouse/add-sarah:people/keys/sarah.pub")
	if !strings.Contains(keys, "github:sarah") || strings.Contains(keys, "ssh-rsa") {
		t.Errorf("sarah.pub:\n%s", keys)
	}
	if b := w.git(dir, "symbolic-ref", "--short", "HEAD"); b != "main" {
		t.Errorf("left on %s", b)
	}

	// A second change starts from the accepted policy, not from the first
	// one, and gets a branch of its own.
	w.must(w.command(dir, "", "person", "remove", "tim"))
	if len(rp.Pulls) != 2 || rp.Pulls[1].Head != "bunkhouse/remove-tim" {
		t.Fatalf("pull requests: %+v", rp.Pulls)
	}
	if p := w.git(bare, "show", "bunkhouse/remove-tim:people/people.yaml"); strings.Contains(p, "sarah") {
		t.Errorf("the second change has the first:\n%s", p)
	}

	// machine add refuses a tag that has no kind yet: the machine records
	// its kind when it enrolls.
	if r := w.command(dir, "", "machine", "add", "--tags", "dev", "--name", "gpu-1"); r.code == 0 ||
		!strings.Contains(r.stderr, "tag:dev has no machines/dev.yaml") || !strings.Contains(r.stderr, "Make the tag first, with its kind and who may log in: bunkhouse tag add dev --delegated|--protected --login REF ..., or write the file by hand") {
		t.Errorf("machine add before the tag: %s", r)
	}

	// Once the tag is written, it prints the line, with the tag's kind:
	// the machine reads the bundle's repository with a key of its own, and
	// no token is in it.
	os.MkdirAll(filepath.Join(dir, "machines"), 0o755)
	os.WriteFile(filepath.Join(dir, "machines/dev.yaml"), []byte("schema: 1\nkind: delegated\nlogin: [user:tim]\nsudo: [user:tim]\n"), 0o644)
	r = w.must(w.command(dir, "", "machine", "add", "--tags", "dev", "--name", "gpu-1"))
	if !strings.Contains(r.stdout, "sudo bunkhoused enroll -anchor bha1:") || !strings.Contains(r.stdout, "-bundle github:tim/bunkhouse-bundles") ||
		!strings.Contains(r.stdout, "-tags tag:dev -kind delegated -name gpu-1") ||
		!strings.Contains(r.stdout, "waits") || strings.Contains(strings.ToLower(r.stdout), "token") {
		t.Errorf("machine add:\n%s", r)
	}

	fetchKey := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd bunkhouse gpu-1"
	entry := "  gpu-1:\n    host_key: \"" + verifytest.HostKey("gpu-1") + "\"\n    age_recipient: " + ageRecipient + "\n    tags: [tag:dev]\n    enrolled_at: 2026-12-17T09:30:00Z\n    fetch_key: \"" + fetchKey + "\"\n"
	bundles := w.gh.Repo("tim", "bunkhouse-bundles")

	// The tag, signed on a branch of its own and proposed; merged on
	// GitHub, which leaves main here behind.
	r = w.must(w.command(dir, "", "sign", "--yes", "--bump"))
	if len(rp.Pulls) != 3 || rp.Pulls[2].Head != "bunkhouse/sign" || !strings.Contains(r.stdout, "The accepted policy: origin/main") {
		t.Fatalf("sign: %+v\n%s", rp.Pulls, r)
	}
	if w.git(dir, "status", "--porcelain") != "" || w.git(dir, "symbolic-ref", "--short", "HEAD") != "main" {
		t.Error("sign left the working copy changed")
	}
	w.git(bare, "update-ref", "refs/heads/main", "refs/heads/bunkhouse/sign")

	// sign refuses to sign on a main that is behind; it does not pull.
	os.WriteFile(filepath.Join(dir, "machines/dev.yaml"), []byte("schema: 1\nkind: delegated\nlogin: [user:tim]\nsudo: []\n"), 0o644)
	if r := w.command(dir, "", "sign", "--yes", "--bump"); r.code == 0 || !strings.Contains(r.stderr, "main here is behind origin/main: run git pull") {
		t.Errorf("sign behind: %s", r)
	}
	w.git(dir, "checkout", "--quiet", "--", ".")

	// A fetch key that is on the bundle's repository for something else
	// is refused, and nothing is written.
	w.gh.Lock()
	keep := bundles.DeployKeys
	bundles.DeployKeys = append(slices.Clone(keep), &fakegithub.DeployKey{ID: 99, Title: "laptop", Key: strings.TrimSuffix(fetchKey, " bunkhouse gpu-1"), ReadOnly: true})
	w.gh.Unlock()
	if r := w.command(dir, entry, "machine", "accept", "--yes"); r.code == 0 || !strings.Contains(r.stderr, `"laptop"`) {
		t.Errorf("accept with another's key: %s", r)
	}
	if st := w.git(dir, "status", "--porcelain"); st != "" || len(rp.Pulls) != 3 || w.git(dir, "symbolic-ref", "--short", "HEAD") != "main" {
		t.Errorf("left behind:\n%s, %d pull requests", st, len(rp.Pulls))
	}
	w.gh.Lock()
	bundles.DeployKeys = keep
	w.gh.Unlock()

	// accept lets the machine's fetch key read the bundle, as a read-only
	// deploy key of its own, and proposes the signed entry, which carries
	// the key; it starts from the accepted policy, with the tag.
	r = w.must(w.command(dir, entry, "machine", "accept", "--yes"))
	if k := machineKey(w, "gpu-1"); k == nil || !k.ReadOnly || k.Key+" bunkhouse gpu-1" != fetchKey {
		t.Errorf("gpu-1's deploy key: %+v", k)
	}
	if len(rp.Pulls) != 4 || rp.Pulls[3].Head != "bunkhouse/enroll-gpu-1" || !strings.Contains(r.stdout, "gpu-1 is signed") {
		t.Fatalf("accept: %+v\n%s", rp.Pulls, r)
	}
	if e := w.git(bare, "show", "bunkhouse/enroll-gpu-1:machines/enrolled.yaml"); !strings.Contains(e, "gpu-1:") || !strings.Contains(e, "fetch_key: \""+fetchKey+"\"") {
		t.Errorf("enrolled.yaml:\n%s", e)
	}
	if files := w.git(bare, "diff", "--name-only", "main", "bunkhouse/enroll-gpu-1"); !strings.Contains(files, "privileged.sig.json") {
		t.Errorf("the change is not signed: %s", files)
	}

	// Merged. Accepting the entry again changes nothing; --check finds
	// the deploy keys agree with the accepted policy.
	w.git(bare, "update-ref", "refs/heads/main", "refs/heads/bunkhouse/enroll-gpu-1")
	r = w.must(w.command(dir, entry, "machine", "accept", "--yes"))
	if !strings.Contains(r.stdout, "listed already") || len(rp.Pulls) != 4 {
		t.Errorf("accepted again: %s", r)
	}
	r = w.run(false, "", "--check")
	if strings.Contains(r.stdout, "deploy key") {
		t.Errorf("check after enrolling:\n%s", r.stdout)
	}

	// The key goes from the bundle's repository behind the policy's back:
	// --check sees it, --repair puts it back.
	w.gh.Lock()
	bundles.DeployKeys = slices.DeleteFunc(bundles.DeployKeys, func(k *fakegithub.DeployKey) bool { return k.Title == "bunkhouse gpu-1" })
	w.gh.Unlock()
	if r = w.run(false, "", "--check"); r.code != 1 || !strings.Contains(r.stdout, "gpu-1") {
		t.Errorf("check without gpu-1's key:\n%s", r)
	}
	w.run(false, "", "--repair", "--yes")
	if k := machineKey(w, "gpu-1"); k == nil || k.Key+" bunkhouse gpu-1" != fetchKey {
		t.Errorf("after repair: %+v", k)
	}

	// machine remove: the entry goes, signed and proposed, and so does
	// the machine's deploy key.
	r = w.must(w.command(dir, "", "machine", "remove", "gpu-1", "--yes"))
	if len(rp.Pulls) != 5 || rp.Pulls[4].Head != "bunkhouse/remove-gpu-1" || !strings.Contains(r.stdout, "gpu-1 can no longer read the bundle") {
		t.Fatalf("remove: %+v\n%s", rp.Pulls, r)
	}
	if e := w.git(bare, "show", "bunkhouse/remove-gpu-1:machines/enrolled.yaml"); strings.Contains(e, "gpu-1:") {
		t.Errorf("enrolled.yaml:\n%s", e)
	}
	if files := w.git(bare, "diff", "--name-only", "main", "bunkhouse/remove-gpu-1"); !strings.Contains(files, "privileged.sig.json") {
		t.Errorf("the removal is not signed: %s", files)
	}
	if k := machineKey(w, "gpu-1"); k != nil {
		t.Errorf("gpu-1's deploy key is still there: %+v", k)
	}
	if r := w.command(dir, "", "machine", "remove", "gpu-9", "--yes"); r.code == 0 || !strings.Contains(r.stderr, "gpu-9") {
		t.Errorf("removing a machine not listed: %s", r)
	}
}

// machineKey is the deploy key titled for the machine on tim's bundle
// repository, or nil.
func machineKey(w *world, name string) *fakegithub.DeployKey {
	for _, k := range w.gh.DeployKeysOf("tim", "bunkhouse-bundles") {
		if k.Title == "bunkhouse "+name {
			return &k
		}
	}
	return nil
}

// From init to a bundle a host accepts, with local Git: init, a person, a
// tag signed with sign, a machine added and accepted, and build.
func TestEndToEndLocalGit(t *testing.T) {
	w := newWorld(t)
	w.clock = func() time.Time { return time.Now().UTC().Truncate(time.Second) }
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	sarahPub, _ := w.key("sarah", "id_ed25519", sshsig.KeyTypeEd25519)
	_, bundleSeed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(w.root, "policy")
	// No starter kind: the tag here is written by hand and signed with sign.
	r := w.must(w.run(false, "", "--yes", "--no-starter-tag", "--host", "git", "--admin", "tim="+pub, "--dir", dir, "--name", "Ana Okafor",
		"--bundle-key", "build-1="+bundlekey.Public(bundleSeed)))
	anchor, err := signing.ParseAnchor(anchorRE.FindString(r.stdout))
	if err != nil {
		t.Fatalf("%v\n%s", err, r)
	}

	w.must(w.command("", "", "person", "add", "sarah", "Sarah Chen", "--key", sarahPub, "--group", "eng"))

	// A new tag is signed: written by hand, then bunkhouse sign, which
	// reads the accepted policy from main and commits there.
	os.MkdirAll(filepath.Join(dir, "machines"), 0o755)
	os.WriteFile(filepath.Join(dir, "machines/dev.yaml"), []byte("schema: 1\nkind: delegated\nlogin: [group:eng]\nsudo: [user:tim]\n"), 0o644)
	r = w.must(w.command(dir, "", "sign", "--yes"))
	if !strings.Contains(r.stdout, "The accepted policy: main") || !strings.Contains(r.stdout, "Committed on main") {
		t.Errorf("sign:\n%s", r)
	}
	if st := w.git(dir, "status", "--porcelain"); st != "" {
		t.Errorf("sign left behind:\n%s", st)
	}

	r = w.must(w.command(dir, "", "machine", "add", "--tags", "tag:dev", "--bundle", "/srv/bundle"))
	if !strings.Contains(r.stdout, "sudo bunkhoused enroll -anchor "+anchor.String()+" -bundle /srv/bundle -tags tag:dev -kind delegated") {
		t.Errorf("machine add:\n%s", r)
	}

	// The machine printed its entry; the admin pastes it.
	printed := "This host's entry for machines/enrolled.yaml, under hosts:\n  dev-2:\n    host_key: \"" + verifytest.HostKey("dev-2") +
		"\"\n    age_recipient: " + ageRecipient + "\n    tags: [tag:dev]\n    enrolled_at: " + w.clock().Format(time.RFC3339) + "\n\nWaiting for an admin.\n"
	from := w.writeFile("entry.txt", printed)
	r = w.must(w.command(dir, "", "machine", "accept", "--from", from, "--yes"))
	if !strings.Contains(r.stdout, "dev-2 is signed") || !strings.Contains(r.stdout, "Committed on main") ||
		!strings.Contains(r.stdout, "There is no download key to manage: the policy is not on GitHub") {
		t.Errorf("machine accept:\n%s", r)
	}
	if log := w.git(dir, "log", "--format=%s"); !strings.HasPrefix(log, "Enroll the machine dev-2\n") {
		t.Errorf("log:\n%s", log)
	}
	if st := w.git(dir, "status", "--porcelain"); st != "" {
		t.Errorf("accept left behind:\n%s", st)
	}

	// build, as the build job would, then a host that has only the anchor.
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
	file := mustRead(t, filepath.Join(out, "bundle.json"))
	wall := time.Now().Unix()
	c, err := verify.Verifier{Snapshots: verify.Signed{}, Tickets: verify.NoTickets{}}.Verify(file, verify.State{
		Pin:  anchor.Pin(),
		Held: verify.Held{Hash: anchor.SnapshotHash, PolicySerial: anchor.PolicySerial},
	}, wall, wall)
	if err != nil {
		t.Fatalf("the host refuses the bundle: %v", err)
	}
	var users []string
	for _, a := range c.Payload.Accounts {
		users = append(users, a.Username)
	}
	if strings.Join(users, ",") != "sarah,tim" && strings.Join(users, ",") != "tim,sarah" {
		t.Errorf("accounts %v", users)
	}
	found := false
	for _, h := range c.Snapshot.Hosts {
		found = found || h.Name == "dev-2"
	}
	if !found {
		t.Errorf("dev-2 is not in the snapshot: %+v", c.Snapshot.Hosts)
	}
}
