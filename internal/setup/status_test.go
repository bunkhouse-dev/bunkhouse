package setup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/build"
	"bunkhouse.io/internal/build/bundlekey"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/signingtest"
	"bunkhouse.io/internal/signing/sshsig"
)

// status runs bunkhouse status as w.person in cwd ("" for the test's own),
// with a stand-in for the host agent's report.
func (w *world) status(cwd string, args ...string) result {
	w.t.Helper()
	w.t.Setenv("XDG_CONFIG_HOME", w.config())
	w.t.Setenv("APPDATA", w.config())
	w.t.Setenv("HOME", w.home())
	w.t.Setenv("USERPROFILE", w.home())
	if cwd != "" {
		w.t.Chdir(cwd)
	}
	onHost := cli.Command{Name: "status", Summary: "The host's report.", Run: func(_ context.Context, env *cli.Env, args []string) int {
		fmt.Fprintf(env.Stdout, "the host's report %q\n", args)
		return cli.ExitOK
	}}
	var stdout, stderr bytes.Buffer
	env := &cli.Env{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr}
	p := &cli.Program{Name: "bunkhouse", Commands: []cli.Command{statusCommand(w.deps(false), onHost)}}
	code := p.Run(context.Background(), env, append([]string{"status"}, args...))
	return result{code, stdout.String(), stderr.String()}
}

// statusJSON runs status --json and decodes it.
func (w *world) statusJSON(cwd string, args ...string) *statusReport {
	w.t.Helper()
	r := w.must(w.status(cwd, append([]string{"--json"}, args...)...))
	var s statusReport
	if err := json.Unmarshal([]byte(r.stdout), &s); err != nil {
		w.t.Fatalf("%v\n%s", err, r)
	}
	return &s
}

// With local Git: the bundle the build published, verified against the
// accepted policy and the anchor, and when hosts stop trusting it.
func TestStatusLocalGit(t *testing.T) {
	w := newWorld(t)
	w.clock = func() time.Time { return time.Now().UTC().Truncate(time.Second) }
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	_, bundleSeed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(w.root, "policy")
	r := w.must(w.run(false, "", "--yes", "--host", "git", "--admin", "tim="+pub, "--dir", dir, "--team", "Lab",
		"--bundle-key", "build-1="+bundlekey.Public(bundleSeed)))
	anchor := anchorRE.FindString(r.stdout)
	org, err := orgOf(dir)
	if err != nil || anchor == "" {
		t.Fatalf("%v\n%s", err, r)
	}

	// Nothing says where the bundle is published.
	s := w.statusJSON("")
	if s.OrgID != org || s.Team != "Lab" || s.Anchor != anchor || s.Bundle.Published || !strings.Contains(s.Bundle.Problem, "give it with --publish") {
		t.Errorf("before a build: %+v", s)
	}
	out := filepath.Join(w.root, "published")
	os.MkdirAll(out, 0o755)
	if s = w.statusJSON("", "--publish", "dir:"+out); s.Bundle.Published || s.Bundle.Problem != "" || !s.Setup.Checked || len(s.Setup.Drifts) != 0 {
		t.Errorf("nothing published: %+v", s)
	}

	keyFile := w.writeFile("bundle.key", base64.StdEncoding.EncodeToString(bundleSeed.Seed()))
	var stdout, stderr bytes.Buffer
	env := &cli.Env{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr}
	p := &cli.Program{Name: "bunkhouse", Commands: build.Commands()}
	if code := p.Run(context.Background(), env, []string{"build", "--policy", dir, "--publish", "dir:" + out, "--first-publish",
		"--anchor", anchor, "--bundle-key-file", keyFile}); code != cli.ExitOK {
		t.Fatalf("build: exit %d\n%s%s", code, stdout.String(), stderr.String())
	}

	s = w.statusJSON(dir, "--publish", "dir:"+out)
	b := s.Bundle
	issued, err := time.Parse(time.RFC3339, b.IssuedAt)
	if err != nil || !b.Published || !b.Verified || b.Problem != "" || b.Serial != 1 || b.Epoch != 1 || b.PrivilegedExpired || b.LoginExpired {
		t.Fatalf("the published bundle: %v %+v", err, b)
	}
	if b.PrivilegedUntil != utc(issued.Unix()+86400) || b.LoginUntil != utc(issued.Unix()+7*86400) {
		t.Errorf("trusted until %s and %s, issued at %s", b.PrivilegedUntil, b.LoginUntil, b.IssuedAt)
	}
	if s.Policy.Accepted != "main" || len(s.Pending) != 0 || len(s.Machines) != 0 || len(s.Problems) != 0 {
		t.Errorf("status: %+v", s)
	}

	text := w.must(w.status(dir, "--publish", "dir:"+out)).stdout
	for _, want := range []string{
		"Organisation  " + org + " (Lab)\n",
		"Anchor        " + anchor + "\n",
		"Bundle        serial 1 of epoch 1, issued at " + b.IssuedAt,
		"              verified against the accepted policy and the anchor\n",
		"              hosts trust it for admin accounts and sudo until " + b.PrivilegedUntil + ", for logins until " + b.LoginUntil + "\n",
		"Proposed      no change is waiting\n",
		"Machines      none proposed and not accepted\n",
		"Setup         nothing has drifted from what init set up\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("status lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "\x1b") {
		t.Error("status writes colours")
	}

	// A bundle that is not the accepted policy's does not verify.
	published, err := signing.ParseOuterEnvelope(mustRead(t, filepath.Join(out, "bundle.json")))
	if err != nil {
		t.Fatal(err)
	}
	published.Signatures[0].Signature[0] ^= 1
	forged, err := published.Encode()
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(out, "bundle.json"), forged, 0o644)
	if s = w.statusJSON(dir, "--publish", "dir:"+out); !s.Bundle.Published || s.Bundle.Verified || !strings.Contains(s.Bundle.Problem, "does not verify") {
		t.Errorf("a changed bundle: %+v", s.Bundle)
	}
}

// On GitHub: the working copy behind the accepted policy, the pull requests
// open, the machine one of them enrolls, the bundle read with the admin's
// token, and the drift of the setup in short.
func TestStatusGitHub(t *testing.T) {
	w := newWorld(t)
	const fetchKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd bunkhouse gpu-1"
	const fetchKey2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHNy7/mbQV0xwToBMyXR4qhK1BHwlappNDmGLf6Kssr2 bunkhouse gpu-2"
	dir := enrolledOnGitHub(w, fetchKey)
	entry := strings.Replace(machineEntry("gpu-2", "gpu-2", fetchKey2), ageRecipient, signingtest.AgeRecipient("gpu-2"), 1)
	w.must(w.command(dir, entry, "machine", "accept", "--yes"))
	w.gh.Lock()
	// The two that enrolledOnGitHub merged by hand.
	for _, p := range w.gh.Repos["tim/bunkhouse-policy"].Pulls[:2] {
		p.State = "closed"
	}
	w.gh.Repos["tim/bunkhouse-bundles"].Files["bundle.json"] = []byte("not a bundle")
	w.gh.Repos["tim/bunkhouse-policy"].Collaborators["mallory"] = "write"
	w.gh.Unlock()

	// From anywhere: the organisation init set up.
	s := w.statusJSON(w.root)
	if s.Policy.Host != "the GitHub repository tim/bunkhouse-policy" || s.Policy.Accepted != "origin/main" || s.Policy.Behind == 0 {
		t.Errorf("policy: %+v", s.Policy)
	}
	if len(s.Pending) != 1 || s.Pending[0].Branch != "bunkhouse/enroll-gpu-2" || s.Pending[0].Link != fmt.Sprintf("https://github.com/tim/bunkhouse-policy/pull/%d", s.Pending[0].Number) || s.Pending[0].Number != 3 || s.Pending[0].Title == "" {
		t.Errorf("pending: %+v", s.Pending)
	}
	if len(s.Machines) != 1 || s.Machines[0] != (statusMachine{Name: "gpu-2", Branch: "bunkhouse/enroll-gpu-2"}) {
		t.Errorf("machines: %+v", s.Machines)
	}
	if s.Bundle.Location != "bundle.json on main of tim/bunkhouse-bundles" || !s.Bundle.Published || !strings.Contains(s.Bundle.Problem, "it is not a bundle") {
		t.Errorf("bundle: %+v", s.Bundle)
	}
	found := false
	for _, d := range s.Setup.Drifts {
		found = found || d.ID == "writer:bunkhouse-policy/mallory" && d.Warning
	}
	if !s.Setup.Checked || s.Setup.Warnings == 0 || !found {
		t.Errorf("setup: %+v", s.Setup)
	}

	r := w.must(w.status(w.root))
	for _, want := range []string{
		"main is " + commits(s.Policy.Behind) + " behind origin/main and 0 commits ahead: run git pull on main\n",
		"Bundle        bundle.json on main of tim/bunkhouse-bundles: it is not a bundle: ",
		"Proposed      1 change waiting to be merged:\n                " + s.Pending[0].Title + " (bunkhouse/enroll-gpu-2) " + s.Pending[0].Link + "; to sign it: bunkhouse sign --pr 3\n",
		"Machines      proposed and not accepted:\n                gpu-2, on bunkhouse/enroll-gpu-2\n",
		"(bunkhouse init --check says more):\n",
		"  warning: mallory can write to tim/bunkhouse-policy",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("status lacks %q:\n%s", want, r)
		}
	}
	if !strings.Contains(r.stderr, "Using the GitHub token") || strings.Contains(r.stdout, "Using the GitHub token") {
		t.Errorf("what the host says goes to standard error:\n%s", r)
	}
}

// Where there is no policy, status is the host agent's report; --host asks
// for it anywhere.
func TestStatusOnAHost(t *testing.T) {
	w := newWorld(t)
	w.person = "root"
	r := w.must(w.status(w.root, "--verbose"))
	if r.stdout != "the host's report [\"--verbose\"]\n" {
		t.Errorf("on a host: %s", r)
	}
	w.person = "tim"
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	w.must(w.run(false, "", "--yes", "--host", "dir", "--admin", "tim="+pub, "--dir", filepath.Join(w.root, "policy")))
	if r := w.must(w.status(w.root, "--host")); r.stdout != "the host's report []\n" {
		t.Errorf("--host: %s", r)
	}
	if r := w.must(w.status(w.root)); !strings.HasPrefix(r.stdout, "Organisation  org-") {
		t.Errorf("where init set a policy up: %s", r)
	}
	if r := w.status(w.root, "--dir", w.root); r.code == 0 || !strings.Contains(r.stderr, "is not a policy directory") {
		t.Errorf("--dir that is no policy: %s", r)
	}
}
