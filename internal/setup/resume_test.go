package setup

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policyhost/github"
	"bunkhouse.io/internal/signing/sshsig"
)

// stopAtQuestion is a standard input that gives answers, then, at the
// next question, stops the goroutine that asks it as a kill would stop
// the process: nothing after the question runs.
type stopAtQuestion struct {
	answers string
	asked   bool
}

func (s *stopAtQuestion) Read(b []byte) (int, error) {
	if s.answers != "" {
		n := copy(b, s.answers)
		s.answers = s.answers[n:]
		return n, nil
	}
	s.asked = true
	runtime.Goexit()
	return 0, nil
}

// runStopped runs bunkhouse init as w.person, and stops it at the
// question after answers.
func (w *world) runStopped(answers string, args ...string) (stdout string, asked bool) {
	w.t.Helper()
	w.t.Setenv("XDG_CONFIG_HOME", w.config())
	w.t.Setenv("APPDATA", w.config())
	w.t.Setenv("HOME", w.home())
	w.t.Setenv("USERPROFILE", w.home())
	in := &stopAtQuestion{answers: answers}
	var out, errOut bytes.Buffer
	env := &cli.Env{Stdin: in, Stdout: &out, Stderr: &errOut}
	p := &cli.Program{Name: "bunkhouse", Commands: []cli.Command{initCommand(w.deps(false))}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.Run(context.Background(), env, append([]string{"init"}, args...))
	}()
	<-done
	return out.String() + errOut.String(), in.asked
}

// init stopped at the starter question, after the anchor was configured
// and before anything was pushed: running init again, or --repair,
// finishes it.
func TestFinishAfterStopAtStarter(t *testing.T) {
	for _, again := range []string{"--repair", "init"} {
		t.Run(again, func(t *testing.T) {
			w := newWorld(t)
			pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
			dir := filepath.Join(w.root, "policy")
			out, asked := w.runStopped("y\n", "--admin", "tim="+pub, "--dir", dir, "--name", "Tim Rees")
			anchor := anchorRE.FindString(out)
			if !asked || anchor == "" || !strings.Contains(out, "machine kind") {
				t.Fatalf("not stopped at the starter question:\n%s", out)
			}
			rp := w.gh.Repo("tim", "bunkhouse-policy")
			if w.gh.GitDirs["tim/bunkhouse-policy"] != "" {
				if n := len(w.git(w.gh.GitDirs["tim/bunkhouse-policy"], "branch", "--list")); n != 0 {
					t.Fatal("pushed before the stop")
				}
			}

			args := []string{"--repair", "--yes"}
			if again == "init" {
				args = []string{"--yes", "--admin", "tim=" + pub, "--dir", dir}
			}
			r := w.must(w.run(false, "", args...))
			for _, want := range []string{"Pushed the first commit", "Set " + github.AnchorVariable + " to your anchor", "Started the first build"} {
				if !strings.Contains(r.stdout, want) {
					t.Errorf("finishing lacks %q:\n%s", want, r.stdout)
				}
			}
			if again == "init" && !strings.Contains(r.stdout, "stopped before it finished: finishing it") {
				t.Errorf("init again:\n%s", r.stdout)
			}
			if rp.Variables[github.AnchorVariable] != anchor || len(rp.Dispatches) != 1 {
				t.Errorf("after finishing: variables %v, %d dispatches", rp.Variables, len(rp.Dispatches))
			}
			s, err := loadSettings(w.deps(false), anchor[len("bha1:"):len("bha1:org-0123456789")])
			if err != nil || s.Unfinished {
				t.Errorf("settings after finishing: %+v %v", s, err)
			}
		})
	}
}

// With two admins the first record waits for the co-signer, and no anchor
// is configured: init again says so and changes nothing, and once priya
// has co-signed, init again finishes, as --repair does.
func TestFinishAfterCosignByInit(t *testing.T) {
	w := newWorld(t)
	timPub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	priyaPub, priyaKey := w.key("priya", "id_ed25519", sshsig.KeyTypeEd25519)
	w.gh.Keys["priya"] = []string{priyaKey.Public().String()}
	dir := filepath.Join(w.root, "tim", "policy")
	w.must(w.run(false, "", "--yes", "--admin", "tim="+timPub, "--admin-github", "priya=priya", "--dir", dir))

	again := []string{"--yes", "--admin", "tim=" + timPub, "--dir", dir}
	r := w.run(false, "", again...)
	if !strings.Contains(r.stdout, "stopped before it finished: finishing it") || !strings.Contains(r.stdout, "waits for co-signers") ||
		!strings.Contains(r.stdout, "No anchor is configured here yet") {
		t.Fatalf("init again before priya signs: %s", r)
	}
	if s, err := loadSettings(w.deps(false), ""); err != nil || !s.Unfinished {
		t.Fatalf("init again before priya signs left the settings finished: %+v %v", s, err)
	}

	w.gh.Accept("tim", "bunkhouse-policy", "priya")
	clone := filepath.Join(w.root, "priya", "policy")
	w.git(w.root, "clone", "--quiet", w.gh.GitDirs["tim/bunkhouse-policy"], clone)
	w.person = "priya"
	anchor := anchorRE.FindString(w.must(w.run(false, "", "--cosign", "--dir", clone, "--key", priyaPub, "--yes")).stdout)
	w.person = "tim"
	r = w.must(w.run(false, "", again...))
	if anchor == "" || !strings.Contains(r.stdout, anchor) || !strings.Contains(r.stdout, "Started the first build") {
		t.Errorf("init again after priya signs:\n%s", r.stdout)
	}
	if s, err := loadSettings(w.deps(false), ""); err != nil || s.Unfinished {
		t.Errorf("settings after finishing: %+v %v", s, err)
	}
}

// A first commit that fails, here by a hook, starts nothing: the files are
// removed, no anchor is configured, and init runs again once it is fixed.
func TestStartCommitFails(t *testing.T) {
	w := newWorld(t)
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "policy")
	w.git(w.root, "init", "--quiet", "--initial-branch=main", dir)
	hook := filepath.Join(dir, ".git", "hooks", "pre-commit")
	if err := os.WriteFile(hook, []byte("#!/bin/sh\necho no >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	args := []string{"--yes", "--host", "git", "--admin", "tim=" + pub, "--dir", dir}
	r := w.run(false, "", args...)
	if r.code == 0 || !strings.Contains(r.stderr, "Nothing was started") || anchorRE.MatchString(r.stdout) {
		t.Fatalf("a failed first commit: %s", r)
	}
	for _, name := range []string{"admins.yaml", "admins.chain.json"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			t.Errorf("%s is left", name)
		}
	}
	if err := os.Remove(hook); err != nil {
		t.Fatal(err)
	}
	if r := w.must(w.run(false, "", args...)); !anchorRE.MatchString(r.stdout) {
		t.Errorf("init again:\n%s", r.stdout)
	}
}
