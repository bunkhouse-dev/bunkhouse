package setup

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/policyhost/github/fakegithub"
	"bunkhouse.io/internal/signing/sshsig"
)

// prWorld is tim's organisation on GitHub, with priya a second admin and
// two signatures needed on a snapshot, and a pull request that sarah, who is no admin, opened
// from a branch of the policy repository: a new tag whose sudo needs an
// admin's signature. It returns tim's working copy, the bare repository
// that stands for GitHub's, the pull request, and the directory temporary
// copies are made in.
type prWorld struct {
	*world
	dir, bare, tmp string
	priyaPub       string
	pr             *fakegithub.Pull
}

func newPRWorld(t *testing.T) *prWorld {
	t.Helper()
	w := newWorld(t)
	tmp := filepath.Join(w.root, "tmp")
	os.MkdirAll(tmp, 0o700)
	for _, v := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(v, tmp)
	}
	tomPub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	priyaPub, _ := w.key("priya", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "tim", "policy")
	w.must(w.run(false, "", "--yes", "--admin", "tim="+tomPub, "--admin", "priya="+priyaPub, "--key", tomPub, "--quorum", "1,2,1", "--dir", dir))
	bare := w.gh.GitDirs["tim/bunkhouse-policy"]

	// The first snapshot needs priya too: she co-signs it in a clone of
	// her own, and tim's repair takes it.
	w.gh.Lock()
	w.gh.Repos["tim/bunkhouse-policy"].Collaborators["priya"] = "write"
	w.gh.Unlock()
	w.person = "priya"
	w.git(w.root, "clone", "--quiet", bare, filepath.Join(w.root, "priya", "policy"))
	w.must(w.run(false, "", "--cosign", "--dir", filepath.Join(w.root, "priya", "policy"), "--key", priyaPub, "--yes"))
	w.person = "tim"
	w.must(w.run(false, "", "--repair", "--yes"))

	clone := filepath.Join(w.root, "sarah", "policy")
	w.git(w.root, "clone", "--quiet", bare, clone)
	w.git(clone, "switch", "--quiet", "-c", "sarah/gpu-tag")
	os.MkdirAll(filepath.Join(clone, "machines"), 0o755)
	os.WriteFile(filepath.Join(clone, "machines", "gpu.yaml"), []byte("schema: 1\nkind: delegated\nlogin: [user:tim]\nsudo: [user:tim]\n"), 0o644)
	w.git(clone, "add", "machines/gpu.yaml")
	w.git(clone, "commit", "--quiet", "-m", "Add the tag gpu")
	w.git(clone, "push", "--quiet", "origin", "sarah/gpu-tag")

	p := w.openPull("Add the tag gpu", "sarah/gpu-tag", "main")
	return &prWorld{world: w, dir: dir, bare: bare, tmp: tmp, priyaPub: priyaPub, pr: p}
}

// openPull opens a pull request on the fake GitHub as its web page would.
func (w *world) openPull(title, head, base string) *fakegithub.Pull {
	w.gh.Lock()
	defer w.gh.Unlock()
	rp := w.gh.Repos["tim/bunkhouse-policy"]
	p := &fakegithub.Pull{Number: len(rp.Pulls) + 1, Title: title, Head: head, Base: base, State: "open"}
	rp.Pulls = append(rp.Pulls, p)
	return p
}

// mine is the state of tim's working copy that sign --pr must leave as it
// is: the branch, HEAD, the status with his work in progress, and the
// stash.
func (w *prWorld) mine() string {
	w.t.Helper()
	return strings.Join([]string{
		w.git(w.dir, "symbolic-ref", "--short", "HEAD"),
		w.git(w.dir, "rev-parse", "HEAD"),
		w.git(w.dir, "status", "--porcelain"),
		w.git(w.dir, "stash", "list"),
	}, "\n")
}

// noCopyLeft fails the test when a temporary copy is left behind: its
// directory, or the worktree tim's clone keeps for it.
func (w *prWorld) noCopyLeft() {
	w.t.Helper()
	if left, _ := filepath.Glob(filepath.Join(w.tmp, "bunkhouse-pr-*")); len(left) != 0 {
		w.t.Errorf("temporary copies left behind: %v", left)
		for _, dir := range left {
			filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
				w.t.Logf("  left: %s (%v)", path, err)
				return nil
			})
			w.t.Logf("  removing it now: %v", os.RemoveAll(dir))
		}
	}
	if list := w.git(w.dir, "worktree", "list", "--porcelain"); strings.Count(list, "worktree ") != 1 {
		w.t.Errorf("worktrees left behind:\n%s", list)
	}
}

// branch is where the pull request's branch is on GitHub.
func (w *prWorld) branch() string { return w.git(w.bare, "rev-parse", "refs/heads/"+w.pr.Head) }

// tim signs sarah's pull request by its number, from his own working copy
// with work in progress of his own; priya co-signs it from elsewhere. Each
// signature lands on the pull request's branch as a commit of its own, and
// tim's checkout, index and stash are as they were.
func TestSignPR(t *testing.T) {
	w := newPRWorld(t)
	os.WriteFile(filepath.Join(w.dir, "NOTES.md"), []byte("mine\n"), 0o644)
	w.git(w.dir, "add", "NOTES.md")
	admins := filepath.Join(w.dir, "admins.yaml")
	data := mustRead(t, admins)
	os.WriteFile(admins, append(data, "# put aside\n"...), 0o644)
	w.git(w.dir, "stash", "push", "--quiet", "--", "admins.yaml")
	os.WriteFile(admins, append(data, "# half done\n"...), 0o644)
	before, proposed := w.mine(), w.branch()

	r := w.must(w.command(w.dir, "", "sign", "--pr", "1", "--yes"))
	for _, want := range []string{
		`Pull request 1, "Add the tag gpu": sarah/gpu-tag at ` + proposed[:12] + ", into main.",
		"The accepted policy: origin/main",
		"+ tag gpu (delegated)",
		"Snapshot 2: 1 of the 2 admins it needs have signed.",
		"A co-signer runs: bunkhouse sign --cosign --pr 1\n",
		"Pushed the signature to sarah/gpu-tag, the branch of pull request 1: https://github.com/tim/bunkhouse-policy/pull/1",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("sign --pr lacks %q:\n%s", want, r)
		}
	}
	signed := w.branch()
	if parent := w.git(w.bare, "rev-parse", signed+"^"); parent != proposed {
		t.Errorf("the signature's commit follows %s, want the pull request's %s", parent, proposed)
	}
	if files := w.git(w.bare, "diff", "--name-only", proposed, signed); !strings.Contains(files, "privileged.sig.json") || strings.Contains(files, "NOTES.md") || strings.Contains(files, "admins.yaml") {
		t.Errorf("the signature's commit changes:\n%s", files)
	}
	if msg := w.git(w.bare, "log", "-1", "--format=%B", signed); !strings.Contains(msg, "Written by bunkhouse sign --pr 1.") {
		t.Errorf("the commit message:\n%s", msg)
	}
	if after := w.mine(); after != before {
		t.Errorf("tim's working copy changed:\n%s\nwant\n%s", after, before)
	}
	w.noCopyLeft()

	// tim's signature is there already: co-signing adds nothing, and
	// nothing is pushed.
	r = w.must(w.command(w.dir, "", "sign", "--cosign", "--pr", "1", "--yes"))
	if !strings.Contains(r.stdout, "You have signed everything your key may sign here.") || strings.Contains(r.stdout, "Pushed") || w.branch() != signed {
		t.Errorf("sign --pr again:\n%s", r)
	}
	w.noCopyLeft()

	// priya's key co-signs, from outside any working copy: the settings
	// say where the policy is. (priya, who joined with init --cosign, has
	// no settings on her machine; she would be told to check the branch
	// out, as TestSignPRWithoutGitHub shows.)
	r = w.must(w.command(w.root, "", "sign", "--cosign", "--pr", "1", "--key", w.priyaPub, "--yes"))
	cosigned := w.branch()
	if parent := w.git(w.bare, "rev-parse", cosigned+"^"); parent != signed || !strings.Contains(r.stdout, "Pushed the signature to sarah/gpu-tag") ||
		!strings.Contains(r.stdout, "Snapshot 2: 2 of the 2 admins it needs have signed.") || !anchorRE.MatchString(r.stdout) {
		t.Errorf("the co-signature follows %s, want %s:\n%s", parent, signed, r)
	}
	if files := w.git(w.bare, "diff", "--name-only", signed, cosigned); files != "privileged.sig.json" {
		t.Errorf("the co-signature changes:\n%s", files)
	}
	if sig := w.git(w.bare, "show", cosigned+":privileged.sig.json"); !strings.Contains(sig, `"admin": "priya"`) || !strings.Contains(sig, `"admin": "tim"`) {
		t.Errorf("privileged.sig.json:\n%s", sig)
	}
	if after := w.mine(); after != before {
		t.Errorf("tim's working copy changed:\n%s\nwant\n%s", after, before)
	}
	w.noCopyLeft()
}

// What sign --pr refuses, before anything is checked out or signed, and
// after: in each case nothing is pushed and no copy is left.
func TestSignPRRefusals(t *testing.T) {
	w := newPRWorld(t)
	sarahPub, _ := w.key("sarah", "id_ed25519", sshsig.KeyTypeEd25519)
	proposed := w.branch()
	before := w.mine()
	other := w.openPull("Into dev", "sarah/gpu-tag", "dev")
	// A fork with a branch of the same name at the same commit: signed,
	// the signature would land on the policy repository's branch.
	fork := w.openPull("From a fork", "sarah/gpu-tag", "main")
	gone := w.openPull("From a fork that is gone", "x", "main")
	w.gh.Lock()
	fork.Fork, fork.SHA = "mallory/bunkhouse-policy", proposed
	gone.Fork, gone.SHA = "gone", proposed
	w.gh.Unlock()

	refused := func(name string, args []string, code int, want string) {
		t.Helper()
		r := w.command(w.dir, "", append([]string{"sign"}, args...)...)
		if r.code != code || !strings.Contains(r.stderr, want) {
			t.Errorf("%s: want exit %d and %q\n%s", name, code, want, r)
		}
		if w.branch() != proposed {
			t.Errorf("%s: the branch moved", name)
		}
		if after := w.mine(); after != before {
			t.Errorf("%s: tim's working copy changed", name)
		}
		w.noCopyLeft()
	}
	refused("no such pull request", []string{"--pr", "9", "--yes"}, 1, "tim/bunkhouse-policy has no pull request 9")
	refused("into another branch", []string{"--pr", fmt.Sprint(other.Number), "--yes"}, 1, "goes into dev, and the accepted policy is main: sign --pr signs only changes to main")
	refused("from a fork", []string{"--pr", fmt.Sprint(fork.Number), "--yes"}, 1, "comes from mallory/bunkhouse-policy, a fork, and sign --pr signs only branches in the GitHub repository tim/bunkhouse-policy")
	refused("from a fork that is gone", []string{"--pr", fmt.Sprint(gone.Number), "--yes"}, 1, "comes from a fork that is gone")

	// A key that is no admin's: the copy was made, and is removed.
	refused("a key that is no admin's", []string{"--pr", "1", "--key", sarahPub, "--yes"}, 1, "is not a signing key of any admin")
	// Asked, and the answer is no.
	refused("no", []string{"--pr", "1"}, 1, "nothing was signed")

	// The accepted policy moved past the pull request: its author brings
	// it up to date first.
	main := w.git(w.bare, "rev-parse", "main")
	clone := filepath.Join(w.root, "priya", "later")
	w.git(w.root, "clone", "--quiet", w.bare, clone)
	os.WriteFile(filepath.Join(clone, "README.md"), []byte("later\n"), 0o644)
	w.git(clone, "add", "README.md")
	w.git(clone, "commit", "--quiet", "-m", "Later")
	w.git(clone, "push", "--quiet", "origin", "main")
	refused("behind main", []string{"--pr", "1", "--yes"}, 1, "the accepted policy (origin/main) has changes that pull request 1 does not have: its author merges main into sarah/gpu-tag")
	w.git(w.bare, "update-ref", "refs/heads/main", main)

	// Closed, and merged.
	w.gh.Lock()
	w.pr.State = "closed"
	w.gh.Unlock()
	refused("closed", []string{"--pr", "1", "--yes"}, 1, "pull request 1 is closed")
	w.gh.Lock()
	w.pr.Merged = true
	w.gh.Unlock()
	refused("merged", []string{"--pr", "1", "--yes"}, 1, "pull request 1 is merged already")
}

// stdinThen stands for the person at the prompt: before the answer comes,
// something happens, and then the answer is given.
type stdinThen struct {
	before func()
	answer io.Reader
}

func (s *stdinThen) Read(p []byte) (int, error) {
	if s.before != nil {
		s.before()
		s.before = nil
	}
	return s.answer.Read(p)
}

// atTheQuestion stands for the person who interrupts a command that works
// in a temporary copy made in tmp, at its question. It notes what this
// process holds in the copy while it asks, where that can be told, then
// cancels the command's context and waits for the copy to be removed: on
// Windows a directory held open can't be.
type atTheQuestion struct {
	tmp     string
	cancel  context.CancelFunc
	copies  int
	held    []string
	removed bool
}

func (q *atTheQuestion) stdin() io.Reader {
	return &stdinThen{before: func() {
		copies, _ := filepath.Glob(filepath.Join(q.tmp, "bunkhouse-pr-*"))
		q.copies = len(copies)
		for _, c := range copies {
			held, _ := heldIn(c)
			q.held = append(q.held, held...)
		}
		q.cancel()
		for i := 0; i < 600 && !q.removed; i++ {
			left, _ := filepath.Glob(filepath.Join(q.tmp, "bunkhouse-pr-*"))
			q.removed = len(left) == 0
			time.Sleep(10 * time.Millisecond)
		}
	}, answer: strings.NewReader("")}
}

// interrupt runs a command of w's in dir and interrupts it at its question.
// It fails the test unless the command asked, in one copy, holding nothing
// in it, and the copy was removed.
func (q *atTheQuestion) interrupt(t *testing.T, w *world, dir string, args ...string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	q.cancel = cancel
	r := w.commandIn(ctx, dir, q.stdin(), args...)
	if q.copies != 1 || len(q.held) != 0 || !q.removed {
		t.Errorf("%q at its question: %d copies, holding %q in them; removed after the interrupt: %v\n%s", args, q.copies, q.held, q.removed, r)
	}
	if r.code == 0 {
		t.Errorf("%q interrupted: %s", args, r)
	}
}

// sign --pr and sign --cosign --pr hold nothing in their copy while they
// ask, and an interrupt there removes it.
func TestSignPRLetsGoBeforeAsking(t *testing.T) {
	w := newPRWorld(t)
	proposed := w.branch()
	(&atTheQuestion{tmp: w.tmp}).interrupt(t, w.world, w.dir, "sign", "--pr", "1")
	w.noCopyLeft()
	if w.branch() != proposed {
		t.Error("the interrupted signature was pushed")
	}

	w.must(w.command(w.dir, "", "sign", "--pr", "1", "--yes"))
	signed := w.branch()
	(&atTheQuestion{tmp: w.tmp}).interrupt(t, w.world, w.root, "sign", "--cosign", "--pr", "1", "--key", w.priyaPub)
	w.noCopyLeft()
	if w.branch() != signed {
		t.Error("the interrupted co-signature was pushed")
	}
}

// The branch moves while tim reads what he signs: someone pushes to it,
// or moves it back. Nothing is pushed, and he is told to run sign again.
// A branch that moved between the host's answer and the fetch is refused
// before anything is checked out.
func TestSignPRBranchMoved(t *testing.T) {
	w := newPRWorld(t)
	proposed := w.branch()
	clone := filepath.Join(w.root, "sarah", "policy")
	os.WriteFile(filepath.Join(clone, "machines", "gpu.yaml"), []byte("schema: 1\nkind: delegated\nlogin: [user:tim]\nsudo: [user:sarah]\n"), 0o644)
	w.git(clone, "commit", "--quiet", "-am", "sudo for sarah")
	later := w.git(clone, "rev-parse", "HEAD")

	for _, c := range []struct {
		name string
		move func()
		want string // where the branch is after
	}{
		{"pushed to", func() { w.git(clone, "push", "--quiet", "origin", "sarah/gpu-tag") }, later},
		// A plain push would go through here: the signature follows
		// what the branch was moved back to.
		{"moved back", func() { w.git(w.bare, "update-ref", "refs/heads/sarah/gpu-tag", proposed+"^") }, w.git(w.bare, "rev-parse", proposed+"^")},
	} {
		w.git(w.bare, "update-ref", "refs/heads/sarah/gpu-tag", proposed)
		r := w.commandIn(context.Background(), w.dir, &stdinThen{before: c.move, answer: strings.NewReader("y\n")}, "sign", "--pr", "1")
		if r.code != 1 || !strings.Contains(r.stderr, "the branch of pull request 1, sarah/gpu-tag, moved while this ran: nothing was pushed. Run bunkhouse sign --pr 1 again") {
			t.Errorf("%s: %s", c.name, r)
		}
		if got := w.branch(); got != c.want {
			t.Errorf("%s: the branch is at %s, want %s", c.name, got, c.want)
		}
		w.noCopyLeft()
	}

	// GitHub's answer is behind the branch.
	w.git(w.bare, "update-ref", "refs/heads/sarah/gpu-tag", proposed)
	w.gh.Lock()
	w.pr.SHA = later
	w.gh.Unlock()
	if r := w.command(w.dir, "", "sign", "--pr", "1", "--yes"); r.code != 1 || !strings.Contains(r.stderr, "moved while this ran") {
		t.Errorf("GitHub's answer is behind: %s", r)
	}
	if w.branch() != proposed {
		t.Error("the branch moved")
	}
	w.noCopyLeft()
}

// With the policy in a local Git repository there are no pull requests:
// sign --pr says what to do instead, as a usage error, and asks GitHub
// nothing. So it does where init's settings are not.
func TestSignPRWithoutGitHub(t *testing.T) {
	w := newWorld(t)
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "policy")
	w.must(w.run(false, "", "--yes", "--host", "git", "--admin", "tim="+pub, "--dir", dir))
	r := w.command(dir, "", "sign", "--pr", "1", "--yes")
	if r.code != 2 || !strings.Contains(r.stderr, "which has no pull requests: check the change's branch out and run bunkhouse sign there") {
		t.Errorf("sign --pr with local Git: %s", r)
	}
	if len(w.gh.Calls) != 0 {
		t.Errorf("GitHub was called: %v", w.gh.Calls)
	}

	// Without settings, a clone whose origin is not on github.com gets
	// the same answer; this one has no origin at all.
	w.person = "sarah"
	r = w.command(dir, "", "sign", "--pr", "1", "--yes")
	if r.code != 2 || !strings.Contains(r.stderr, "init's settings for the policy in ") || !strings.Contains(r.stderr, "its origin is not a repository on github.com: check the pull request's branch out and run bunkhouse sign there") {
		t.Errorf("sign --pr without settings: %s", r)
	}
	// Nor anywhere without a policy.
	r = w.command(w.root, "", "sign", "--pr", "1", "--yes")
	if r.code != 2 || !strings.Contains(r.stderr, "with --pr, run it in your clone of the policy repository") {
		t.Errorf("sign --pr outside a policy: %s", r)
	}
}

// priya joined with init --cosign and has no settings on her machine: in
// her clone, whose origin is the policy repository on github.com, sign
// --pr reads the pull request from there, with her own token, and her
// co-signature lands on the branch. Another origin, and a clone that is
// not the policy repository, are refused before GitHub is asked.
func TestSignPRSecondAdmin(t *testing.T) {
	w := newPRWorld(t)
	w.must(w.command(w.dir, "", "sign", "--pr", "1", "--yes"))
	signed := w.branch()

	w.gh.Lock()
	w.gh.Tokens["gho_priya"] = &fakegithub.Token{Login: "priya", Scopes: []string{"repo"}}
	w.gh.Unlock()
	w.env["GITHUB_TOKEN"] = "gho_priya"
	w.person = "priya"
	clone := filepath.Join(w.root, "priya", "policy")
	if settings, _ := filepath.Glob(filepath.Join(w.config(), "bunkhouse", "setup", "*.json")); len(settings) != 0 {
		t.Fatalf("priya has settings: %v", settings)
	}
	// Her origin is GitHub's address; git reaches the stand-in for it.
	const github = "git@github.com:tim/bunkhouse-policy.git"
	w.git(clone, "remote", "set-url", "origin", github)
	w.git(clone, "config", "url."+w.bare+".insteadOf", github)
	before := w.git(clone, "rev-parse", "HEAD") + w.git(clone, "status", "--porcelain")

	if r := w.command(clone, "", "sign", "--cosign", "--pr", "1", "--yes"); r.code != 2 || !strings.Contains(r.stderr, "--key is required") {
		t.Errorf("without a key: %s", r)
	}
	r := w.must(w.command(clone, "", "sign", "--cosign", "--pr", "1", "--key", w.priyaPub, "--yes"))
	cosigned := w.branch()
	if parent := w.git(w.bare, "rev-parse", cosigned+"^"); parent != signed ||
		!strings.Contains(r.stdout, "reading the pull request from tim/bunkhouse-policy, the clone's origin, with the GitHub token from GITHUB_TOKEN") ||
		!strings.Contains(r.stdout, "Snapshot 2: 2 of the 2 admins it needs have signed.") || !anchorRE.MatchString(r.stdout) {
		t.Errorf("priya's co-signature follows %s, want %s:\n%s", parent, signed, r)
	}
	if after := w.git(clone, "rev-parse", "HEAD") + w.git(clone, "status", "--porcelain"); after != before {
		t.Errorf("priya's clone changed")
	}
	if left, _ := filepath.Glob(filepath.Join(w.tmp, "bunkhouse-pr-*")); len(left) != 0 {
		t.Errorf("temporary copies left behind: %v", left)
	}

	calls := w.gh.CallCount("GET /repos/")
	refused := func(name, dir string, code int, want string) {
		t.Helper()
		r := w.command(dir, "", "sign", "--cosign", "--pr", "1", "--key", w.priyaPub, "--yes")
		if r.code != code || !strings.Contains(r.stderr, want) {
			t.Errorf("%s: want exit %d and %q\n%s", name, code, want, r)
		}
		if w.branch() != cosigned {
			t.Errorf("%s: the branch moved", name)
		}
	}
	// An origin elsewhere than github.com.
	w.git(clone, "remote", "set-url", "origin", "https://git.example.com/tim/bunkhouse-policy.git")
	refused("another origin", clone, 2, "its origin is not a repository on github.com: check the pull request's branch out and run bunkhouse sign there")
	w.git(clone, "remote", "set-url", "origin", github)

	// A clone of something else, with an admins.yaml in it.
	other := filepath.Join(w.root, "priya", "notes")
	w.git(w.root, "init", "--quiet", other)
	w.git(other, "remote", "add", "origin", "https://github.com/tim/notes.git")
	os.WriteFile(filepath.Join(other, "admins.yaml"), mustRead(t, filepath.Join(clone, "admins.yaml")), 0o644)
	refused("not the policy", other, 1, "is not a clone of the policy repository: it has no admins.chain.json")

	// The policy in a directory inside a clone of something else.
	mono := filepath.Join(w.root, "priya", "mono")
	w.git(w.root, "init", "--quiet", mono)
	w.git(mono, "remote", "add", "origin", "https://github.com/tim/mono.git")
	copyTree(t, clone, filepath.Join(mono, "policy"))
	refused("a directory inside a clone", filepath.Join(mono, "policy"), 1, "is not the top of its Git clone")
	if n := w.gh.CallCount("GET /repos/"); n != calls {
		t.Errorf("GitHub was asked %d more times", n-calls)
	}
}
