package checkcmd_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/author/anchors"
	"bunkhouse.io/internal/build/buildtest"
	"bunkhouse.io/internal/build/history"
	"bunkhouse.io/internal/build/history/memhistory"
	"bunkhouse.io/internal/build/release"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/cli/clitest"
	"bunkhouse.io/internal/policy/checkcmd"
	"bunkhouse.io/internal/policy/source"
	"bunkhouse.io/internal/policy/source/memsource"
	"bunkhouse.io/internal/signing/signingtest"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/signing/sshsig/sshsigtest"
)

// now is the clock of the tests: the day the example was written, 74 days
// before its bundle key's not_after.
var now = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

type softKey struct{ *sshsigtest.SoftKey }

func (k softKey) SignSSH(t testing.TB, namespace string, msg []byte) string {
	return k.Sign(t, msg, sshsigtest.Good(namespace))
}

// org is the first-login example, signed, with its anchor configured in
// BUNKHOUSE_ANCHOR and an empty anchor store.
func org(t *testing.T, env map[string]string) *buildtest.Org {
	t.Helper()
	o := buildtest.New(t, softKey{sshsigtest.NewSoftKeyFromSeed(t, sshsig.KeyTypeEd25519, "", "checkcmd/tim")}, "checkcmd")
	env[anchors.EnvAnchor] = o.Anchor().String()
	checkcmd.SetEnv(t, env)
	checkcmd.SetStore(t, anchors.Store{Dir: t.TempDir()})
	return o
}

// tree writes the organisation's newest state to a new directory and
// returns it.
func tree(t *testing.T, o *buildtest.Org) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "policy")
	writeTree(t, o.State(), dir)
	return dir
}

// writeTree writes the files of m under dir.
func writeTree(t *testing.T, m *memsource.Mem, dir string) {
	t.Helper()
	var walk func(rel string)
	walk = func(rel string) {
		entries, err := m.ReadDir(rel)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			path := e.Name
			if rel != "." {
				path = rel + "/" + e.Name
			}
			if e.Kind == source.Dir {
				walk(path)
				continue
			}
			data, _ := m.Read(path)
			write(t, filepath.Join(dir, path), string(data))
		}
	}
	walk(".")
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func runCheck(t *testing.T, args ...string) clitest.Result {
	t.Helper()
	return clitest.Run(t, []cli.Command{checkcmd.Command()}, append([]string{"check"}, args...)...)
}

// The command exits 0 only with no blocking finding and nothing unread;
// follow-ups are printed and do not fail it.
func TestCommand(t *testing.T) {
	checkcmd.SetClock(t, now)

	t.Run("clean", func(t *testing.T) {
		o := org(t, map[string]string{})
		got := runCheck(t, "--dir", tree(t, o), "--no-base")
		if got.Code != cli.ExitOK || got.Stdout != "" || got.Stderr != "bunkhouse check: 0 blocking, 0 follow-up\n" {
			t.Errorf("%+v", got)
		}
	})
	t.Run("the current directory by default", func(t *testing.T) {
		dir := tree(t, org(t, map[string]string{}))
		write(t, filepath.Join(dir, "groups.yaml"), "schema: 1\ngroups: [\n")
		t.Chdir(dir)
		got := runCheck(t)
		if got.Code != cli.ExitFailure || !strings.HasPrefix(got.Stdout, "groups.yaml:") || !strings.Contains(got.Stdout, ": blocking 1: ") {
			t.Errorf("%+v", got)
		}
	})
	t.Run("blocking", func(t *testing.T) {
		dir := tree(t, org(t, map[string]string{}))
		write(t, filepath.Join(dir, "groups.yaml"), "schema: 1\ngroups: [\n")
		got := runCheck(t, "--dir", dir)
		if got.Code != cli.ExitFailure || !strings.HasPrefix(got.Stdout, filepath.ToSlash(dir)+"/groups.yaml:") {
			t.Errorf("%+v", got)
		}
		if !strings.Contains(got.Stderr, "blocking") || strings.Contains(got.Stderr, " 0 blocking") {
			t.Errorf("summary: %q", got.Stderr)
		}
	})
	t.Run("follow-up only", func(t *testing.T) {
		checkcmd.SetClock(t, time.Date(2027, 2, 8, 0, 0, 0, 0, time.UTC))
		got := runCheck(t, "--dir", tree(t, org(t, map[string]string{})), "--no-base")
		if got.Code != cli.ExitOK || !strings.Contains(got.Stdout, "/admins.yaml:18:") || !strings.Contains(got.Stdout, ": follow-up 5: ") {
			t.Errorf("%+v", got)
		}
	})
	t.Run("a directory that is not there", func(t *testing.T) {
		got := runCheck(t, "--dir", filepath.Join(t.TempDir(), "none"))
		if got.Code != cli.ExitFailure || got.Stdout != "" || got.Stderr == "" {
			t.Errorf("%+v", got)
		}
	})
}

// Under GitHub Actions each finding is an annotation on its file and line:
// an error when it fails the check, a warning for a follow-up.
func TestCommandAnnotations(t *testing.T) {
	checkcmd.SetClock(t, time.Date(2027, 2, 8, 0, 0, 0, 0, time.UTC))
	dir := tree(t, org(t, map[string]string{"GITHUB_ACTIONS": "true"}))
	write(t, filepath.Join(dir, "groups.yaml"), "schema: 1\ngroups: [\n")
	write(t, filepath.Join(dir, "people", "keys", "nobody.pub"), signingtest.LoginKey("nobody").String()+"\n")
	t.Chdir(dir)
	got := runCheck(t)
	if got.Code != cli.ExitFailure {
		t.Errorf("exit code %d", got.Code)
	}
	var errors, warnings, files int
	for line := range strings.SplitSeq(strings.TrimSuffix(got.Stdout, "\n"), "\n") {
		switch {
		case strings.HasPrefix(line, "::error file=groups.yaml,line="):
			errors++
		case strings.HasPrefix(line, "::error file=") && strings.Contains(line, ",line=") && strings.Contains(line, ": blocking "):
			// What else the broken groups.yaml breaks.
		case strings.HasPrefix(line, "::warning file=admins.yaml,line=18,col="):
			warnings++
		case line == "::error file=people/keys/nobody.pub::people/keys/nobody.pub: blocking 5: the file's name names \"user:nobody\", and there is no such person or service account":
			files++
		default:
			t.Errorf("unexpected line %q", line)
		}
	}
	if errors == 0 || warnings != 1 || files != 1 {
		t.Errorf("%d errors, %d warnings, %d whole-file errors:\n%s", errors, warnings, files, got.Stdout)
	}
}

// A message cannot end a workflow command early or start another.
func TestAnnotationEscapes(t *testing.T) {
	got := checkcmd.Annotation("a,b:c.yaml", 3, 4, "line one\nline two 100%")
	want := "::error file=a%2Cb%3Ac.yaml,line=3,col=4::a,b:c.yaml:3:4: blocking 1: line one%0Aline two 100%25"
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestCommandUsage(t *testing.T) {
	if got := runCheck(t, "extra"); got.Code != cli.ExitUsage || !strings.Contains(got.Stderr, `unexpected argument "extra"`) {
		t.Errorf("%+v", got)
	}
	if got := runCheck(t, "--frobnicate"); got.Code != cli.ExitUsage {
		t.Errorf("%+v", got)
	}
	got := runCheck(t, "-h")
	if got.Code != cli.ExitOK || !strings.Contains(got.Stdout, "the admins chain verifies from the anchor") {
		t.Errorf("%+v", got)
	}
}

// Review cli H5: check runs the release check of the build, so signed files
// that do not verify from the anchor fail it. The example's own signed
// files are "{}" stand-ins.
func TestReviewCliH5(t *testing.T) {
	checkcmd.SetClock(t, now)
	t.Run("stand-ins", func(t *testing.T) {
		org(t, map[string]string{})
		dir := filepath.Join(t.TempDir(), "policy")
		if err := os.CopyFS(dir, os.DirFS("../testdata/first-login")); err != nil {
			t.Fatal(err)
		}
		got := runCheck(t, "--dir", dir, "--no-base")
		if got.Code != cli.ExitFailure || !strings.Contains(got.Stdout, "/admins.chain.json: blocking 8: ") {
			t.Errorf("%+v", got)
		}
	})
	t.Run("no anchor", func(t *testing.T) {
		o := org(t, map[string]string{})
		checkcmd.SetEnv(t, nil)
		got := runCheck(t, "--dir", tree(t, o), "--no-base")
		if got.Code != cli.ExitFailure || !strings.Contains(got.Stderr, "the signed files cannot be checked: no anchor is configured") {
			t.Errorf("%+v", got)
		}
	})
	t.Run("a signed file changed and not signed", func(t *testing.T) {
		o := org(t, map[string]string{})
		o.Tree.WriteString("machines/gpu.yaml", "schema: 1\n")
		o.Edit("retired-ids", "tag dev delegated 2026-12-17\n", "tag dev delegated 2026-12-17\ntag gpu protected 2026-12-17\n")
		got := runCheck(t, "--dir", tree(t, o), "--no-base")
		if got.Code != cli.ExitFailure || !strings.Contains(got.Stdout, "/privileged.sig.json: blocking 9: ") || !strings.Contains(got.Stdout, "run bunkhouse sign") {
			t.Errorf("%+v", got)
		}
	})
	t.Run("an anchor of a later snapshot", func(t *testing.T) {
		o := org(t, map[string]string{})
		dir := tree(t, o)
		o.Bump()
		checkcmd.SetEnv(t, map[string]string{anchors.EnvAnchor: o.Anchor().String()})
		got := runCheck(t, "--dir", dir, "--no-base")
		if got.Code != cli.ExitFailure || !strings.Contains(got.Stdout, "/privileged.sig.json: blocking 9: ") {
			t.Errorf("%+v", got)
		}
	})
}

// Review cli H10, for admin keys, tickets and revocations: an organisation
// with a protected tag, a standing admin, an admin-keys file, a live ticket
// and a revocation passes bunkhouse check, with and without a base, and the
// release check.
func TestReviewCliH10Check(t *testing.T) {
	checkcmd.SetClock(t, now)
	o := org(t, map[string]string{})
	o.AddAdminKeys("tim", signingtest.LoginKey("tim-admin").String()+" yubikey")
	o.Tree.WriteString("machines/inference.yaml", "schema: 1\nkind: protected\nstanding_admins: [user:tim]\n")
	retired, _ := o.Tree.Read("retired-ids")
	o.Tree.WriteString("retired-ids", string(retired)+"tag inference protected 2026-12-17\n")
	o.Sign()
	base, anchor := o.State(), o.Anchor()
	baseDir := filepath.Join(t.TempDir(), "base")
	writeTree(t, base, baseDir)

	o.Approve("tim-admin", "tag:inference", now.Add(-time.Hour), 2*time.Hour, "debug OOM on inf-1")
	o.Revoke(o.Approve("tim-admin", "dev-1", now.Add(-time.Hour), 2*time.Hour, "done early"))
	o.Sign()
	change := tree(t, o)
	const clean = "bunkhouse check: 0 blocking, 0 follow-up\n"

	checkcmd.SetEnv(t, map[string]string{anchors.EnvAnchor: anchor.String()})
	if got := runCheck(t, "--dir", change, "--base", baseDir); got.Code != cli.ExitOK || got.Stdout != "" || got.Stderr != clean {
		t.Errorf("against the base: %+v", got)
	}
	checkcmd.SetEnv(t, map[string]string{anchors.EnvAnchor: o.Anchor().String()})
	if got := runCheck(t, "--dir", change, "--no-base"); got.Code != cli.ExitOK || got.Stdout != "" || got.Stderr != clean {
		t.Errorf("with no base: %+v", got)
	}
	// Once both tickets have expired, follow-up 4 lists each, once, and
	// does not fail the check.
	checkcmd.SetClock(t, now.Add(2*time.Hour))
	if got := runCheck(t, "--dir", change, "--no-base"); got.Code != cli.ExitOK || strings.Count(got.Stdout, ": follow-up 4: ") != 2 || !strings.HasSuffix(got.Stderr, " 0 blocking, 2 follow-up\n") {
		t.Errorf("expired: %+v", got)
	}
	checkcmd.SetClock(t, now)

	h, err := memhistory.New(history.State{ID: "base", Files: base}, history.State{ID: "change", Files: o.State()})
	if err != nil {
		t.Fatal(err)
	}
	v, err := release.Check(context.Background(), h, anchor, now)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	findings, found, err := v.Compare("base")
	if len(v.FollowUps) != 0 || len(findings) != 0 || !found || err != nil {
		t.Errorf("release check: follow-ups %v, against the base %v %v %v", v.FollowUps, findings, found, err)
	}
}

// The base: a change that gives an old ID to a new name fails against it,
// and the snapshots between the anchor's and the change's are found in the
// base's history.
func TestBase(t *testing.T) {
	checkcmd.SetClock(t, now)
	t.Run("a directory", func(t *testing.T) {
		o := org(t, map[string]string{})
		base := tree(t, o)
		o.Edit("people/people.yaml", "  tim:", "  sarah:")
		o.Edit("retired-ids", "uid 10000 tim", "uid 10000 sarah")
		o.Edit("retired-ids", "subid 1879048192 tim", "subid 1879048192 sarah")
		o.Edit("groups.yaml", "user:tim", "user:sarah")
		o.Edit("machines/dev.yaml", "user:tim", "user:sarah")
		key, _ := o.Tree.Read("people/keys/tim.pub")
		o.Tree.Remove("people/keys/tim.pub")
		o.Tree.Write("people/keys/sarah.pub", key)
		change := tree(t, o)
		if got := runCheck(t, "--dir", change, "--no-base"); got.Code != cli.ExitOK {
			t.Fatalf("on its own: %+v", got)
		}
		got := runCheck(t, "--dir", change, "--base", base)
		if got.Code != cli.ExitFailure || !strings.Contains(got.Stdout, ": blocking 3: ") || !strings.Contains(got.Stdout, ": blocking 4: ") {
			t.Errorf("%+v", got)
		}
		if got := runCheck(t, "--dir", base, "--base", base); got.Code != cli.ExitOK {
			t.Errorf("the base against itself: %+v", got)
		}
	})
	t.Run("git", func(t *testing.T) {
		o := org(t, map[string]string{"GITHUB_BASE_REF": "main"})
		dir := tree(t, o)
		git(t, dir, "init", "-q", "-b", "main")
		git(t, dir, "add", "-A")
		git(t, dir, "commit", "-q", "-m", "snapshot 1")
		o.Bump()
		writeTree(t, o.State(), dir)
		git(t, dir, "commit", "-q", "-am", "snapshot 2")
		git(t, dir, "update-ref", "refs/remotes/origin/main", "HEAD")
		// The change on top: unsigned, so it passes; the anchor is still
		// snapshot 1's, and snapshot 2 is found in the base's history.
		o.Edit("people/people.yaml", "name: \"Tim\"", "name: \"Tim B\"")
		writeTree(t, o.State(), dir)
		got := runCheck(t, "--dir", dir)
		if got.Code != cli.ExitOK || !strings.Contains(got.Stderr, "the base is origin/main") {
			t.Errorf("%+v", got)
		}
		checkcmd.SetEnv(t, map[string]string{anchors.EnvAnchor: o.Anchor().String()})
		if got := runCheck(t, "--dir", dir); got.Code != cli.ExitFailure || !strings.Contains(got.Stderr, "origin names no default branch") {
			t.Errorf("without GITHUB_BASE_REF or origin/HEAD: %+v", got)
		}
		if got := runCheck(t, "--dir", dir, "--base-ref", "main~1"); got.Code != cli.ExitOK {
			t.Errorf("--base-ref: %+v", got)
		}
	})
	t.Run("none", func(t *testing.T) {
		o := org(t, map[string]string{})
		if got := runCheck(t, "--dir", tree(t, o)); got.Code != cli.ExitFailure || !strings.Contains(got.Stderr, "--no-base") {
			t.Errorf("%+v", got)
		}
		if got := runCheck(t, "--dir", tree(t, o), "--no-base", "--base", "x"); got.Code != cli.ExitUsage {
			t.Errorf("%+v", got)
		}
	})
}

// git runs git in dir with a fixed identity.
func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}
