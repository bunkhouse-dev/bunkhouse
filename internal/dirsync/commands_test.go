package dirsync

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/dirsync/fakedir"
	"bunkhouse.io/internal/dirsync/google"
	"bunkhouse.io/internal/dirsync/idp"
	"bunkhouse.io/internal/dirsync/microsoft"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/policy/source/memsource"
	"bunkhouse.io/internal/policy/usernames"
)

// policyDir writes the first-login example, with Tim from the identity
// provider and sync.yaml, into a new Git repository with a bare remote.
func policyDir(t *testing.T) (dir, remote string) {
	t.Helper()
	d, err := dirsource.Open("../policy/testdata/first-login")
	if err != nil {
		t.Fatal(err)
	}
	m, err := memsource.Copy(d, load.MaxFileSize)
	d.Close()
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	remote, dir = filepath.Join(base, "remote.git"), filepath.Join(base, "policy")
	git := func(in string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = in
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git(base, "init", "--quiet", "--bare", "--initial-branch=main", remote)
	git(base, "clone", "--quiet", remote, dir)
	write := func(path string, data []byte) {
		full := filepath.Join(dir, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var walk func(prefix string)
	walk = func(prefix string) {
		entries, _ := m.ReadDir(prefix)
		for _, e := range entries {
			path := e.Name
			if prefix != "." {
				path = prefix + "/" + e.Name
			}
			if data, ok := m.Read(path); ok {
				write(path, data)
			} else {
				walk(path)
			}
		}
	}
	walk(".")
	people, _ := m.Read("people/people.yaml")
	write("people/people.yaml", []byte(strings.Replace(string(people), "    status:", "    email: \"ana@example.com\"\n    idp_id: \"u-tim\"\n    status:", 1)))
	write("sync.yaml", []byte("schema: 1\nprovider: google\ndomain: example.com\ngroups:\n  include: [\"ml-*\"]\n"))
	write("usernames.go", usernames.Starter)
	git(dir, "checkout", "--quiet", "-b", "main")
	git(dir, "add", ".")
	git(dir, "commit", "--quiet", "-m", "start")
	git(dir, "push", "--quiet", "origin", "main")
	return dir, remote
}

func testDeps(dir *fakedir.Dir) deps {
	return deps{
		getenv:    func(string) string { return "" },
		now:       func() time.Time { return time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC) },
		directory: func(*load.Sync, func(string) string) (idp.Directory, error) { return dir, nil },
		namer:     func() (Namer, error) { return InProcess{}, nil },
	}
}

func runCommand(t *testing.T, d deps, args ...string) (int, string) {
	t.Helper()
	var out, errb bytes.Buffer
	env := &cli.Env{Prog: "bunkhouse sync", Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb}
	code := command(d).Run(context.Background(), env, args)
	return code, out.String() + errb.String()
}

func remoteLog(t *testing.T, remote string) string {
	out, err := exec.Command("git", "--git-dir", remote, "log", "--format=%an|%s", "main").Output()
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestCommandDryRunAndConfirm(t *testing.T) {
	dir, remote := policyDir(t)
	fd := fakedir.New()
	fd.User(idp.User{ID: "u-tim", Email: "ana@example.com", Name: "Tim", Suspended: true})
	d := testDeps(fd)
	code, out := runCommand(t, d, "--policy", dir, "--dry-run")
	if code != 0 || !strings.Contains(out, "remove tim") || strings.Count(remoteLog(t, remote), "\n") != 1 {
		t.Fatalf("dry run: exit %d:\n%s", code, out)
	}
	code, out = runCommand(t, d, "--policy", dir, "--confirm-removals", "")
	if code != 1 || !strings.Contains(out, "not the set confirmed") {
		t.Fatalf("an empty confirmation: exit %d:\n%s", code, out)
	}
	// Without --push and --wait, phase one is committed locally and the
	// run stops.
	code, out = runCommand(t, d, "--policy", dir)
	if code != 0 || !strings.Contains(out, "Phase two waits") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestCommandUsage(t *testing.T) {
	code, _ := runCommand(t, testDeps(fakedir.New()), "--nope")
	if code != cli.ExitUsage {
		t.Errorf("exit %d", code)
	}
	code, out := runCommand(t, testDeps(fakedir.New()), "--policy", t.TempDir())
	if code != cli.ExitFailure || !strings.Contains(out, "no sync.yaml") {
		t.Errorf("exit %d: %s", code, out)
	}
}

// TestBackend: the credential comes from the environment, and a missing
// one is said plainly.
func TestBackend(t *testing.T) {
	g := &load.Sync{Provider: "google", Domain: load.Value[string]{V: "example.com"}}
	ms := &load.Sync{Provider: "microsoft", Tenant: load.Value[string]{V: "0f3e5c1a-1234-4abc-9def-0123456789ab"}}
	env := func(kv ...string) func(string) string {
		return func(k string) string {
			for i := 0; i+1 < len(kv); i += 2 {
				if kv[i] == k {
					return kv[i+1]
				}
			}
			return ""
		}
	}
	for _, c := range []struct {
		name string
		s    *load.Sync
		env  func(string) string
		want string // "" for a directory of the right kind
	}{
		{"google without subject", g, env(), EnvGoogleSubject},
		{"google without credential", g, env(EnvGoogleSubject, "admin@example.com"), "no Google credential"},
		{"google workload identity", g, env(EnvGoogleSubject, "admin@example.com", EnvGoogleWorkloadProvider, "projects/1/locations/global/workloadIdentityPools/p/providers/x", EnvGoogleServiceAccount, "sync@p.iam.gserviceaccount.com"), ""},
		{"google workload identity without account", g, env(EnvGoogleSubject, "admin@example.com", EnvGoogleWorkloadProvider, "x"), EnvGoogleServiceAccount},
		{"microsoft without client", ms, env(), EnvMicrosoftClientID},
		{"microsoft secret", ms, env(EnvMicrosoftClientID, "c", EnvMicrosoftClientSecret, "s"), ""},
		{"microsoft outside Actions", ms, env(EnvMicrosoftClientID, "c"), "no Microsoft credential"},
		{"microsoft federated", ms, env(EnvMicrosoftClientID, "c", "ACTIONS_ID_TOKEN_REQUEST_URL", "https://example.com/token"), ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			d, err := Backend(c.s, c.env)
			if c.want != "" {
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Fatalf("Backend: %v; want %q", err, c.want)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			switch d.(type) {
			case *google.Directory, *microsoft.Directory:
			default:
				t.Errorf("Backend gave %T", d)
			}
		})
	}
}
