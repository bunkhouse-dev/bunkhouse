package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/signing/sshsig"
)

// person keys against the fake GitHub: the diff against sarah's keys file,
// a yes that proposes the new key and leaves the one GitHub dropped for a
// person to delete, a no that changes nothing, and --all.
func TestKeysImport(t *testing.T) {
	w := newWorld(t)
	tomPub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	filePub, _ := w.key("sarah", "id_laptop", sshsig.KeyTypeEd25519)
	_, a := w.key("sarah", "id_a", sshsig.KeyTypeEd25519)
	_, x := w.key("sarah", "id_x", sshsig.KeyTypeEd25519)
	_, b := w.key("sarah", "id_b", sshsig.KeyTypeEd25519)
	w.gh.Keys["sarah"] = []string{a.Public().String(), x.Public().String()}
	dir := filepath.Join(w.root, "tim", "policy")
	w.must(w.run(false, "", "--yes", "--admin", "tim="+tomPub, "--dir", dir))
	bare := w.gh.GitDirs["tim/bunkhouse-policy"]
	rp := w.gh.Repo("tim", "bunkhouse-policy")

	// --all before anyone has keys from GitHub.
	if r := w.must(w.command(dir, "", "person", "keys", "--all")); !strings.Contains(r.stdout, "No active person's keys file has a key from GitHub") {
		t.Errorf("--all with none:\n%s", r)
	}

	// sarah is added with a key of her own and her GitHub keys, and the
	// change is merged.
	w.must(w.command(dir, "", "person", "add", "sarah", "Sarah Chen", "--key", filePub, "--github", "sarah"))
	w.git(bare, "update-ref", "refs/heads/main", "refs/heads/bunkhouse/add-sarah")
	w.git(dir, "pull", "--quiet", "--ff-only", "origin", "main")
	// A comment of sarah's own, which every change keeps.
	keysPath := filepath.Join(dir, "people/keys/sarah.pub")
	os.WriteFile(keysPath, append([]byte("# Sarah's keys\n"), mustRead(t, keysPath)...), 0o644)
	w.git(dir, "commit", "--quiet", "-am", "A comment")
	w.git(dir, "push", "--quiet", "origin", "main")
	before := string(mustRead(t, keysPath))

	// GitHub now lists a and b: x is gone, b is new.
	w.gh.Keys["sarah"] = []string{a.Public().String(), b.Public().String()}
	pulls := len(rp.Pulls)
	r := w.must(w.command(dir, "n\n", "person", "keys", "--github", "sarah", "sarah"))
	for _, want := range []string{
		"people/keys/sarah.pub against the keys GitHub lists for sarah:",
		"  + ssh-ed25519 " + b.Public().Fingerprint() + " github:sarah (new on GitHub)",
		"  - line 4: ssh-ed25519 " + x.Public().Fingerprint() + " github:sarah (no longer on GitHub)",
		"  = line 3: ssh-ed25519 " + a.Public().Fingerprint() + " github:sarah (unchanged)",
		"    line 2: ssh-ed25519 ",
		"(not from github:sarah, left as it is)",
		"Nothing was changed.",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("the answer no: no %q in\n%s", want, r)
		}
	}
	if len(rp.Pulls) != pulls || string(mustRead(t, keysPath)) != before {
		t.Error("a no changed something")
	}

	r = w.must(w.command(dir, "y\n", "person", "keys", "--github", "sarah", "sarah"))
	if len(rp.Pulls) != pulls+1 || rp.Pulls[pulls].Head != "bunkhouse/keys-sarah" {
		t.Fatalf("pull requests: %+v\n%s", rp.Pulls, r)
	}
	// x's line is taken out; the comment, the key from a file, which
	// GitHub does not list, and a's line stay as they were; b is appended.
	lines := strings.Split(before, "\n")
	want := strings.Join([]string{lines[0], lines[1], lines[2], b.Public().String() + " github:sarah", ""}, "\n")
	if got := w.git(bare, "show", "bunkhouse/keys-sarah:people/keys/sarah.pub") + "\n"; got != want ||
		!strings.HasPrefix(lines[1], filePrefix(t, filePub)) || !strings.HasPrefix(lines[3], x.Public().String()) {
		t.Errorf("sarah.pub:\n%s\nwant\n%s", got, want)
	}
	if !strings.Contains(r.stdout, "No signature is needed") {
		t.Errorf("output:\n%s", r)
	}

	// --all finds sarah from the comments and shows the same diff; with
	// --yes it proposes without asking.
	r = w.must(w.command(dir, "", "person", "keys", "--all", "--yes"))
	if !strings.Contains(r.stdout, "(new on GitHub)") || !strings.Contains(r.stdout, "(no longer on GitHub)") ||
		len(rp.Pulls) != pulls+2 || rp.Pulls[pulls+1].Head != "bunkhouse/keys-github" {
		t.Errorf("--all: %+v\n%s", rp.Pulls, r)
	}
	if got := w.git(bare, "show", "bunkhouse/keys-github:people/keys/sarah.pub") + "\n"; got != want {
		t.Errorf("--all: sarah.pub:\n%s", got)
	}

	// Once that is merged, the file matches GitHub: nothing is proposed.
	w.git(bare, "update-ref", "refs/heads/main", "refs/heads/bunkhouse/keys-github")
	w.git(dir, "pull", "--quiet", "--ff-only", "origin", "main")
	if r := w.must(w.command(dir, "", "person", "keys", "--all")); !strings.Contains(r.stdout, "The keys files match GitHub") ||
		len(rp.Pulls) != pulls+2 {
		t.Errorf("nothing new:\n%s", r)
	}

	// Refusals.
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"person", "keys", "sarah"}, cli.ExitUsage, "give --github HANDLE and one username, or --all"},
		{[]string{"person", "keys", "--all", "sarah"}, cli.ExitUsage, "--all takes neither"},
		{[]string{"person", "keys", "--github", "sarah", "nobody"}, cli.ExitFailure, "nobody is not a person in people/people.yaml"},
		{[]string{"person", "keys", "--github", "ghost", "sarah"}, cli.ExitFailure, "GitHub has no account ghost"},
	} {
		if r := w.command(dir, "", tc.args...); r.code != tc.code || !strings.Contains(r.stderr, tc.want) {
			t.Errorf("%q: %s", tc.args, r)
		}
	}
	if st := w.git(dir, "status", "--porcelain"); st != "" {
		t.Errorf("left behind: %q", st)
	}
}

// filePrefix is the key of a .pub file, "type base64".
func filePrefix(t *testing.T, path string) string {
	f := strings.Fields(string(mustRead(t, path)))
	return f[0] + " " + f[1]
}
