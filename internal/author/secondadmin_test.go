package author

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
)

// The change that takes a team of one to two admins asks whether both must
// sign changes to the admins, yes by default, and yes raises quorum.admins
// to 2 in admins.yaml and in the record signed with it.
func TestSecondAdminQuorum(t *testing.T) {
	const question = "Require both admins to sign changes to the admins? [Y/n]"
	for _, c := range []struct {
		name, stdin string
		args        []string
		asked       bool
		quorum      int64
	}{
		{name: "default", stdin: "\ny\n", asked: true, quorum: 2},
		{name: "yes", stdin: "yes\ny\n", asked: true, quorum: 2},
		{name: "no", stdin: "n\ny\n", asked: true, quorum: 1},
		{name: "--yes takes the default", args: []string{"--yes"}, quorum: 2},
		{name: "--require-both", stdin: "y\n", args: []string{"--require-both"}, quorum: 2},
		{name: "--require-both=false", args: []string{"--require-both=false", "--yes"}, quorum: 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			timKey := w.key("tim", sshsig.KeyTypeEd25519)
			priyaKey := w.key("priya", sshsig.KeyTypeEd25519)
			dir := filepath.Join(t.TempDir(), "policy")
			first := w.printedAnchor(w.must(w.run("tim", "", initCommand, "init", "--dir", dir, "--admin", "tim="+timKey, "--bundle-key", bundleKey(t, "build-1"), "--yes")))

			base := copyDir(t, dir)
			addSecondAdmin(t, dir, "priya", priyaKey)
			args := append([]string{"sign", "--base", base, "--dir", dir, "--key", timKey}, c.args...)
			r := w.must(w.run("tim", c.stdin, signCommand, args...))
			if got := strings.Contains(r.stderr, question); got != c.asked {
				t.Errorf("asked: %v, want %v\nstderr:\n%s", got, c.asked, r.stderr)
			}
			if c.asked && !strings.Contains(r.stderr, "Then a lost key is replaced with your backup key and the other admin's signature, so each admin should register a backup key.") {
				t.Errorf("the question does not say what a lost key then needs:\n%s", r.stderr)
			}
			yaml, err := os.ReadFile(filepath.Join(dir, "admins.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			want := map[int64]string{1: "\n  admins: 1\n", 2: "\n  admins: 2\n"}[c.quorum]
			if !strings.Contains(string(yaml), want) {
				t.Errorf("admins.yaml does not hold %q:\n%s", want, yaml)
			}
			releaseCheck(t, dir, first, w.now.Unix(), findIn(readDir(t, base).snapshot.Payload))
			records, err := signing.ToolWalk(readDir(t, dir).chain, w.now.Unix())
			if err != nil {
				t.Fatal(err)
			}
			if head := records[len(records)-1]; len(head.Admins) != 2 || int64(head.Quorum.Admins) != c.quorum {
				t.Errorf("the new record has %d admins and quorum.admins %d, want 2 and %d", len(head.Admins), head.Quorum.Admins, c.quorum)
			}
			if stays := strings.Contains(r.stdout, "quorum.admins stays 1"); stays != (c.quorum == 1) {
				t.Errorf("says quorum.admins stays 1: %v, with quorum %d:\n%s", stays, c.quorum, r.stdout)
			}
		})
	}

	// Answering no to signing writes nothing, admins.yaml included.
	w := newWorld(t)
	timKey := w.key("tim", sshsig.KeyTypeEd25519)
	priyaKey := w.key("priya", sshsig.KeyTypeEd25519)
	dir := filepath.Join(t.TempDir(), "policy")
	w.must(w.run("tim", "", initCommand, "init", "--dir", dir, "--admin", "tim="+timKey, "--bundle-key", bundleKey(t, "build-1"), "--yes"))
	base := copyDir(t, dir)
	addSecondAdmin(t, dir, "priya", priyaKey)
	r := w.run("tim", "y\nn\n", signCommand, "sign", "--base", base, "--dir", dir, "--key", timKey)
	if r.code == 0 {
		t.Fatalf("signing went ahead after no:\n%s", r.stdout)
	}
	if yaml, _ := os.ReadFile(filepath.Join(dir, "admins.yaml")); !strings.Contains(string(yaml), "\n  admins: 1\n") {
		t.Errorf("admins.yaml changed though nothing was signed:\n%s", yaml)
	}

	// A team of two that changes something else is not asked.
	w = newWorld(t)
	timKey = w.key("tim", sshsig.KeyTypeEd25519)
	priyaKey = w.key("priya", sshsig.KeyTypeEd25519)
	dir = filepath.Join(t.TempDir(), "policy")
	w.must(w.run("tim", "", initCommand, "init", "--dir", dir, "--admin", "tim="+timKey, "--admin", "priya="+priyaKey, "--key", timKey, "--quorum", "1,1,1", "--bundle-key", bundleKey(t, "build-1"), "--yes"))
	base = copyDir(t, dir)
	editFile(t, dir, "admins.yaml", "privileged: 24h", "privileged: 12h")
	r = w.must(w.run("tim", "y\n", signCommand, "sign", "--base", base, "--dir", dir, "--key", timKey))
	if strings.Contains(r.stderr, question) {
		t.Errorf("a team of two was asked:\n%s", r.stderr)
	}
}

// addSecondAdmin adds name, with the key in the .pub file at key, to the
// admins of admins.yaml in dir.
func addSecondAdmin(t *testing.T, dir, name, key string) {
	t.Helper()
	line, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	editFile(t, dir, "admins.yaml", "bundle_keys:", "  "+name+":\n    keys:\n      - \""+strings.TrimSpace(string(line))+"\"\nbundle_keys:")
}
