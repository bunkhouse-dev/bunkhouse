package setup

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"bunkhouse.io/internal/build/bundlekey"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/localfile"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/policyhost/github"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
)

// headBundleKeys are the names of the bundle keys that the last record of
// the chain on ref of the repository bare lists.
func headBundleKeys(t *testing.T, w *world, bare, ref string) []string {
	t.Helper()
	chain, err := signed.ReadChain([]byte(w.git(bare, "show", ref+":"+signed.ChainFile) + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := signing.ParseAdminsRecord(chain[len(chain)-1].Payload)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, k := range r.BundleKeys {
		names = append(names, k.ID)
	}
	return names
}

// keyFiles are the bundle keys kept for org on this machine.
func keyFiles(t *testing.T, w *world, org string) []string {
	t.Helper()
	entries, _ := os.ReadDir(filepath.Join(w.config(), "bunkhouse", "bundle-keys", org))
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// C1 and C2: "A stolen bundle key is answered by replacing it, which starts
// a new admins record", and a key near its not_after is replaced before it
// expires. bundle-key replace makes the key and lists it; sign signs.
func TestBundleKeyReplace(t *testing.T) {
	w := newWorld(t)
	tomPub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "tim", "policy")
	w.must(w.run(false, "", "--yes", "--admin", "tim="+tomPub, "--dir", dir))
	bare := w.gh.GitDirs["tim/bunkhouse-policy"]
	rp := w.gh.Repo("tim", "bunkhouse-policy")
	org, err := orgOf(dir)
	if err != nil {
		t.Fatal(err)
	}
	adminsYAML := func() string { return string(mustRead(t, filepath.Join(dir, "admins.yaml"))) }
	before := adminsYAML()
	head := w.git(dir, "rev-parse", "HEAD")

	// Before the key expires: a new key is appended, and the old one stays
	// listed. Nothing is committed: sign commits the change it signs.
	r := w.must(w.command(dir, "", "bundle-key", "replace"))
	added, ok := strings.CutPrefix(adminsYAML(), before)
	m := regexp.MustCompile(`^  build-2026-12-17:\n    ed25519: "([A-Za-z0-9+/]{43}=)"\n    not_after: 2027-03-17T10:00:00Z\n$`).FindStringSubmatch(added)
	if !ok || m == nil {
		t.Fatalf("admins.yaml:\n%s\n%s", adminsYAML(), r)
	}
	keyDir := filepath.Join(w.config(), "bunkhouse", "bundle-keys", org)
	keyFile := filepath.Join(keyDir, "build-2026-12-17.key")
	key, err := bundlekey.Load(keyFile, nil)
	if err != nil || bundlekey.Public(key) != m[1] {
		t.Fatalf("the private half: %v", err)
	}
	for path, want := range map[string]os.FileMode{keyFile: 0o600, keyDir: 0o700, filepath.Dir(keyDir): 0o700} {
		if runtime.GOOS == "windows" {
			break // the access list is checked below
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: %v, %v, want mode %o", path, info.Mode(), err, want)
		}
	}
	if f, err := os.Open(keyFile); err != nil || localfile.CheckPrivate(f) != nil {
		t.Errorf("%s is not private: %v", keyFile, err)
	} else {
		f.Close()
	}
	install := "2. Once the change is accepted, give the build job the new key; this deletes the copy here:\n       bunkhouse bundle-key install build-2026-12-17 --org " + org + "\n"
	if !strings.Contains(r.stdout, install) || strings.Contains(r.stdout, "gh secret") || !strings.Contains(r.stdout, "1. bunkhouse sign") ||
		!strings.Contains(r.stdout, "Until then the build job signs with the key it has") || strings.Contains(r.stdout, "Delete") {
		t.Errorf("replace:\n%s", r)
	}
	if w.git(dir, "rev-parse", "HEAD") != head || w.git(dir, "status", "--porcelain") != "M admins.yaml" {
		t.Errorf("replace committed, or changed more than admins.yaml: %s", w.git(dir, "status", "--porcelain"))
	}

	// sign signs a new admins record that lists both keys, and proposes it.
	w.must(w.command(dir, "", "sign", "--yes"))
	branch := rp.Pulls[len(rp.Pulls)-1].Head
	if got := headBundleKeys(t, w, bare, branch); !slices.Equal(got, []string{"build-2026-12", "build-2026-12-17"}) {
		t.Errorf("the signed record lists %v", got)
	}

	// install refuses while the change is not accepted: the build job
	// would sign bundles no host accepts.
	oldSecret, _ := w.gh.Open("tim", "bunkhouse-policy", github.Environment, github.BundleKeySecret)
	if r := w.command(dir, "", "bundle-key", "install", "build-2026-12-17"); r.code == 0 || !strings.Contains(r.stderr, "the accepted policy (origin/main) does not list this bundle key yet") {
		t.Errorf("install before the change is accepted: %s", r)
	}
	if got, _ := w.gh.Open("tim", "bunkhouse-policy", github.Environment, github.BundleKeySecret); !bytes.Equal(got, oldSecret) {
		t.Error("a refused install changed the build job's key")
	}

	// Merged on GitHub, which leaves main here behind: replace refuses, and
	// writes nothing.
	w.git(bare, "update-ref", "refs/heads/main", "refs/heads/"+branch)
	before = adminsYAML()
	if r := w.command(dir, "", "bundle-key", "replace", "--retire", "build-2026-12-17"); r.code == 0 || !strings.Contains(r.stderr, "main here is behind origin/main") {
		t.Errorf("replace behind: %s", r)
	}
	if adminsYAML() != before || len(keyFiles(t, w, org)) != 1 {
		t.Errorf("a refused replace wrote something: %v", keyFiles(t, w, org))
	}
	w.git(dir, "merge", "--quiet", "--ff-only", "origin/main")

	// Accepted: install gives the build job the key, as init stored the
	// first, and deletes the copy here.
	r = w.must(w.command(dir, "", "bundle-key", "install"))
	if got, ok := w.gh.Open("tim", "bunkhouse-policy", github.Environment, github.BundleKeySecret); !ok || string(got) != base64.StdEncoding.EncodeToString(key.Seed()) {
		t.Errorf("the build job's key after install: %q\n%s", got, r)
	}
	if !strings.Contains(r.stdout, "lists the bundle key build-2026-12-17, expiring at 2027-03-17T10:00:00Z") || len(keyFiles(t, w, org)) != 0 {
		t.Errorf("install:\n%s\nkept: %v", r, keyFiles(t, w, org))
	}
	if r := w.command(dir, "", "bundle-key", "install", "build-2026-12-17"); r.code == 0 || !strings.Contains(r.stderr, "no bundle key build-2026-12-17 is kept here") {
		t.Errorf("install again: %s", r)
	}

	// The new key is stolen: it is retired at once. The command appends the
	// next one and says which lines to delete, since a tool only appends.
	before = adminsYAML()
	r = w.must(w.command(dir, "", "bundle-key", "replace", "--retire", "build-2026-12-17"))
	lines := regexp.MustCompile(`The stolen key build-2026-12-17 is retired at once.* lines (\d+) to (\d+):`).FindStringSubmatch(r.stdout)
	if lines == nil || !strings.Contains(r.stdout, "1. Delete the lines above.") || !strings.Contains(r.stdout, "as soon as the change is accepted") {
		t.Fatalf("replace --retire:\n%s", r)
	}
	first, _ := strconv.Atoi(lines[1])
	last, _ := strconv.Atoi(lines[2])
	text := strings.Split(adminsYAML(), "\n")
	if text[first-1] != "  build-2026-12-17:" || last != first+2 || !strings.Contains(r.stdout, "\n  "+text[first]+"\n") {
		t.Fatalf("lines %d to %d of:\n%s", first, last, adminsYAML())
	}
	if !strings.HasPrefix(adminsYAML(), before) || !strings.Contains(adminsYAML(), "  build-2026-12-17-2:\n") {
		t.Errorf("admins.yaml:\n%s", adminsYAML())
	}
	// The admin deletes them and signs: the record leaves the stolen key
	// out.
	os.WriteFile(filepath.Join(dir, "admins.yaml"), []byte(strings.Join(slices.Delete(text, first-1, last), "\n")), 0o644)
	w.must(w.command(dir, "", "sign", "--yes"))
	branch = rp.Pulls[len(rp.Pulls)-1].Head
	if got := headBundleKeys(t, w, bare, branch); !slices.Equal(got, []string{"build-2026-12", "build-2026-12-17-2"}) {
		t.Errorf("the record that retires the stolen key lists %v", got)
	}
	if got := keyFiles(t, w, org); !slices.Equal(got, []string{"build-2026-12-17-2.key"}) {
		t.Errorf("keys kept: %v", got)
	}

	// Refusals, each before anything is written.
	before = adminsYAML()
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"--retire", "build-1999-01"}, cli.ExitFailure, "lists no bundle key build-1999-01"},
		{[]string{"--retire", "build-2026-12", "--retire", "build-2026-12"}, cli.ExitFailure, "given twice"},
		{[]string{"--name", "build-2026-12"}, cli.ExitFailure, "build-2026-12 is listed already"},
		{[]string{"--name", "build-2026-12-17"}, cli.ExitFailure, "build-2026-12-17 is listed already, or was"},
		{[]string{"--expires", "2027-06-01T00:00:00Z"}, cli.ExitFailure, "more than 90 days"},
		{[]string{"--expires", "tomorrow"}, cli.ExitUsage, "--expires is a time"},
		{[]string{"now"}, cli.ExitUsage, `unexpected argument "now"`},
	} {
		r := w.command(dir, "", append([]string{"bundle-key", "replace"}, tc.args...)...)
		if r.code != tc.code || !strings.Contains(r.stderr, tc.want) {
			t.Errorf("replace %q: %s", tc.args, r)
		}
	}
	os.WriteFile(filepath.Join(dir, "admins.yaml"), []byte(before+"# work in progress\n"), 0o644)
	if r := w.command(dir, "", "bundle-key", "replace"); r.code == 0 || !strings.Contains(r.stderr, "not committed (admins.yaml)") {
		t.Errorf("replace with work in progress: %s", r)
	}
	w.git(dir, "checkout", "--quiet", "--", ".")
	if st := w.git(dir, "status", "--porcelain"); st != "" || len(keyFiles(t, w, org)) != 1 {
		t.Errorf("the refusals left %q and %v", st, keyFiles(t, w, org))
	}
}

// Without GitHub, the build job is wherever the team runs it: the command
// says where the key goes in general terms.
func TestBundleKeyReplaceLocalGit(t *testing.T) {
	w := newWorld(t)
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "policy")
	w.must(w.run(false, "", "--yes", "--host", "git", "--admin", "tim="+pub, "--dir", dir))
	r := w.must(w.command("", "", "bundle-key", "replace", "--name", "spare", "--expires", "2027-01-17T10:00:00Z"))
	if !strings.Contains(r.stdout, "as BUNKHOUSE_BUNDLE_KEY, or as the file it gives --bundle-key-file") || strings.Contains(r.stdout, "gh secret") ||
		!strings.Contains(r.stdout, "Added the bundle key spare to admins.yaml, expiring at 2027-01-17T10:00:00Z") {
		t.Errorf("replace:\n%s", r)
	}
	r = w.must(w.command(dir, "", "sign", "--yes"))
	if !strings.Contains(r.stdout, "Committed on main") {
		t.Errorf("sign:\n%s", r)
	}
	if got := headBundleKeys(t, w, dir, "main"); !slices.Equal(got, []string{"build-2026-12", "spare"}) {
		t.Errorf("the signed record lists %v", got)
	}
	// install has no build job to give the key to here, and keeps it.
	if r := w.command(dir, "", "bundle-key", "install"); r.code == 0 || !strings.Contains(r.stderr, "runs no build job") {
		t.Errorf("install without a build job: %s", r)
	}
	org, _ := orgOf(dir)
	if got := keyFiles(t, w, org); !slices.Equal(got, []string{"spare.key"}) {
		t.Errorf("keys kept: %v", got)
	}
}

func TestInstallSteps(t *testing.T) {
	gh := &settings{OrgID: "org-7f3k2m9xq4", Host: "github", GitHub: &githubSettings{API: github.DefaultAPI, Owner: "acme", Repo: "policy"}}
	if got := installSteps(gh, "build-2027-01", "/k/new key"); !slices.Equal(got, []string{"bunkhouse bundle-key install build-2027-01 --org org-7f3k2m9xq4"}) {
		t.Errorf("GitHub: %q", got)
	}
	for _, s := range []*settings{nil, {Host: "git"}} {
		if got := installSteps(s, "spare", "/k/key"); !strings.Contains(got[0], "BUNKHOUSE_BUNDLE_KEY") || got[1] != "rm /k/key" {
			t.Errorf("without a build job: %q", got)
		}
	}
}

// A replace whose change was not kept leaves its key file behind: the next
// replace on the same day does not write over it.
func TestBundleKeyReplaceKeepsEveryKey(t *testing.T) {
	w := newWorld(t)
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "policy")
	w.must(w.run(false, "", "--yes", "--host", "dir", "--admin", "tim="+pub, "--dir", dir))
	org, err := orgOf(dir)
	if err != nil {
		t.Fatal(err)
	}
	before := string(mustRead(t, filepath.Join(dir, "admins.yaml")))

	// Outside Git there is nothing to fetch: the change is made in the
	// directory as it is.
	r := w.must(w.command(dir, "", "bundle-key", "replace"))
	if !strings.Contains(r.stdout, "Added the bundle key build-2026-12-17") {
		t.Fatalf("replace:\n%s", r)
	}
	keyFile := filepath.Join(w.config(), "bunkhouse", "bundle-keys", org, "build-2026-12-17.key")
	kept := mustRead(t, keyFile)

	os.WriteFile(filepath.Join(dir, "admins.yaml"), []byte(before), 0o644)
	r = w.command(dir, "", "bundle-key", "replace")
	if r.code != cli.ExitFailure || !strings.Contains(r.stderr, keyFile+" is there already") || !strings.Contains(r.stderr, "give another --name") {
		t.Errorf("replace over a kept key: %s", r)
	}
	if !bytes.Equal(mustRead(t, keyFile), kept) || string(mustRead(t, filepath.Join(dir, "admins.yaml"))) != before {
		t.Error("the refused replace changed the key file or admins.yaml")
	}
	w.must(w.command(dir, "", "bundle-key", "replace", "--name", "build-again"))
}
