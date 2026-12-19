package setup

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/policyhost/github/fakegithub"
	"bunkhouse.io/internal/signing/sshsig"
)

// The findings of the review of 2026-12-17, area setup.

// copyTree copies the files of from into to, .git aside.
func copyTree(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.WalkDir(from, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, path)
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(to, rel), 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(to, rel), data, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// C2: while the first record waits for co-signers, a writer replaces it
// with a first record of their own that lists tim's key. tim's --repair
// signs nothing: it finds no signature of his on what it pulled, and says
// so, and configures no anchor.
func TestReviewSetupC2(t *testing.T) {
	w := newWorld(t)
	tomPub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	priyaPub, priyaKey := w.key("priya", "id_ed25519", sshsig.KeyTypeEd25519)
	w.gh.Keys["priya"] = []string{priyaKey.Public().String()}
	dir := filepath.Join(w.root, "tim", "policy")
	w.must(w.run(false, "", "--yes", "--admin", "tim="+tomPub, "--admin-github", "priya=priya", "--dir", dir))
	bare := w.gh.GitDirs["tim/bunkhouse-policy"]

	// priya, a writer, starts an organisation of her own that lists tim,
	// with quorums of one, and pushes it over tim's first record.
	w.gh.Accept("tim", "bunkhouse-policy", "priya")
	w.person = "priya"
	theirs := filepath.Join(w.root, "priya", "theirs")
	w.must(w.run(false, "", "--yes", "--host", "dir", "--admin", "priya="+priyaPub, "--admin", "tim="+tomPub, "--key", priyaPub, "--quorum", "1,1,1", "--dir", theirs))
	clone := filepath.Join(w.root, "priya", "clone")
	w.git(w.root, "clone", "--quiet", bare, clone)
	w.git(clone, "rm", "-r", "--quiet", ".")
	copyTree(t, theirs, clone)
	w.git(clone, "add", "-A")
	w.git(clone, "commit", "--quiet", "-m", "Start again")
	w.git(clone, "push", "--quiet", "origin", "main")
	pushed := w.git(bare, "rev-parse", "main")

	// Her organisation is not the one tim started.
	w.person = "tim"
	r := w.run(false, "", "--repair", "--yes")
	if r.code == 0 || !strings.Contains(r.stderr, "someone with write access replaced it") {
		t.Errorf("repair over another organisation: %s", r)
	}
	repaired := func(r result) {
		t.Helper()
		if anchorRE.MatchString(r.stdout) {
			t.Errorf("repair configured an anchor:\n%s", r.stdout)
		}
		if got := w.git(bare, "rev-parse", "main"); got != pushed {
			t.Error("repair pushed a commit")
		}
		if got := w.git(dir, "status", "--porcelain"); got != "" {
			t.Errorf("repair left changes:\n%s", got)
		}
		if _, err := os.Stat(filepath.Join(w.config(), "bunkhouse", "anchor")); err == nil {
			t.Error("an anchor is configured")
		}
	}
	repaired(r)

	// Her record could name tim's org_id as well, signed with a tool of
	// her own; here tim's settings take hers instead. It lacks tim's
	// signature, and repair does not add it.
	theirOrg, err := orgOf(theirs)
	if err != nil {
		t.Fatal(err)
	}
	setup := filepath.Join(w.config(), "bunkhouse", "setup")
	files, _ := filepath.Glob(filepath.Join(setup, "org-*.json"))
	if len(files) != 1 {
		t.Fatalf("settings: %v", files)
	}
	data, _ := os.ReadFile(files[0])
	ours := strings.TrimSuffix(filepath.Base(files[0]), ".json")
	os.Remove(files[0])
	os.WriteFile(filepath.Join(setup, theirOrg+".json"), []byte(strings.ReplaceAll(string(data), ours, theirOrg)), 0o600)
	r = w.run(false, "", "--repair", "--yes")
	if r.code == 0 || !strings.Contains(r.stderr, "signs nothing") || !strings.Contains(r.stderr, "init --cosign") || strings.Contains(r.stdout, "You sign as") {
		t.Errorf("repair over a first record tim did not sign: %s", r)
	}
	repaired(r)
}

// enrolledOnGitHub is tim's organisation on GitHub with the machine gpu-1
// accepted and merged: its entry, with fetchKey, on main, and its deploy
// key on the bundle's repository. It returns the working copy.
func enrolledOnGitHub(w *world, fetchKey string) string {
	w.t.Helper()
	tomPub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "tim", "policy")
	w.must(w.run(false, "", "--yes", "--admin", "tim="+tomPub, "--dir", dir))
	bare := w.gh.GitDirs["tim/bunkhouse-policy"]
	os.MkdirAll(filepath.Join(dir, "machines"), 0o755)
	os.WriteFile(filepath.Join(dir, "machines/dev.yaml"), []byte("schema: 1\nkind: delegated\nlogin: [user:tim]\nsudo: [user:tim]\n"), 0o644)
	w.must(w.command(dir, "", "sign", "--yes", "--bump"))
	w.git(bare, "update-ref", "refs/heads/main", "refs/heads/bunkhouse/sign")
	w.git(dir, "checkout", "--quiet", "--", ".")
	w.must(w.command(dir, machineEntry("gpu-1", "gpu-1", fetchKey), "machine", "accept", "--yes"))
	w.git(bare, "update-ref", "refs/heads/main", "refs/heads/bunkhouse/enroll-gpu-1")
	return dir
}

// machineEntry is the entry a machine prints, named name, with the host
// key of hostKey.
func machineEntry(name, hostKey, fetchKey string) string {
	return "  " + name + ":\n    host_key: \"" + verifytest.HostKey(hostKey) + "\"\n    age_recipient: " + ageRecipient + "\n    tags: [tag:dev]\n    enrolled_at: 2026-12-17T09:30:00Z\n    fetch_key: \"" + fetchKey + "\"\n"
}

// H4: an entry under the name of an enrolled machine, with another host
// key, is refused, and the enrolled machine keeps its deploy key: the
// entry is checked before the bundle's repository is touched.
func TestReviewSetupH4(t *testing.T) {
	w := newWorld(t)
	const fetchKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd bunkhouse gpu-1"
	dir := enrolledOnGitHub(w, fetchKey)
	before := machineKey(w, "gpu-1")
	if before == nil || before.Key+" bunkhouse gpu-1" != fetchKey {
		t.Fatalf("gpu-1's deploy key: %+v", before)
	}

	const other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHNy7/mbQV0xwToBMyXR4qhK1BHwlappNDmGLf6Kssr2 bunkhouse gpu-1"
	r := w.command(dir, machineEntry("gpu-1", "impostor", other), "machine", "accept", "--yes")
	if r.code == 0 || !strings.Contains(r.stderr, "enrolled already") {
		t.Errorf("an entry under gpu-1's name: %s", r)
	}
	keys := w.gh.DeployKeysOf("tim", "bunkhouse-bundles")
	var readers []string
	for _, k := range keys {
		if k.ReadOnly {
			readers = append(readers, k.Title+" "+k.Key)
		}
	}
	if len(readers) != 1 || readers[0] != "bunkhouse gpu-1 "+strings.TrimSuffix(fetchKey, " bunkhouse gpu-1") {
		t.Errorf("deploy keys after the refusal: %v", readers)
	}
}

// H5: without the working copy, the machines of the accepted policy are
// not known, and --repair takes away no machine's deploy key.
func TestReviewSetupH5(t *testing.T) {
	w := newWorld(t)
	const fetchKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd bunkhouse gpu-1"
	dir := enrolledOnGitHub(w, fetchKey)
	w.chdir(w.root)
	// Windows removes no directory that this process holds: as its working
	// directory, or open, as t.Chdir keeps the one it leaves.
	if held, _ := heldIn(dir); len(held) > 0 {
		t.Fatalf("the test holds the working copy, so Windows could not remove it: %s", strings.Join(held, "; "))
	}
	if err := removeAll(dir); err != nil {
		t.Fatal(err)
	}
	r := w.run(false, "", "--repair", "--yes")
	if k := machineKey(w, "gpu-1"); k == nil {
		t.Errorf("repair without the working copy took gpu-1's key away: %s", r)
	}
	if !strings.Contains(r.stdout, "machines' deploy keys are not checked") {
		t.Errorf("repair does not say what it could not check: %s", r)
	}
}

// H8: the first push failed. --repair pushes it, though origin has no
// branch to fetch or pull yet, with one admin and while the first record
// waits for a second.
func TestReviewSetupH8(t *testing.T) {
	for _, admins := range [][]string{nil, {"--admin-github", "priya=priya"}} {
		w := newWorld(t)
		tomPub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
		_, priyaKey := w.key("priya", "id_ed25519", sshsig.KeyTypeEd25519)
		w.gh.Keys["priya"] = []string{priyaKey.Public().String()}
		bare := w.gh.GitDirs["tim/bunkhouse-policy"]
		os.RemoveAll(bare)
		dir := filepath.Join(w.root, "tim", "policy")
		args := append([]string{"--yes", "--admin", "tim=" + tomPub, "--dir", dir}, admins...)
		if r := w.run(false, "", args...); r.code == 0 || !strings.Contains(r.stderr, "pushing the first commit") {
			t.Fatalf("init with nowhere to push: %s", r)
		}
		w.git(w.root, "init", "--quiet", "--bare", "--initial-branch=main", bare)
		r := w.run(false, "", "--repair", "--yes")
		if !strings.Contains(r.stdout, "Pushed the first commit.") || w.git(bare, "rev-parse", "main") != w.git(dir, "rev-parse", "main") {
			t.Errorf("repair after a failed push, %v: %s", admins, r)
		}
	}
}

// H6: machine remove takes away the deploy key that reads with the
// machine's fetch key, as --check finds it, whatever its title, and no key
// that only has the machine's title.
func TestReviewSetupH6(t *testing.T) {
	w := newWorld(t)
	const fetchKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd bunkhouse gpu-1"
	const other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHNy7/mbQV0xwToBMyXR4qhK1BHwlappNDmGLf6Kssr2"
	dir := enrolledOnGitHub(w, fetchKey)
	w.gh.Lock()
	bundles := w.gh.Repos["tim/bunkhouse-bundles"]
	for _, k := range bundles.DeployKeys {
		if k.Title == "bunkhouse gpu-1" {
			k.Title = "gpu-1, renamed by hand"
		}
	}
	bundles.DeployKeys = append(bundles.DeployKeys, &fakegithub.DeployKey{ID: 98, Title: "bunkhouse gpu-1", Key: other, ReadOnly: true})
	w.gh.Unlock()

	w.must(w.command(dir, "", "machine", "remove", "gpu-1", "--yes"))
	var readers []string
	for _, k := range w.gh.DeployKeysOf("tim", "bunkhouse-bundles") {
		if k.ReadOnly {
			readers = append(readers, k.Key)
		}
	}
	if len(readers) != 1 || readers[0] != other {
		t.Errorf("the keys that read after gpu-1 is removed: %v", readers)
	}
}

// A machine enrolled again with a new fetch key: machine accept gives the
// new key access and takes away the old one, found by the key, not by the
// title. A key that only has the machine's title is left, and reported as
// stale, by accept and by --check.
func TestMachineEnrolledAgain(t *testing.T) {
	w := newWorld(t)
	const fetchKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd bunkhouse gpu-1"
	const stranger = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHNy7/mbQV0xwToBMyXR4qhK1BHwlappNDmGLf6Kssr2"
	dir := enrolledOnGitHub(w, fetchKey)
	w.gh.Lock()
	bundles := w.gh.Repos["tim/bunkhouse-bundles"]
	for _, k := range bundles.DeployKeys {
		if k.Title == "bunkhouse gpu-1" {
			// The old key under another title is still found by the key.
			k.Title = "gpu-1, renamed by hand"
		}
	}
	bundles.DeployKeys = append(bundles.DeployKeys, &fakegithub.DeployKey{ID: 97, Title: "bunkhouse gpu-1", Key: stranger, ReadOnly: true})
	w.gh.Unlock()

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, _ := ssh.NewPublicKey(pub)
	newKey := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
	r := w.must(w.command(dir, machineEntry("gpu-1", "gpu-1", newKey+" bunkhouse gpu-1"), "machine", "accept", "--yes"))
	if !strings.Contains(r.stdout, `Stale: the deploy key "bunkhouse gpu-1" (id 97)`) {
		t.Errorf("accept does not report the stale key:\n%s", r)
	}
	readers := map[string]string{}
	for _, k := range w.gh.DeployKeysOf("tim", "bunkhouse-bundles") {
		if k.ReadOnly {
			readers[k.Key] = k.Title
		}
	}
	want := map[string]string{newKey: "bunkhouse gpu-1", stranger: "bunkhouse gpu-1"}
	if len(readers) != len(want) || readers[newKey] != want[newKey] || readers[stranger] != want[stranger] {
		t.Errorf("the keys that read after gpu-1 is enrolled again: %v", readers)
	}

	// Once the change is accepted, --check reports the stale key.
	rp := w.gh.Repo("tim", "bunkhouse-policy")
	w.git(w.gh.GitDirs["tim/bunkhouse-policy"], "update-ref", "refs/heads/main", "refs/heads/"+rp.Pulls[len(rp.Pulls)-1].Head)
	r = w.run(false, "", "--check")
	if !strings.Contains(r.stdout, `the deploy key "bunkhouse gpu-1" reads tim/bunkhouse-bundles and is titled for gpu-1, and machines/enrolled.yaml gives gpu-1 another fetch key`) {
		t.Errorf("--check:\n%s", r)
	}
}

// H7: while the pull request that removes a machine is open, --repair does
// not give the machine back the key machine remove took away; once the
// pull request is closed unmerged, it does.
func TestReviewSetupH7(t *testing.T) {
	w := newWorld(t)
	const fetchKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd bunkhouse gpu-1"
	dir := enrolledOnGitHub(w, fetchKey)
	w.must(w.command(dir, "", "machine", "remove", "gpu-1", "--yes"))
	if machineKey(w, "gpu-1") != nil {
		t.Fatal("machine remove left the key")
	}
	rp := w.gh.Repo("tim", "bunkhouse-policy")
	pr := rp.Pulls[len(rp.Pulls)-1]
	if pr.State != "open" || !strings.HasPrefix(pr.Head, "bunkhouse/remove-gpu-1") {
		t.Fatalf("the removal: %+v", pr)
	}

	r := w.run(false, "", "--repair", "--yes")
	if machineKey(w, "gpu-1") != nil {
		t.Errorf("repair gave gpu-1 its key back while its removal waits: %s", r)
	}
	if !strings.Contains(r.stdout, "pull request") || !strings.Contains(r.stdout, "gpu-1") {
		t.Errorf("repair does not say why gpu-1 has no key: %s", r)
	}

	w.gh.Lock()
	pr.State = "closed"
	w.gh.Unlock()
	w.run(false, "", "--repair", "--yes")
	if k := machineKey(w, "gpu-1"); k == nil {
		t.Error("repair did not give gpu-1 its key back once the removal was closed")
	}
}

// H9: --repair writes the files init adds only inside the working copy: a
// symbolic link there that leads out of it is refused, and nothing is
// written where it leads.
func TestReviewSetupH9(t *testing.T) {
	w := newWorld(t)
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "policy")
	r := w.must(w.run(false, "", "--yes", "--admin", "tim="+pub, "--dir", dir))

	// The workflows are out of date: the settings name another release.
	path := filepath.Join(w.config(), "bunkhouse", "setup", anchorRE.FindString(r.stdout)[5:19]+".json")
	data := strings.Replace(string(mustRead(t, path)), `"bunkhouse_version": "main"`, `"bunkhouse_version": "v9.9.9"`, 1)
	if !strings.Contains(data, "v9.9.9") {
		t.Fatalf("settings:\n%s", data)
	}
	os.WriteFile(path, []byte(data), 0o600)
	// The working copy is out of Git, and its .github leads elsewhere.
	outside := filepath.Join(w.root, "elsewhere")
	os.MkdirAll(outside, 0o755)
	os.RemoveAll(filepath.Join(dir, ".git"))
	os.RemoveAll(filepath.Join(dir, ".github"))
	if err := os.Symlink(outside, filepath.Join(dir, ".github")); err != nil {
		t.Fatal(err)
	}

	r = w.run(false, "", "--repair", "--yes")
	entries, _ := os.ReadDir(outside)
	if len(entries) != 0 {
		t.Errorf("repair wrote outside the working copy: %v\n%s", entries, r)
	}
	if r.code == 0 {
		t.Errorf("repair went on: %s", r)
	}
}

// H10: a command commits the files it wrote and nothing else: a file the
// person staged for a commit of their own stays staged, out of the
// command's commit.
func TestReviewSetupH10(t *testing.T) {
	w := newWorld(t)
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	sarahPub, _ := w.key("sarah", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "policy")
	w.must(w.run(false, "", "--yes", "--host", "git", "--admin", "tim="+pub, "--dir", dir))
	os.WriteFile(filepath.Join(dir, "NOTES.md"), []byte("mine\n"), 0o644)
	w.git(dir, "add", "NOTES.md")

	w.must(w.command("", "", "person", "add", "sarah", "Sarah Chen", "--key", sarahPub))
	if files := w.git(dir, "show", "--name-only", "--format=", "HEAD"); strings.Contains(files, "NOTES.md") {
		t.Errorf("person add committed the staged NOTES.md:\n%s", files)
	}
	if st := w.git(dir, "status", "--porcelain"); st != "A  NOTES.md" {
		t.Errorf("status after person add:\n%s", st)
	}
}

// init --check warns of someone with write access whom init did not
// invite, and a warning alone fails nothing.
func TestCheckWarnsOfWriters(t *testing.T) {
	w := newWorld(t)
	tomPub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	w.must(w.run(false, "", "--yes", "--admin", "tim="+tomPub, "--dir", filepath.Join(w.root, "tim", "policy")))
	w.gh.Lock()
	w.gh.Repos["tim/bunkhouse-policy"].Collaborators["mallory"] = "write"
	w.gh.Unlock()
	r := w.run(false, "", "--check")
	if r.code != 0 || !strings.Contains(r.stdout, "- Warning: mallory can write to tim/bunkhouse-policy, and init did not invite them") {
		t.Errorf("--check:\n%s", r)
	}
}
