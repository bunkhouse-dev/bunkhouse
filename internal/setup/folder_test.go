package setup

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/checkcmd"
	"bunkhouse.io/internal/signing/sshsig"
)

// folderWorld is an organisation in local Git: tim, its admin, and sarah;
// the groups eng and readers; the delegated tag dev and the protected tag
// gpu.
func folderWorld(t *testing.T) (*world, string) {
	w := newWorld(t)
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	sarahPub, _ := w.key("sarah", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "policy")
	w.must(w.run(false, "", "--yes", "--no-starter-tag", "--host", "git", "--admin", "tim="+pub, "--dir", dir, "--name", "Ana Okafor"))
	w.must(w.command("", "", "person", "add", "sarah", "Sarah Chen", "--key", sarahPub))
	w.must(w.command(dir, "", "group", "add", "eng", "--member", "user:sarah", "--member", "user:tim"))
	w.must(w.command(dir, "", "group", "add", "readers", "--member", "user:tim"))
	w.must(w.command(dir, "", "tag", "add", "dev", "--delegated", "--login", "group:eng", "--yes"))
	w.must(w.command(dir, "", "tag", "add", "gpu", "--protected", "--login", "group:eng", "--yes"))
	return w, dir
}

// check runs bunkhouse check on the policy directory against main.
func (w *world) check(dir string) result {
	w.t.Helper()
	var stdout, stderr strings.Builder
	env := &cli.Env{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr}
	code := (&cli.Program{Name: "bunkhouse", Commands: []cli.Command{checkcmd.Command()}}).Run(context.Background(), env, []string{"check", "--dir", dir, "--base-ref", "main"})
	return result{code, stdout.String(), stderr.String()}
}

// bunkhouse folder on a delegated tag: no signature, every change in
// place, and what is written passes bunkhouse check.
func TestFolderDelegated(t *testing.T) {
	w, dir := folderWorld(t)
	sig := func() string { return w.git(dir, "rev-parse", "HEAD:privileged.sig.json") }
	devFile := filepath.Join(dir, "machines/dev.yaml")
	head := "schema: 1\nkind: delegated\nlogin: [group:eng]\n"

	before := sig()
	r := w.must(w.command(dir, "", "folder", "add", "/scratch/eng", "--tag", "dev", "--group", "eng"))
	has(t, r, "Each machine of tag:dev keeps /scratch/eng for group:eng, which owns it and writes in it.",
		"Committed on main", folderNoSignature)
	if sig() != before {
		t.Error("a delegated tag's folder changed the signed snapshot")
	}
	if log := w.git(dir, "log", "-1", "--format=%s"); log != "Add the shared folder /scratch/eng to the tag dev" {
		t.Errorf("commit %q", log)
	}
	if got, want := string(mustRead(t, devFile)), head+"shared_folders:\n  - path: /scratch/eng\n    group: group:eng\n"; got != want {
		t.Errorf("dev.yaml:\n%s\nwant:\n%s", got, want)
	}

	// Groups and tags with their prefixes; set adds the optional keys,
	// then clears them.
	w.must(w.command(dir, "", "folder", "add", "/data/eng", "--tag", "tag:dev", "--group", "group:eng", "--read-only-for", "group:readers", "--needs-mount", "/data"))
	want := head + "shared_folders:\n  - path: /data/eng\n    group: group:eng\n    needs_mount: /data\n    read_only_for: group:readers\n  - path: /scratch/eng\n    group: group:eng\n"
	if got := string(mustRead(t, devFile)); got != want {
		t.Errorf("dev.yaml:\n%s\nwant:\n%s", got, want)
	}
	if r := w.check(dir); r.code != 0 {
		t.Fatalf("check: %s", r)
	}
	r = w.must(w.command(dir, "", "folder", "set", "/data/eng", "--tag", "dev", "--no-read-only-for", "--no-needs-mount"))
	has(t, r, folderNoSignature)
	if log := w.git(dir, "log", "-1", "--format=%s"); log != "Change the shared folder /data/eng of the tag dev: no needs_mount, no read_only_for" {
		t.Errorf("commit %q", log)
	}
	if got, want := string(mustRead(t, devFile)), head+"shared_folders:\n  - path: /data/eng\n    group: group:eng\n  - path: /scratch/eng\n    group: group:eng\n"; got != want {
		t.Errorf("dev.yaml:\n%s\nwant:\n%s", got, want)
	}

	// show and list.
	r = w.must(w.command(dir, "", "folder", "show", "/scratch/eng"))
	for _, want := range []string{"/scratch/eng on tag:dev, delegated\n", "  Group                 group:eng: owns it and writes in it\n", "  Read-only for         none\n",
		"  Needs mount           none: made whether or not anything is mounted\n", "  Machines              none\n", "  Signed                no\n"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("show lacks %q:\n%s", want, r.stdout)
		}
	}
	r = w.must(w.command(dir, "", "folder", "list"))
	if want := "/data/eng                        tag:dev              group:eng\n/scratch/eng                     tag:dev              group:eng\n"; r.stdout != want {
		t.Errorf("list:\n%q\nwant:\n%q", r.stdout, want)
	}
	if r := w.command(dir, "", "folder", "show", "/scratch/en"); r.code == 0 || !strings.Contains(r.stderr, `no tag shares the folder "/scratch/en" (did you mean "/scratch/eng"?)`) {
		t.Errorf("show, no such folder: %s", r)
	}

	// A rule of C1 refuses the change in bunkhouse check's words, and
	// nothing is written.
	at := w.git(dir, "rev-parse", "HEAD")
	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{"/home/eng", "--group", "eng"}, `the shared folder "/home/eng" is not a shared folder path: a shared folder is under /data, /srv, /scratch, /shared or /mnt`},
		{[]string{"/scratch/eng/sub", "--group", "eng"}, "no two entries share a path or have one inside the other"},
		{[]string{"/data/x", "--group", "nobody"}, `shared_folders names "group:nobody", and there is no such group in groups.yaml or people/idp-groups.yaml`},
		{[]string{"/data/x", "--group", "eng", "--needs-mount", "/srv"}, "needs_mount is the folder or a directory above it"},
	} {
		r := w.command(dir, "", append([]string{"folder", "add", "--tag", "dev"}, tt.args...)...)
		if r.code == 0 || !strings.Contains(r.stderr, tt.want) {
			t.Errorf("%q: %s\nwant %q", tt.args, r, tt.want)
		}
	}
	if w.git(dir, "rev-parse", "HEAD") != at {
		t.Error("a refused change was committed")
	}

	// remove keeps the other entry, and says nothing is deleted.
	r = w.must(w.command(dir, "", "folder", "remove", "/data/eng", "--tag", "dev"))
	has(t, r, "The machines of tag:dev stop managing /data/eng. They delete nothing: the folder and its files stay as they are.", folderNoSignature)
	if got, want := string(mustRead(t, devFile)), head+"shared_folders:\n  - path: /scratch/eng\n    group: group:eng\n"; got != want {
		t.Errorf("dev.yaml:\n%s\nwant:\n%s", got, want)
	}
	w.must(w.command(dir, "", "folder", "remove", "/scratch/eng", "--tag", "dev"))
	if got := string(mustRead(t, devFile)); got != head {
		t.Errorf("dev.yaml:\n%s\nwant:\n%s", got, head)
	}
	if r := w.check(dir); r.code != 0 {
		t.Fatalf("check: %s", r)
	}
	if st := w.git(dir, "status", "--porcelain"); st != "" {
		t.Errorf("left behind:\n%s", st)
	}

	for _, args := range [][]string{
		{"folder", "add", "/data/x", "--group", "eng"},
		{"folder", "add", "/data/x", "--tag", "dev"},
		{"folder", "add", "--tag", "dev", "--group", "eng"},
		{"folder", "add", "/data/x", "/data/y", "--tag", "dev", "--group", "eng"},
		{"folder", "set", "/data/x", "--group", "eng"},
		{"folder", "set", "/data/x", "--tag", "dev", "--needs-mount", "/data", "--no-needs-mount"},
		{"folder", "set", "/data/x", "--tag", "dev", "--read-only-for", "readers", "--no-read-only-for"},
		{"folder", "remove", "/data/x"},
		{"folder", "show"},
		{"folder", "list", "/data/x"},
	} {
		if r := w.command(dir, "", args...); r.code != cli.ExitUsage {
			t.Errorf("%q: %s", args, r)
		}
	}
}

// bunkhouse folder on a protected tag: an admin signs the change in the
// same commit; anyone else proposes it and is told who signs it.
func TestFolderProtected(t *testing.T) {
	w, dir := folderWorld(t)
	sig := func() string { return w.git(dir, "rev-parse", "HEAD:privileged.sig.json") }
	gpuFile := filepath.Join(dir, "machines/gpu.yaml")
	head := "schema: 1\nkind: protected\nlogin: [group:eng]\n"

	before := sig()
	r := w.must(w.command(dir, "", "folder", "add", "/data/ml", "--tag", "gpu", "--group", "eng", "--needs-mount", "/data", "--yes"))
	has(t, r, "Each machine of tag:gpu keeps /data/ml for group:eng, which owns it and writes in it. Nothing is made there until /data is a mount point.",
		"The change is signed.")
	if strings.Contains(r.stdout, "No signature is needed") {
		t.Errorf("protected, said unsigned:\n%s", r)
	}
	if sig() == before {
		t.Error("the snapshot did not change")
	}
	if files := w.git(dir, "show", "--name-only", "--format=", "HEAD"); !strings.Contains(files, "machines/gpu.yaml") || !strings.Contains(files, "privileged.sig.json") {
		t.Errorf("the commit has %s", files)
	}
	if got, want := string(mustRead(t, gpuFile)), head+"shared_folders:\n  - path: /data/ml\n    group: group:eng\n    needs_mount: /data\n"; got != want {
		t.Errorf("gpu.yaml:\n%s\nwant:\n%s", got, want)
	}
	if r := w.check(dir); r.code != 0 {
		t.Fatalf("check: %s", r)
	}

	before = sig()
	w.must(w.command(dir, "", "folder", "set", "/data/ml", "--tag", "gpu", "--read-only-for", "readers", "--yes"))
	if sig() == before {
		t.Error("set: the snapshot did not change")
	}
	r = w.must(w.command(dir, "", "folder", "show", "/data/ml", "--tag", "gpu"))
	for _, want := range []string{"/data/ml on tag:gpu, protected\n", "  Read-only for         group:readers: reads it and does not write\n", "  Needs mount           /data: nothing is made until it is mounted\n", "  Signed                yes: a change is signed by an admin\n"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("show lacks %q:\n%s", want, r.stdout)
		}
	}
	r = w.must(w.command(dir, "", "folder", "list", "--tag", "gpu", "--json"))
	var rows []folderRow
	if err := json.Unmarshal([]byte(r.stdout), &rows); err != nil || len(rows) != 1 || rows[0].Tag != "gpu" || rows[0].Kind != "protected" || rows[0].Path != "/data/ml" ||
		rows[0].Group != "group:eng" || rows[0].ReadOnlyFor != "group:readers" || rows[0].NeedsMount != "/data" || rows[0].Machines == nil {
		t.Errorf("list --json: %v\n%s", err, r)
	}
	if r := w.command(dir, "", "folder", "list", "--tag", "gp"); r.code == 0 || !strings.Contains(r.stderr, `there is no tag "gp": no file machines/gp.yaml (did you mean "gpu"?)`) {
		t.Errorf("list, no such tag: %s", r)
	}

	// An admin-only tag has no shared folder, in bunkhouse check's words.
	w.must(w.command(dir, "", "tag", "add", "ci", "--protected", "--admin-only", "--yes"))
	if r := w.command(dir, "", "folder", "add", "/data/ci", "--tag", "ci", "--group", "eng", "--yes"); r.code == 0 || !strings.Contains(r.stderr, "shared_folders is not empty, and the tag is admin_only") {
		t.Errorf("admin-only: %s", r)
	}

	// sarah is no admin: she proposes, unsigned, and is told who signs.
	w.person = "sarah"
	before = sig()
	r = w.must(w.command(dir, "", "folder", "add", "/data/sarah", "--tag", "gpu", "--group", "eng", "--dir", dir, "--yes"))
	has(t, r, "An admin signs it before it is merged: tim runs bunkhouse sign on main.")
	if strings.Contains(r.stdout, "The change is signed") || sig() != before {
		t.Errorf("signed without an admin's key:\n%s", r)
	}
	if !strings.Contains(string(mustRead(t, gpuFile)), "  - path: /data/sarah\n    group: group:eng\n") {
		t.Errorf("the proposal is not in gpu.yaml:\n%s", mustRead(t, gpuFile))
	}
	r = w.command(dir, "", "folder", "remove", "/data/ml", "--tag", "gpu", "--dir", dir, "--yes", "--key", filepath.Join(w.home(), ".ssh", "id_ed25519.pub"))
	has(t, r, "is not an admin's key in admins.yaml, so it cannot sign")

	// tim signs what she proposed.
	w.person = "tim"
	w.must(w.command(dir, "", "sign", "--yes"))
	if sig() == before {
		t.Error("the proposal was not signed")
	}
	if r := w.check(dir); r.code != 0 {
		t.Fatalf("check: %s", r)
	}

	// remove, signed.
	before = sig()
	r = w.must(w.command(dir, "", "folder", "remove", "/data/ml", "--tag", "gpu", "--yes"))
	has(t, r, "They delete nothing", "The change is signed.")
	if sig() == before {
		t.Error("remove: the snapshot did not change")
	}
	if got, want := string(mustRead(t, gpuFile)), head+"shared_folders:\n  - path: /data/sarah\n    group: group:eng\n"; got != want {
		t.Errorf("gpu.yaml:\n%s\nwant:\n%s", got, want)
	}
	if st := w.git(dir, "status", "--porcelain"); st != "" {
		t.Errorf("left behind:\n%s", st)
	}
}
