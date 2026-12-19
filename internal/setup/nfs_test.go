package setup

import (
	"encoding/json"

	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/signing/signingtest"
	"bunkhouse.io/internal/signing/sshsig"
)

// bunkhouse nfs, with local Git: on delegated tags nothing is signed; on a
// protected tag the change is signed in the same commit; every rule is
// check's, and a mount across kinds is refused.
func TestNFSLocalGit(t *testing.T) {
	w := newWorld(t)
	pub, _ := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "policy")
	w.must(w.run(false, "", "--yes", "--no-starter-tag", "--host", "git", "--admin", "tim="+pub, "--dir", dir, "--name", "Ana Okafor"))
	for _, tag := range [][]string{{"files", "--delegated"}, {"gpu", "--delegated"}, {"vault", "--protected"}, {"prod", "--protected"}} {
		w.must(w.command(dir, "", "tag", "add", tag[0], tag[1], "--yes"))
	}
	host := func(name, tag string) string {
		return "  " + name + ":\n    host_key: \"" + verifytest.HostKey(name) + "\"\n    age_recipient: " + signingtest.AgeRecipient(name) + "\n    tags: [tag:" + tag + "]\n    enrolled_at: 2026-12-17T09:30:00Z\n"
	}
	os.WriteFile(filepath.Join(dir, "machines/enrolled.yaml"), []byte("schema: 1\nhosts:\n"+host("files-01", "files")+host("vault-01", "vault")), 0o644)
	w.must(w.command(dir, "", "sign", "--yes"))
	sig := func() string { return w.git(dir, "rev-parse", "HEAD:privileged.sig.json") }

	// Delegated: not signed.
	before := sig()
	r := w.must(w.command(dir, "", "nfs", "add", "projects", "--server-tag", "files", "--path", "/data/projects", "--network", "10.0.0.0/24,fd00:1::/64", "--mount-tags", "gpu", "--mount", "/shared/projects"))
	if !strings.Contains(r.stdout, "No signature is needed: on a delegated tag nfs_exports and nfs_mounts are not signed") || !strings.Contains(r.stdout, "Committed on main") || sig() != before {
		t.Errorf("nfs add, delegated:\n%s", r)
	}
	if log := w.git(dir, "log", "-1", "--format=%s"); log != "NFS: tag:files exports projects, tag:gpu mounts it" {
		t.Errorf("commit %q", log)
	}
	if got := string(mustRead(t, filepath.Join(dir, "machines/gpu.yaml"))); !strings.HasSuffix(got, "nfs_mounts:\n  - from: tag:files\n    export: projects\n    path: /shared/projects\n") {
		t.Errorf("gpu.yaml:\n%s", got)
	}

	// Across kinds: check refuses it, and nothing is committed.
	if r := w.command(dir, "", "nfs", "mount", "projects", "--tag", "prod", "--path", "/shared/projects", "--yes"); r.code == 0 || !strings.Contains(r.stderr, "never crosses kinds") {
		t.Errorf("across kinds: %s", r)
	}

	// Protected: signed in the same commit.
	before = sig()
	r = w.must(w.command(dir, "", "nfs", "add", "vault", "--server-tag", "vault", "--path", "/srv/vault", "--mount-tags", "prod", "--mount", "/shared/vault", "--yes"))
	if !strings.Contains(r.stdout, "The change is signed") || sig() == before {
		t.Errorf("nfs add, protected:\n%s", r)
	}
	if files := w.git(dir, "show", "--name-only", "--format=", "HEAD"); !strings.Contains(files, "machines/vault.yaml") || !strings.Contains(files, "privileged.sig.json") {
		t.Errorf("the commit has %s", files)
	}

	// show and list.
	r = w.must(w.command(dir, "", "nfs", "show", "projects"))
	for _, want := range []string{"projects, exported by tag:files (delegated)\n", "  Machine    files-01\n", "  Networks   10.0.0.0/24, fd00:1::/64\n", "  Mounted by tag:gpu at /shared/projects\n"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("show lacks %q:\n%s", want, r.stdout)
		}
	}
	r = w.must(w.command(dir, "", "nfs", "list", "--json"))
	var infos []exportInfo
	if err := json.Unmarshal([]byte(r.stdout), &infos); err != nil || len(infos) != 2 || infos[1].Name != "vault" || infos[1].Kind != "protected" || infos[1].Mounts[0].Tag != "prod" {
		t.Errorf("list --json: %v\n%s", err, r)
	}
	r = w.must(w.command(dir, "", "nfs", "show", "vault"))
	if !strings.Contains(r.stdout, "  Networks   the tailnet addresses of the machines that mount it\n") {
		t.Errorf("show, no network:\n%s", r.stdout)
	}

	// remove refuses while mounted; --and-mounts takes both out.
	if r := w.command(dir, "", "nfs", "remove", "projects"); r.code == 0 || !strings.Contains(r.stderr, "projects is mounted by tag:gpu: give --and-mounts") {
		t.Errorf("remove while mounted: %s", r)
	}
	w.must(w.command(dir, "", "nfs", "unmount", "vault", "--tag", "prod", "--yes"))
	w.must(w.command(dir, "", "nfs", "remove", "vault", "--yes"))
	r = w.must(w.command(dir, "", "nfs", "remove", "projects", "--and-mounts"))
	if !strings.Contains(r.stdout, "No signature is needed") {
		t.Errorf("remove:\n%s", r)
	}
	if r := w.must(w.command(dir, "", "nfs", "list")); !strings.Contains(r.stdout, "No NFS exports yet") {
		t.Errorf("list:\n%s", r)
	}
	if st := w.git(dir, "status", "--porcelain"); st != "" {
		t.Errorf("left behind:\n%s", st)
	}

	for _, args := range [][]string{
		{"nfs", "add", "x"},
		{"nfs", "add", "x", "--server-tag", "files", "--path", "/data/x", "--network", "10.0.0.0/24", "--mount-tags", "gpu"},
		{"nfs", "mount", "x", "--tag", "gpu"},
		{"nfs", "unmount", "x"},
		{"nfs", "show"},
		{"nfs", "remove"},
	} {
		if r := w.command(dir, "", args...); r.code != cli.ExitUsage {
			t.Errorf("%q: %s", args, r)
		}
	}
}
