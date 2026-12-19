package setup

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
)

// adminWorld is ana's organisation in local Git: ana is its admin and its
// first person, and omar a second person, who is no admin.
type adminWorld struct {
	*world
	dir       string
	anaAdmin  string // the key line of ana's admin key
	omarPub   string // omar's login key, a .pub file
	omarAdmin string // the key line of omar's admin key
	anaPub    string
}

func newAdminWorld(t *testing.T) *adminWorld {
	t.Helper()
	w := newWorld(t)
	w.person, w.env["USER"] = "ana", "ana"
	pub, _ := w.key("ana", "id_ed25519", sshsig.KeyTypeEd25519)
	_, anaAdmin := w.key("ana", "id_admin", sshsig.KeyTypeEd25519)
	omarPub, _ := w.key("omar", "id_ed25519", sshsig.KeyTypeEd25519)
	_, omarAdmin := w.key("omar", "id_admin", sshsig.KeyTypeEd25519)
	dir := filepath.Join(w.root, "policy")
	w.must(w.run(false, "", "--yes", "--host", "git", "--admin", "ana="+pub, "--dir", dir, "--name", "Ana Okafor"))
	w.must(w.command(dir, "", "person", "add", "omar", "Omar Haddad", "--key", omarPub))
	return &adminWorld{world: w, dir: dir, anaPub: pub, omarPub: omarPub,
		anaAdmin: keyLine(anaAdmin, "ana@laptop"), omarAdmin: keyLine(omarAdmin, "omar@laptop")}
}

// adminAccounts are the admin accounts of the snapshot in dir.
func adminAccounts(t *testing.T, dir string) []string {
	t.Helper()
	env, err := signed.ReadSnapshot(mustRead(t, filepath.Join(dir, signed.SnapshotFile)))
	if err != nil {
		t.Fatal(err)
	}
	s, err := signing.ParseSnapshot(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, a := range s.AdminAccounts {
		out = append(out, a.Name)
	}
	return out
}

// An admin gives a person an admin account from a .pub file with CRLF
// endings, as ssh-keygen writes one on Windows: the file in the policy has
// LF endings, and the change is signed and committed in one step.
func TestPersonAdminKey(t *testing.T) {
	w := newAdminWorld(t)
	crlf := w.writeFile("ana-admin.pub", "# ana's security key\r\n"+w.anaAdmin+"\r\n")
	r := w.must(w.command(w.dir, "", "person", "admin-key", "ana", "--key", crlf, "--yes"))
	for _, want := range []string{"+ admin account ana-admin (uid", "Signed by ana.", "Committed on main", "ana-admin gives no root by itself"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("admin-key does not say %q:\n%s", want, r)
		}
	}
	if got := string(mustRead(t, filepath.Join(w.dir, "people/admin-keys/ana.pub"))); got != w.anaAdmin+"\n" {
		t.Errorf("people/admin-keys/ana.pub is %q, want %q", got, w.anaAdmin+"\n")
	}
	if log := w.git(w.dir, "log", "-1", "--format=%B"); !strings.HasPrefix(log, "Give ana an admin account, ana-admin\n") || !strings.Contains(log, "Written by bunkhouse person admin-key.") {
		t.Errorf("the commit:\n%s", log)
	}
	if st := w.git(w.dir, "status", "--porcelain"); st != "" {
		t.Errorf("admin-key left behind:\n%s", st)
	}
	if got := adminAccounts(t, w.dir); !slices.Equal(got, []string{"ana-admin"}) {
		t.Errorf("the snapshot's admin accounts are %v", got)
	}

	// The same key again changes nothing.
	head := w.git(w.dir, "rev-parse", "HEAD")
	r = w.must(w.command(w.dir, "", "person", "admin-key", "ana-admin", "--key", crlf, "--yes"))
	if !strings.Contains(r.stdout, "Nothing was changed: people/admin-keys/ana.pub holds every key given already.") || w.git(w.dir, "rev-parse", "HEAD") != head {
		t.Errorf("the same key again:\n%s", r)
	}
}

// What admin-key refuses: a key type no login key may have, someone who is
// not a person, a signing key that is no admin's, and a command line that
// says neither what to add nor --remove. Nothing is committed.
func TestPersonAdminKeyRefusals(t *testing.T) {
	w := newAdminWorld(t)
	head := w.git(w.dir, "rev-parse", "HEAD")
	rsa := w.writeFile("rsa.pub", "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ omar@laptop\n")
	good := w.writeFile("omar-admin.pub", w.omarAdmin+"\n")
	for _, c := range []struct {
		name string
		args []string
		code int
		want string
	}{
		{"an RSA key", []string{"omar", "--key", rsa}, 1, "RSA is not allowed"},
		{"no such person", []string{"nobody", "--key", good}, 1, "nobody is not a person in people/people.yaml: add them first, with bunkhouse person add"},
		{"a key that is no admin's", []string{"omar", "--key", good, "--sign-key", w.omarPub}, 1, "is not an admin's key in admins.yaml, so it cannot sign"},
		{"neither", []string{"omar"}, 2, "give the keys with --key FILE, or --remove: one of them"},
		{"both", []string{"omar", "--key", good, "--remove"}, 2, "give the keys with --key FILE, or --remove: one of them"},
		{"no admin account to remove", []string{"omar", "--remove"}, 0, "Nothing was changed: omar has no admin account"},
	} {
		r := w.command(w.dir, "", append([]string{"person", "admin-key"}, append(c.args, "--yes")...)...)
		if r.code != c.code || !strings.Contains(r.stderr+r.stdout, c.want) {
			t.Errorf("%s: want exit %d and %q\n%s", c.name, c.code, c.want, r)
		}
		if w.git(w.dir, "rev-parse", "HEAD") != head || w.git(w.dir, "status", "--porcelain") != "" {
			t.Errorf("%s: something was committed or left behind", c.name)
		}
	}
}

// Someone who is no admin proposes their own admin key: the change is
// committed unsigned, the command names the admin who signs it, and ana's
// bunkhouse sign then signs it.
func TestPersonAdminKeyProposed(t *testing.T) {
	w := newAdminWorld(t)
	before := mustRead(t, filepath.Join(w.dir, signed.SnapshotFile))
	w.person, w.env["USER"] = "omar", "omar"
	key := w.writeFile("omar-admin.pub", w.omarAdmin+"\n")
	r := w.must(w.command(w.dir, "", "person", "admin-key", "omar", "--key", key, "--yes"))
	if !strings.Contains(r.stdout, "An admin signs it before it is built: ana runs bunkhouse sign on main.") || strings.Contains(r.stdout, "Signed by") {
		t.Errorf("admin-key by omar:\n%s", r)
	}
	if got := string(mustRead(t, filepath.Join(w.dir, "people/admin-keys/omar.pub"))); got != w.omarAdmin+"\n" {
		t.Errorf("people/admin-keys/omar.pub is %q", got)
	}
	if after := mustRead(t, filepath.Join(w.dir, signed.SnapshotFile)); string(after) != string(before) {
		t.Error("the snapshot changed, unsigned")
	}

	w.person, w.env["USER"] = "ana", "ana"
	r = w.must(w.command(w.dir, "", "sign", "--yes"))
	if !strings.Contains(r.stdout, "+ admin account omar-admin (uid") {
		t.Errorf("sign:\n%s", r)
	}
	if got := adminAccounts(t, w.dir); !slices.Equal(got, []string{"omar-admin"}) {
		t.Errorf("the snapshot's admin accounts are %v", got)
	}
}

// --remove takes the admin account away, signed: the key file, the
// person's standing admin entries and their admin dotfiles go in one
// change, and another person's admin account stays.
func TestPersonAdminKeyRemove(t *testing.T) {
	w := newAdminWorld(t)
	w.must(w.command(w.dir, "", "person", "admin-key", "ana", "--key", w.writeFile("ana-admin.pub", w.anaAdmin+"\n"), "--yes"))
	w.must(w.command(w.dir, "", "person", "admin-key", "omar", "--key", w.writeFile("omar-admin.pub", w.omarAdmin+"\n"), "--yes"))
	w.must(w.command(w.dir, "", "tag", "add", "prod", "--protected", "--standing-admin", "user:ana", "--standing-admin", "user:omar", "--yes"))
	// A dotfile written by hand is added to Git, as sign asks on Windows,
	// where only Git can say that it is not executable.
	os.MkdirAll(filepath.Join(w.dir, "people/admin-dotfiles/ana"), 0o755)
	os.WriteFile(filepath.Join(w.dir, "people/admin-dotfiles/ana/.bashrc"), []byte("set -o vi\n"), 0o644)
	w.git(w.dir, "add", "people/admin-dotfiles/ana/.bashrc")
	w.must(w.command(w.dir, "", "sign", "--yes"))

	r := w.must(w.command(w.dir, "", "person", "admin-key", "ana", "--remove", "--yes"))
	for _, want := range []string{"- admin account ana-admin", "Took user:ana out of the standing admins of tag:prod.", "Deleted 1 admin dotfile of ana-admin", "Signed by ana.", "Committed on main"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("admin-key --remove does not say %q:\n%s", want, r)
		}
	}
	for _, gone := range []string{"people/admin-keys/ana.pub", "people/admin-dotfiles/ana/.bashrc"} {
		if _, err := os.Stat(filepath.Join(w.dir, gone)); err == nil {
			t.Errorf("%s is still there", gone)
		}
	}
	if tag := string(mustRead(t, filepath.Join(w.dir, "machines/prod.yaml"))); !strings.Contains(tag, "standing_admins: [user:omar]\n") {
		t.Errorf("machines/prod.yaml:\n%s", tag)
	}
	if got := adminAccounts(t, w.dir); !slices.Equal(got, []string{"omar-admin"}) {
		t.Errorf("the snapshot's admin accounts are %v", got)
	}
	if st := w.git(w.dir, "status", "--porcelain"); st != "" {
		t.Errorf("--remove left behind:\n%s", st)
	}
}
