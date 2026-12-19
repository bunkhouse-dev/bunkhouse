package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing/sshsig"
)

// An admin's own admin dotfiles: one flow that signs; someone else's wait
// for an admin's signature.
func TestDotfilesAdmin(t *testing.T) {
	w, dir := teamOfTwo(t)
	d := w.dotDeps("", nil)
	_, tomAdmin := w.key("tim", "admin_key", sshsig.KeyTypeEd25519)
	_, sarahAdmin := w.key("sarah", "admin_key", sshsig.KeyTypeEd25519)
	os.MkdirAll(filepath.Join(dir, "people/admin-keys"), 0o755)
	os.WriteFile(filepath.Join(dir, "people/admin-keys/tim.pub"), []byte(keyLine(tomAdmin, "tim-admin")+"\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "people/admin-keys/sarah.pub"), []byte(keyLine(sarahAdmin, "sarah-admin")+"\n"), 0o644)
	w.must(w.command(dir, "", "sign", "--yes"))

	w.person = "tim"
	w.homeFile(".bashrc", "# tim-admin\nset -o vi\n", 0o644)
	r := w.must(w.dot(d, "push", "--admin", ".bashrc", "--yes"))
	has(t, r, "Signed dotfiles of tim-admin (people/admin-dotfiles/tim/), from your home:",
		"Admin dotfiles are signed: whoever signs approves code that runs in a session that can become root.",
		"Signed by tim.", "each machine where tim-admin is active installs it within minutes")
	if st := w.git(dir, "status", "--porcelain"); st != "" {
		t.Errorf("left behind:\n%s", st)
	}
	files := w.git(dir, "show", "--name-only", "--format=", "HEAD")
	if !strings.Contains(files, "people/admin-dotfiles/tim/.bashrc") || !strings.Contains(files, "privileged.sig.json") {
		t.Errorf("the commit has:\n%s", files)
	}
	has(t, w.must(w.dot(d, "status", "--admin")), "Dotfiles of tim-admin (signed)", ".bashrc  your admin account's, signed; same in your home")

	// sarah, who is no admin, proposes hers; an admin signs it.
	w.person = "sarah"
	w.homeFile(".bashrc", "# sarah-admin\n", 0o644)
	r = w.must(w.dot(d, "push", "--admin", ".bashrc", "--dir", dir, "--yes"))
	has(t, r, "An admin signs it before it is merged: tim runs bunkhouse sign on main.")
	if strings.Contains(r.stdout, "Signed by") {
		t.Errorf("signed without a key:\n%s", r)
	}
	w.homeFile(".bashrc", "# sarah-admin, again\n", 0o644)
	r = w.dot(d, "push", "--admin", ".bashrc", "--dir", dir, "--yes", "--key", filepath.Join(w.home(), ".ssh", "admin_key.pub"))
	has(t, r, "is not an admin's key in admins.yaml, so it cannot sign")
}
