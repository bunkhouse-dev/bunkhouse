package publish_test

import (
	"bytes"
	"testing"

	"bunkhouse.io/internal/build/buildtest"
	"bunkhouse.io/internal/build/publish"
	"bunkhouse.io/internal/signing"
)

// Review cli H10, for secrets and dotfiles: a build of an organisation with
// secrets (one removed), team dotfiles, own dotfiles and signed admin
// dotfiles publishes a bundle that carries them, which outer.Parse and the
// builder's own verification (publish.Verify, as a host) accept. The next
// build over it, with an admin dotfile changed and signed, passes too.
func TestPublishSecretsAndDotfiles(t *testing.T) {
	w := newWorldOf(t, "secrets")
	w.o.AddSecretsExample()
	w.o.Sign()
	files := map[string][]byte{}
	for _, name := range []string{"hf-token", "models-deploy-key"} {
		files[name] = w.o.WriteSecret(name, []byte("value of "+name))
	}
	w.accept()
	w.anchor = w.o.Anchor()
	r := w.must(publish.FirstPublish, 0)
	if r.Serial != 1 {
		t.Errorf("serial %d", r.Serial)
	}
	p := w.published()
	if len(p.Secrets) != 2 || !bytes.Equal(p.Secrets[0].SOPS, files["hf-token"]) || p.Secrets[1].Name != "models-deploy-key" {
		t.Errorf("secrets %+v", p.Secrets)
	}
	if len(p.Dotfiles) != 1 || string(p.Dotfiles[0].Content) != buildtest.TeamBashrc {
		t.Errorf("dotfiles %+v", p.Dotfiles)
	}
	if len(p.OwnDotfiles) != 1 || p.OwnDotfiles[0].Username != "sarah" || string(p.OwnDotfiles[0].Files[0].Content) != buildtest.SarahVimrc {
		t.Errorf("own dotfiles %+v", p.OwnDotfiles)
	}
	if len(p.AdminDotfiles) != 1 || p.AdminDotfiles[0].Hash != signing.HashOf([]byte(buildtest.AdminBashrc)) {
		t.Errorf("admin dotfiles %+v", p.AdminDotfiles)
	}

	w.o.Tree.WriteString("people/admin-dotfiles/tim/.bashrc", buildtest.AdminBashrc+"export EDITOR=vi\n")
	w.o.Sign()
	w.accept()
	if r := w.must(publish.Normal, 0); r.Serial != 2 {
		t.Errorf("serial %d", r.Serial)
	}
	if p := w.published(); len(p.AdminDotfiles) != 1 || !bytes.HasSuffix(p.AdminDotfiles[0].Content, []byte("export EDITOR=vi\n")) {
		t.Errorf("admin dotfiles %+v", p.AdminDotfiles)
	}
}
