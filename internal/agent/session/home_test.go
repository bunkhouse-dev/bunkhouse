package session_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/agent/session"
	"bunkhouse.io/internal/signing"
)

// place is a host in a temporary directory: the agent's content, /etc/skel
// and sarah's home.
type place struct {
	t                     *testing.T
	team, own, skel, home string
	view                  accountview.View
}

func newPlace(t *testing.T) *place {
	t.Helper()
	dir := t.TempDir()
	p := &place{t: t, team: filepath.Join(dir, "team"), own: filepath.Join(dir, "own"), skel: filepath.Join(dir, "skel"), home: filepath.Join(dir, "home")}
	for _, d := range []string{p.team, filepath.Join(p.own, "sarah"), p.skel, p.home} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	p.view = accountview.View{Format: accountview.Format, Account: "sarah", PolicySerial: 20}
	return p
}

func write(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		return "<" + err.Error() + ">"
	}
	return string(b)
}

// team puts a team file in place and in the view.
func (p *place) teamFile(path, content string) {
	write(p.t, filepath.Join(p.team, path), content)
	p.view.Team = slices.DeleteFunc(p.view.Team, func(f accountview.ViewFile) bool { return f.Path == path })
	p.view.Team = append(p.view.Team, accountview.ViewFile{Path: path, Mode: 0o644, Hash: signing.HashOf([]byte(content)).String()})
}

func (p *place) ownFile(path, content string) {
	write(p.t, filepath.Join(p.own, "sarah", path), content)
	p.view.Own = slices.DeleteFunc(p.view.Own, func(f accountview.ViewFile) bool { return f.Path == path })
	p.view.Own = append(p.view.Own, accountview.ViewFile{Path: path, Mode: 0o644, Hash: signing.HashOf([]byte(content)).String()})
}

func (p *place) apply() *accountview.HomeRecord {
	p.t.Helper()
	v := p.view
	h := &session.Home{Name: "sarah", Dir: p.home, View: &v, TeamDir: p.team, OwnDir: p.own, SkelDir: p.skel, Now: time.Unix(1797500100, 0)}
	rec, err := h.Apply()
	if err != nil {
		p.t.Fatal(err)
	}
	return rec
}

func (p *place) inHome(path string) string { return read(p.t, filepath.Join(p.home, path)) }

func TestHomeDotfiles(t *testing.T) {
	p := newPlace(t)
	p.teamFile(".bashrc", "team 1\n")
	p.teamFile(".config/git/config", "[user]\n")

	// Absent: written, and recorded.
	rec := p.apply()
	if got := p.inHome(".bashrc"); got != "team 1\n" {
		t.Errorf(".bashrc %q", got)
	}
	if got := p.inHome(".config/git/config"); got != "[user]\n" {
		t.Errorf("config %q", got)
	}
	if f := rec.Files[".bashrc"]; f.Hash != signing.HashOf([]byte("team 1\n")).String() || f.Source != accountview.SourceTeam || f.Changed {
		t.Errorf("record %+v", f)
	}
	if info, err := os.Stat(filepath.Join(p.home, accountview.StateDir, accountview.HomeRecordName)); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the record file: %v %v", info, err)
	}

	// Unchanged: a new team version replaces it.
	p.teamFile(".bashrc", "team 2\n")
	p.apply()
	if got := p.inHome(".bashrc"); got != "team 2\n" {
		t.Errorf(".bashrc %q", got)
	}

	// Edited: left alone, recorded as changed, and noticed once for each
	// new version of the team's.
	write(t, filepath.Join(p.home, ".bashrc"), "mine\n")
	p.teamFile(".bashrc", "team 3\n")
	rec = p.apply()
	if got := p.inHome(".bashrc"); got != "mine\n" {
		t.Errorf("an edit was overwritten: %q", got)
	}
	if !rec.Files[".bashrc"].Changed || len(rec.Pending) != 1 || rec.Pending[0] != "bunkhouse: .bashrc differs from the team's version (bunkhouse dotfiles diff .bashrc)" {
		t.Errorf("record %+v", rec)
	}
	if rec = p.apply(); len(rec.Pending) != 1 {
		t.Errorf("noticed again: %q", rec.Pending)
	}
	p.teamFile(".bashrc", "team 4\n")
	if rec = p.apply(); len(rec.Pending) != 2 || p.inHome(".bashrc") != "mine\n" {
		t.Errorf("a new version: %q", rec.Pending)
	}

	// Dropped from the policy: removed only if unchanged.
	p.view.Team = nil
	rec = p.apply()
	if _, err := os.Lstat(filepath.Join(p.home, ".config/git/config")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("an unchanged file left the list and stays: %v", err)
	}
	if got := p.inHome(".bashrc"); got != "mine\n" {
		t.Errorf("an edited file that left the list: %q", got)
	}
	if rec.Files != nil {
		t.Errorf("record %+v", rec.Files)
	}
}

// C3: own files are installed in place of the team's, and when an own file
// leaves the list the team's is due at that path, as a change of content.
func TestHomeOwnFiles(t *testing.T) {
	p := newPlace(t)
	p.teamFile(".vimrc", "team vimrc\n")
	p.ownFile(".vimrc", "sarah's vimrc\n")
	rec := p.apply()
	if got := p.inHome(".vimrc"); got != "sarah's vimrc\n" || rec.Files[".vimrc"].Source != accountview.SourceOwn {
		t.Errorf(".vimrc %q %+v", got, rec.Files[".vimrc"])
	}
	p.view.Own = nil
	p.apply()
	if got := p.inHome(".vimrc"); got != "team vimrc\n" {
		t.Errorf(".vimrc %q", got)
	}
}

// A file that /etc/skel put there is replaced, after a backup; any other
// file the hook did not write is the account's own.
func TestHomeSkel(t *testing.T) {
	p := newPlace(t)
	write(t, filepath.Join(p.skel, ".bashrc"), "skel\n")
	write(t, filepath.Join(p.home, ".bashrc"), "skel\n")
	write(t, filepath.Join(p.home, ".profile"), "my profile\n")
	p.teamFile(".bashrc", "team\n")
	p.teamFile(".profile", "team profile\n")
	rec := p.apply()
	if got := p.inHome(".bashrc"); got != "team\n" {
		t.Errorf(".bashrc %q", got)
	}
	if got := p.inHome(filepath.Join(accountview.StateDir, accountview.BackupDir, "20261217T093500Z", ".bashrc")); got != "skel\n" {
		t.Errorf("backup %q", got)
	}
	if got := p.inHome(".profile"); got != "my profile\n" || !rec.Files[".profile"].Changed {
		t.Errorf(".profile %q %+v", got, rec.Files[".profile"])
	}
}

// A link where a file goes, or on the way, is neither followed nor
// replaced; content the agent is replacing waits.
func TestHomeLinks(t *testing.T) {
	p := newPlace(t)
	outside := filepath.Join(t.TempDir(), "outside")
	write(t, outside+"/bashrc", "elsewhere\n")
	if err := os.Symlink(outside+"/bashrc", filepath.Join(p.home, ".bashrc")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(p.home, ".config")); err != nil {
		t.Fatal(err)
	}
	p.teamFile(".bashrc", "team\n")
	p.teamFile(".config/x", "x\n")
	p.teamFile(".inputrc", "inputrc\n")
	write(t, filepath.Join(p.team, ".inputrc"), "half written\n")
	rec := p.apply()
	if got := read(t, outside+"/bashrc"); got != "elsewhere\n" {
		t.Errorf("written through a link: %q", got)
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 1 {
		t.Errorf("written below a link: %v", entries)
	}
	if !strings.Contains(rec.Files[".bashrc"].Problem, "symbolic link") || !strings.Contains(rec.Files[".config/x"].Problem, "symbolic link") {
		t.Errorf("record %+v", rec.Files)
	}
	if len(rec.Pending) != 2 {
		t.Errorf("notices %q", rec.Pending)
	}
	if _, err := os.Lstat(filepath.Join(p.home, ".inputrc")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("content with another hash was installed: %v", err)
	}
}

func TestHomeSecretLinks(t *testing.T) {
	p := newPlace(t)
	p.view.Secrets = []accountview.ViewSecret{
		{Name: "aws", Path: "/run/bunkhouse/secrets/aws", Readable: true, HomeLink: ".aws/credentials"},
		{Name: "a", Path: "/run/bunkhouse/secrets/a", Readable: true, HomeLink: ".both"},
		{Name: "b", Path: "/run/bunkhouse/secrets/b", Readable: true, HomeLink: ".both"},
		{Name: "taken", Path: "/run/bunkhouse/secrets/taken", Readable: true, HomeLink: ".netrc"},
		{Name: "unread", Path: "/run/bunkhouse/secrets/unread", HomeLink: ".unread"},
	}
	write(t, filepath.Join(p.home, ".netrc"), "mine\n")
	rec := p.apply()
	if got, err := os.Readlink(filepath.Join(p.home, ".aws/credentials")); err != nil || got != "/run/bunkhouse/secrets/aws" {
		t.Errorf("link %q %v", got, err)
	}
	for _, f := range []string{".both", ".unread"} {
		if _, err := os.Lstat(filepath.Join(p.home, f)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: %v", f, err)
		}
	}
	if got := p.inHome(".netrc"); got != "mine\n" {
		t.Errorf(".netrc %q", got)
	}
	if len(rec.Links) != 1 || len(rec.Pending) != 2 {
		t.Errorf("record %+v", rec)
	}
	// The secret goes: the link goes, unless it is no longer the hook's.
	p.view.Secrets = nil
	rec = p.apply()
	if _, err := os.Lstat(filepath.Join(p.home, ".aws/credentials")); !errors.Is(err, fs.ErrNotExist) || rec.Links != nil {
		t.Errorf("the link stays: %v %+v", err, rec.Links)
	}
}

// A home the account cannot write: the hook fails quietly and writes
// nothing.
func TestHomeNotWritable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes anywhere")
	}
	p := newPlace(t)
	p.teamFile(".bashrc", "team\n")
	if err := os.Chmod(p.home, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(p.home, 0o755)
	v := p.view
	h := &session.Home{Name: "sarah", Dir: p.home, View: &v, TeamDir: p.team, OwnDir: p.own, Now: time.Now()}
	if _, err := h.Apply(); err == nil {
		t.Error("no error")
	}
	if entries, _ := os.ReadDir(p.home); len(entries) != 0 {
		t.Errorf("the home holds %v", entries)
	}
}

// RemoveLinks, which the agent runs as the account when the host becomes
// admin-only, removes the links the hook made and still holds, and leaves
// everything else: a link the account changed, the dotfiles.
func TestRemoveLinks(t *testing.T) {
	p := newPlace(t)
	p.teamFile(".bashrc", "team\n")
	p.view.Secrets = []accountview.ViewSecret{
		{Name: "aws", Path: "/run/bunkhouse/secrets/aws", Readable: true, HomeLink: ".aws/credentials"},
		{Name: "hf", Path: "/run/bunkhouse/secrets/hf", Readable: true, HomeLink: ".hf-token"},
	}
	if rec := p.apply(); len(rec.Links) != 2 {
		t.Fatalf("links %+v", rec.Links)
	}
	// The account points one of them elsewhere: it is theirs now.
	if err := os.Remove(filepath.Join(p.home, ".hf-token")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/elsewhere", filepath.Join(p.home, ".hf-token")); err != nil {
		t.Fatal(err)
	}
	if err := session.RemoveLinks(p.home); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(p.home, ".aws/credentials")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the link stays: %v", err)
	}
	if got, err := os.Readlink(filepath.Join(p.home, ".hf-token")); err != nil || got != "/elsewhere" {
		t.Errorf("the account's own link: %q %v", got, err)
	}
	if got := p.inHome(".bashrc"); got != "team\n" {
		t.Errorf(".bashrc %q", got)
	}
	b, err := os.ReadFile(filepath.Join(p.home, accountview.StateDir, accountview.HomeRecordName))
	if err != nil {
		t.Fatal(err)
	}
	rec, err := accountview.ParseHome(b)
	if err != nil || rec.Links != nil || rec.Files[".bashrc"].Hash == "" {
		t.Errorf("record %+v %v", rec, err)
	}
	// Again, and for a home that is not there: nothing to do.
	if err := session.RemoveLinks(p.home); err != nil {
		t.Error(err)
	}
	if err := session.RemoveLinks(filepath.Join(t.TempDir(), "gone")); err != nil {
		t.Error(err)
	}
}

// C3, Shared homes: in a shared home the hook writes Podman's storage.conf,
// naming the directory on the host's own disk, as a managed file: a file
// of the account's own there is left alone, and the file goes when the
// home is no longer shared.
func TestHomeContainerStorage(t *testing.T) {
	p := newPlace(t)
	p.view.ContainerStorage = accountview.ContainerDir + "/sarah"
	rec := p.apply()
	want := string(accountview.ContainerStorageContent(accountview.ContainerDir + "/sarah"))
	if got := p.inHome(accountview.ContainerStorageConf); got != want || rec.Files[accountview.ContainerStorageConf].Source != accountview.SourceShared {
		t.Errorf("storage.conf %q %+v", got, rec.Files[accountview.ContainerStorageConf])
	}
	if !strings.Contains(want, "graphroot = \"/var/lib/bunkhouse-containers/sarah/storage\"\n") {
		t.Errorf("content %q", want)
	}
	p.view.ContainerStorage = ""
	p.apply()
	if got := p.inHome(accountview.ContainerStorageConf); !strings.HasPrefix(got, "<") {
		t.Errorf("storage.conf stays: %q", got)
	}

	q := newPlace(t)
	write(t, filepath.Join(q.home, accountview.ContainerStorageConf), "[storage]\ngraphroot = \"/scratch/sarah\"\n")
	q.view.ContainerStorage = accountview.ContainerDir + "/sarah"
	q.apply()
	if got := q.inHome(accountview.ContainerStorageConf); got != "[storage]\ngraphroot = \"/scratch/sarah\"\n" {
		t.Errorf("her own storage.conf was replaced: %q", got)
	}
}
