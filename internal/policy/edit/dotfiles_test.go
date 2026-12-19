package edit_test

import (
	"strings"
	"testing"

	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/load"
)

func TestPutDotfiles(t *testing.T) {
	m := example(t)
	m.WriteString("people/dotfiles/tim/.vimrc", "old\n")
	own := edit.DotfilesTree{Own: true, Username: "tim"}
	c, err := edit.PutDotfiles(m, now, own, []edit.Dotfile{
		{Path: ".vimrc", Data: []byte("new\n")},
		{Path: ".local/bin/hello", Data: []byte("#!/bin/sh\n"), Executable: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.Summary != "change tim's own dotfiles: .local/bin/hello, .vimrc" {
		t.Errorf("summary %q", c.Summary)
	}
	if string(c.Files["people/dotfiles/tim/.vimrc"]) != "new\n" || !c.Exec["people/dotfiles/tim/.local/bin/hello"] || c.Exec["people/dotfiles/tim/.vimrc"] {
		t.Errorf("%+v", c)
	}
	// The state with the change in place has both, with their modes.
	p, _ := load.Load(edit.With(m, c))
	got := p.OwnDotfiles["tim"]
	if len(got) != 2 || got[0].Path != ".local/bin/hello" || got[0].Mode != load.ModeExecutable || got[1].Mode != load.ModeFile || string(got[1].Data) != "new\n" {
		t.Errorf("%+v", got)
	}
	if err := edit.Check(m, c, now); err != nil {
		t.Error(err)
	}

	for _, c := range []struct {
		tree  edit.DotfilesTree
		files []edit.Dotfile
		want  string
	}{
		{edit.DotfilesTree{Own: true, Username: "sarah"}, []edit.Dotfile{{Path: ".x"}}, "sarah is not a person in people/people.yaml"},
		{edit.DotfilesTree{Admin: true, Username: "tim"}, []edit.Dotfile{{Path: ".x"}}, "tim has no admin account: people/admin-keys/tim.pub does not exist"},
		{own, []edit.Dotfile{{Path: "a b"}}, `the segment "a b"`},
		{own, []edit.Dotfile{{Path: ".vimrc/x"}}, ".vimrc is a file in people/dotfiles/tim/"},
		{own, []edit.Dotfile{{Path: ".x"}, {Path: ".x"}}, ".x is given twice"},
	} {
		if _, err := edit.PutDotfiles(m, now, c.tree, c.files); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: %v", c.tree, err)
		}
	}

	// A long list is cut in the summary.
	if c, err := edit.PutDotfiles(m, now, own, []edit.Dotfile{{Path: ".d"}, {Path: ".c"}, {Path: ".b"}, {Path: ".a"}, {Path: ".e"}}); err != nil || c.Summary != "change tim's own dotfiles: .a, .b, .c and 2 more" {
		t.Errorf("%v %v", c, err)
	}

	// The team baseline, and an admin account's tree with its refusal.
	if c, err := edit.PutDotfiles(m, now, edit.DotfilesTree{}, []edit.Dotfile{{Path: ".bashrc", Data: []byte("team\n")}}); err != nil || c.Paths()[0] != "dotfiles/.bashrc" {
		t.Errorf("%v %v", c, err)
	}
	m.WriteString("people/admin-keys/tim.pub", newKey(t, "tim")+"\n")
	admin := edit.DotfilesTree{Admin: true, Username: "tim"}
	if _, err := edit.PutDotfiles(m, now, admin, []edit.Dotfile{{Path: ".ssh/authorized_keys"}}); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Error(err)
	}
	if c, err := edit.PutDotfiles(m, now, admin, []edit.Dotfile{{Path: ".bashrc", Data: []byte("a\n")}}); err != nil || c.Summary != "change tim-admin's dotfiles: .bashrc" {
		t.Errorf("%v %v", c, err)
	}
}

func TestRemoveDotfiles(t *testing.T) {
	m := example(t)
	m.WriteString("people/dotfiles/tim/.vimrc", "mine\n")
	m.WriteString("people/dotfiles/tim/.config/git/config", "g\n")
	own := edit.DotfilesTree{Own: true, Username: "tim"}
	c, err := edit.RemoveDotfiles(m, now, own, []string{".config/git/config"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.Removed, ",") != "people/dotfiles/tim/.config/git/config" || len(c.Files) != 0 || c.Summary != "stop managing .config/git/config in tim's own dotfiles" {
		t.Errorf("%+v", c)
	}
	p, _ := load.Load(edit.With(m, c))
	if got := p.OwnDotfiles["tim"]; len(got) != 1 || got[0].Path != ".vimrc" {
		t.Errorf("%+v", got)
	}
	if _, err := edit.RemoveDotfiles(m, now, own, []string{".bashrc"}); err == nil || err.Error() != ".bashrc is not in people/dotfiles/tim/" {
		t.Error(err)
	}
}
