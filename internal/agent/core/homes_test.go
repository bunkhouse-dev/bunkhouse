package core_test

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/signing"
)

// withDotfiles gives the protected example a team baseline, sarah's own
// .vimrc and repository, and tim-admin two signed files, with content for
// the hashes in have.
func withDotfiles(t *testing.T, have ...string) core.Input {
	t.Helper()
	in := protected(t)
	p, s := in.Checkpoint.Payload, in.Checkpoint.Snapshot
	p.Dotfiles = []outer.Dotfile{
		{Path: ".bashrc", Mode: 0o644, Content: []byte("team bashrc\n")},
		{Path: ".vimrc", Mode: 0o644, Content: []byte("team vimrc\n")},
	}
	p.OwnDotfiles = []outer.AccountDotfiles{{Username: "sarah", Files: []outer.Dotfile{{Path: ".vimrc", Mode: 0o644, Content: []byte("sarah vimrc\n")}}}}
	for i := range p.Accounts {
		if p.Accounts[i].Username == "sarah" {
			p.Accounts[i].Dotfiles = &outer.Repo{URL: "https://example.com/sarah/dotfiles", Method: outer.MethodChezmoi}
		}
	}
	files := map[string][]byte{".bashrc": []byte("admin bashrc\n"), ".config/git/config": []byte("[user]\n")}
	for i := range s.AdminAccounts {
		if s.AdminAccounts[i].Name != "tim-admin" {
			continue
		}
		for _, path := range slices.Sorted(maps.Keys(files)) {
			s.AdminAccounts[i].Dotfiles = append(s.AdminAccounts[i].Dotfiles, verify.AdminDotfile{Path: path, Mode: 0o644, Hash: signing.HashOf(files[path]).String()})
		}
	}
	for _, path := range have {
		p.AdminDotfiles = append(p.AdminDotfiles, outer.AdminDotfile{Hash: signing.HashOf(files[path]), Content: files[path]})
	}
	return in
}

func TestResolveHomes(t *testing.T) {
	p := core.Resolve(withDotfiles(t, ".bashrc", ".config/git/config"))
	if got := slices.Sorted(maps.Keys(p.Views)); !slices.Equal(got, []string{"priya", "sarah", "sarah-admin", "tim-admin"}) {
		t.Fatalf("views for %v", got)
	}

	sarah := p.Views["sarah"]
	if sarah.Account != "sarah" || sarah.PolicySerial != 18 || len(sarah.Team) != 2 || len(sarah.Own) != 1 || sarah.Own[0].Path != ".vimrc" ||
		sarah.Own[0].Hash != signing.HashOf([]byte("sarah vimrc\n")).String() || sarah.Personal == nil || sarah.Personal.Method != "chezmoi" {
		t.Errorf("sarah's view %+v", sarah)
	}
	if priya := p.Views["priya"]; len(priya.Team) != 2 || priya.Own != nil || priya.Personal != nil || priya.Admin != nil {
		t.Errorf("priya's view %+v", priya)
	}
	// An admin account gets no team or own files (C3: "An admin account
	// and a locked entry get none").
	tim := p.Views["tim-admin"]
	if tim.Team != nil || tim.Own != nil || len(tim.Admin) != 2 || tim.Admin[0].Path != ".bashrc" || tim.Admin[0].State != "" || tim.Notes != nil {
		t.Errorf("tim-admin's view %+v", tim)
	}
	plan := p.AdminDotfiles["tim-admin"]
	if plan.Home != "/var/lib/bunkhouse/admin-homes/tim-admin" || plan.UID != 25001 || len(plan.Files) != 2 || plan.Missing != nil ||
		string(plan.Files[1].Content) != "[user]\n" {
		t.Errorf("tim-admin's plan %+v", plan)
	}
	// An active admin account with no files gets an empty plan, so that
	// the agent removes what it installed earlier.
	if plan, ok := p.AdminDotfiles["sarah-admin"]; !ok || len(plan.Files) != 0 {
		t.Errorf("sarah-admin's plan %+v, %v", plan, ok)
	}
}

// Verified as a set: content missing for one file marks every file of the
// account missing, and the view says which and why.
func TestResolveHomesMissing(t *testing.T) {
	p := core.Resolve(withDotfiles(t, ".bashrc"))
	plan := p.AdminDotfiles["tim-admin"]
	if !slices.Equal(plan.Missing, []string{".config/git/config"}) {
		t.Errorf("missing %v", plan.Missing)
	}
	tim := p.Views["tim-admin"]
	for _, f := range tim.Admin {
		if f.State != core.ViewMissing {
			t.Errorf("%s is %q", f.Path, f.State)
		}
	}
	if len(tim.Notes) != 1 || !strings.Contains(tim.Notes[0], "lacks the content of .config/git/config (signed hash sha256:") {
		t.Errorf("notes %q", tim.Notes)
	}
}

// Nobody who may not log in gets a view: a locked admin account, an
// account removed, a normal account on an admin-only host.
func TestResolveHomesWho(t *testing.T) {
	in := withDotfiles(t)
	in.Checkpoint.Tickets = nil
	adminOnly(&in)
	p := core.Resolve(in)
	if got := slices.Sorted(maps.Keys(p.Views)); !slices.Equal(got, []string{"tim-admin"}) {
		t.Errorf("views for %v", got)
	}
	if _, ok := p.AdminDotfiles["sarah-admin"]; ok {
		t.Error("a plan for a locked admin account")
	}
}
