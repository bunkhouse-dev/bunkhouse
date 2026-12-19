package apply_test

import (
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/agent/system/fakesystem"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/signing"
)

const adminHome = system.AdminHomesDir + "/" + adminName

// withAdminFiles is pr's plan with sarah-admin's signed files, under the
// snapshot serial, with no content for the paths in missing.
func withAdminFiles(pr protected, serial int64, files map[string]string, missing ...string) core.Plan {
	p := pr.plan()
	plan := core.AdminDotfilesPlan{UID: adminUID, GID: adminUID, Home: adminHome}
	v := accountview.View{Account: adminName, PolicySerial: serial}
	for _, f := range slices.Sorted(maps.Keys(files)) {
		content := []byte(files[f])
		file := core.AdminFile{Path: f, Mode: 0o644, Hash: signing.HashOf(content), Content: content}
		vf := accountview.ViewFile{Path: f, Mode: 0o644, Hash: file.Hash.String()}
		if slices.Contains(missing, f) {
			file.Content = nil
			plan.Missing = append(plan.Missing, f)
		}
		plan.Files = append(plan.Files, file)
		v.Admin = append(v.Admin, vf)
	}
	if len(plan.Missing) > 0 {
		for i := range v.Admin {
			v.Admin[i].State = core.ViewMissing
		}
	}
	p.AdminDotfiles = map[string]core.AdminDotfilesPlan{adminName: plan}
	p.Views = map[string]core.AccountView{adminName: v}
	return p
}

var active = protected{now: issued + 60, w: issued + 4*3600, end: issued + 4*3600}

// view reads an account's view from the fake host.
func (h *host) view(name string) *accountview.View {
	h.t.Helper()
	b, ok := h.fake.Files[accountview.Dir+"/"+name+".json"]
	if !ok {
		h.t.Fatalf("no view of %s", name)
	}
	v, err := accountview.Parse(b)
	if err != nil {
		h.t.Fatal(err)
	}
	return v
}

func (h *host) home(p string) (string, bool) {
	b, ok := h.fake.Files[path.Join(adminHome, p)]
	return string(b), ok
}

// The signed files are written as a set, owned by the account, recorded,
// and listed in its view; their content is kept readable for the account.
func TestAdminDotfilesInstalled(t *testing.T) {
	h := newHost(t)
	h.mustApply(withAdminFiles(active, 20, map[string]string{".bashrc": "signed bashrc\n", ".config/git/config": "[user]\n"}))
	for p, want := range map[string]string{".bashrc": "signed bashrc\n", ".config/git/config": "[user]\n"} {
		if got, _ := h.home(p); got != want {
			t.Errorf("%s holds %q", p, got)
		}
		if m := h.fake.Meta[path.Join(adminHome, p)]; m != (fakesystem.Meta{UID: adminUID, GID: adminUID, Mode: 0o644}) {
			t.Errorf("%s: %+v", p, m)
		}
		if m := h.fake.Meta[path.Join(accountview.AdminDir, adminName, p)]; m != (fakesystem.Meta{GID: adminUID, Mode: 0o640}) {
			t.Errorf("the account's copy of %s: %+v", p, m)
		}
		if rec := h.store.State().InPlace.AdminDotfiles[adminName][p]; rec.Status != state.Done || rec.Hash != signing.HashOf([]byte(want)).String() {
			t.Errorf("record of %s: %+v", p, rec)
		}
	}
	v := h.view(adminName)
	if len(v.Admin) != 2 || v.Admin[0].State != core.ViewInstalled || v.Admin[1].State != core.ViewInstalled || v.Notes != nil {
		t.Errorf("view %+v", v)
	}
	if m := h.fake.Meta[accountview.Dir+"/"+adminName+".json"]; m != (fakesystem.Meta{GID: adminUID, Mode: 0o440}) {
		t.Errorf("view file %+v", m)
	}

	// Again: nothing changes.
	h.fake.Ops = nil
	h.mustApply(withAdminFiles(active, 20, map[string]string{".bashrc": "signed bashrc\n", ".config/git/config": "[user]\n"}))
	if len(h.fake.Ops) != 0 {
		t.Errorf("again: %v", h.fake.Ops)
	}
}

// C3, "Verified as a set": content missing for one file means none is
// written, and the account is active all the same.
func TestAdminDotfilesMissing(t *testing.T) {
	h := newHost(t)
	h.mustApply(withAdminFiles(active, 20, map[string]string{".bashrc": "signed bashrc\n", ".inputrc": "set bell-style none\n"}, ".inputrc"))
	if _, ok := h.home(".bashrc"); ok {
		t.Error("a file was written from an incomplete set")
	}
	if _, ok := h.keys(adminName); !ok {
		t.Error("the account is not active")
	}
	if v := h.view(adminName); v.Admin[0].State != core.ViewMissing || v.Admin[1].State != core.ViewMissing {
		t.Errorf("view %+v", v)
	}
	// A later bundle with the content writes them.
	h.mustApply(withAdminFiles(active, 21, map[string]string{".bashrc": "signed bashrc\n", ".inputrc": "set bell-style none\n"}))
	if got, _ := h.home(".inputrc"); got != "set bell-style none\n" {
		t.Errorf(".inputrc holds %q", got)
	}
}

// C3's example of kept edits: only changed entries are written, a file
// the account edited is left while its entry is the same, and kept aside
// when its entry changes.
func TestAdminDotfilesKeptEdits(t *testing.T) {
	h := newHost(t)
	files := map[string]string{".bashrc": "bashrc 20\n", ".inputrc": "inputrc 20\n"}
	h.mustApply(withAdminFiles(active, 20, files))
	h.fake.Files[path.Join(adminHome, ".bashrc")] = []byte("tim's own bashrc\n")

	// Snapshot 21 changes .inputrc only.
	files[".inputrc"] = "inputrc 21\n"
	h.fake.Ops = nil
	h.mustApply(withAdminFiles(active, 21, files))
	if got, _ := h.home(".bashrc"); got != "tim's own bashrc\n" {
		t.Errorf(".bashrc holds %q", got)
	}
	if got, _ := h.home(".inputrc"); got != "inputrc 21\n" {
		t.Errorf(".inputrc holds %q", got)
	}
	if slices.ContainsFunc(h.fake.Ops, func(op string) bool { return strings.Contains(op, accountview.ReplacedDir) }) {
		t.Errorf("kept a copy of an unchanged file: %v", h.fake.Ops)
	}

	// Snapshot 22 changes .bashrc: the edit is kept, root only, and the
	// view names it.
	files[".bashrc"] = "bashrc 22\n"
	h.mustApply(withAdminFiles(active, 22, files))
	copyPath := accountview.ReplacedDir + "/" + adminName + "/22/.bashrc"
	if got := string(h.fake.Files[copyPath]); got != "tim's own bashrc\n" {
		t.Errorf("the kept copy holds %q", got)
	}
	if m := h.fake.Meta[copyPath]; m != (fakesystem.Meta{Mode: 0o600}) {
		t.Errorf("the kept copy %+v", m)
	}
	if got, _ := h.home(".bashrc"); got != "bashrc 22\n" {
		t.Errorf(".bashrc holds %q", got)
	}
	v := h.view(adminName)
	if len(v.Replaced) != 1 || v.Replaced[0] != (accountview.ViewReplaced{Path: ".bashrc", Kept: copyPath}) ||
		len(v.Notes) != 1 || !strings.Contains(v.Notes[0], copyPath) {
		t.Errorf("view %+v", v)
	}

	// A copy already kept at that place is not replaced.
	h.fake.Files[path.Join(adminHome, ".bashrc")] = []byte("edited again\n")
	files[".bashrc"] = "bashrc 22, again\n"
	h.mustApply(withAdminFiles(active, 22, files))
	if got := string(h.fake.Files[copyPath]); got != "tim's own bashrc\n" {
		t.Errorf("the kept copy was replaced: %q", got)
	}

	// Root removes the copy: the view stops naming it.
	delete(h.fake.Files, copyPath)
	h.mustApply(withAdminFiles(active, 22, files))
	if v := h.view(adminName); v.Replaced != nil || v.Notes != nil {
		t.Errorf("view %+v", v)
	}
}

// A file the entry no longer lists is removed, after a copy is kept of an
// edit; one the agent never wrote is kept before it is replaced.
func TestAdminDotfilesRemoved(t *testing.T) {
	h := newHost(t)
	h.mustApply(withAdminFiles(active, 20, map[string]string{".bashrc": "bashrc\n", ".inputrc": "inputrc\n", ".vimrc": "vimrc\n"}))
	h.fake.Files[path.Join(adminHome, ".vimrc")] = []byte("my vimrc\n")
	h.fake.Files[path.Join(adminHome, ".profile")] = []byte("my profile\n")

	h.mustApply(withAdminFiles(active, 21, map[string]string{".bashrc": "bashrc\n", ".profile": "signed profile\n"}))
	for _, p := range []string{".inputrc", ".vimrc"} {
		if _, ok := h.home(p); ok {
			t.Errorf("%s is still there", p)
		}
		if _, ok := h.store.State().InPlace.AdminDotfiles[adminName][p]; ok {
			t.Errorf("%s is still recorded", p)
		}
	}
	for p, want := range map[string]string{".vimrc": "my vimrc\n", ".profile": "my profile\n"} {
		if got := string(h.fake.Files[accountview.ReplacedDir+"/"+adminName+"/21/"+p]); got != want {
			t.Errorf("kept %s: %q", p, got)
		}
	}
	if _, ok := h.fake.Files[accountview.ReplacedDir+"/"+adminName+"/21/.inputrc"]; ok {
		t.Error("kept a copy of a file the account did not change")
	}
	if got, _ := h.home(".profile"); got != "signed profile\n" {
		t.Errorf(".profile holds %q", got)
	}
	if _, ok := h.fake.Files[accountview.AdminDir+"/"+adminName+"/.vimrc"]; ok {
		t.Error("the account's copy of a file no longer listed is still there")
	}

	// An entry with no files: every installed file goes.
	h.mustApply(withAdminFiles(active, 22, nil))
	if _, ok := h.home(".bashrc"); ok || h.store.State().InPlace.AdminDotfiles != nil {
		t.Errorf("after an empty entry: %v", h.store.State().InPlace.AdminDotfiles)
	}

	// A locked account's home is left as it is.
	h.mustApply(withAdminFiles(active, 23, map[string]string{".bashrc": "bashrc\n"}))
	h.mustApply(protected{now: issued + 60}.plan())
	if _, ok := h.home(".bashrc"); !ok {
		t.Error("a locked account's file was removed")
	}
	if _, ok := h.fake.Files[accountview.Dir+"/"+adminName+".json"]; ok {
		t.Error("a locked account has a view")
	}
}

// A link, or anything that is not a regular file, at a managed path is not
// followed or replaced, and the view says so.
func TestAdminDotfilesLink(t *testing.T) {
	h := newHost(t)
	h.fake.Links[path.Join(adminHome, ".bashrc")] = true
	h.fake.Links[path.Join(adminHome, ".config")] = true
	// Noted, not a failure of the reconcile: the account could otherwise
	// keep the host from ever completing one.
	h.mustApply(withAdminFiles(active, 20, map[string]string{".bashrc": "bashrc\n", ".config/git/config": "[user]\n", ".inputrc": "inputrc\n"}))
	if _, ok := h.home(".bashrc"); ok {
		t.Error("written through a link")
	}
	if got, _ := h.home(".inputrc"); got != "inputrc\n" {
		t.Errorf("the other files were not written: %q", got)
	}
	v := h.view(adminName)
	for _, f := range v.Admin {
		want := core.ViewFailed
		if f.Path == ".inputrc" {
			want = core.ViewInstalled
		}
		if f.State != want || want == core.ViewFailed && !strings.Contains(f.Error, "symbolic link") {
			t.Errorf("%s: %+v", f.Path, f)
		}
	}
	if len(v.Notes) != 2 {
		t.Errorf("notes %q", v.Notes)
	}
}

// TestAdminDotfilesCrash crashes in place of each change of a reconcile
// that replaces an edited file, writes a new one and removes one, restarts,
// and checks that the home ends as without the crash and that the edit is
// kept.
func TestAdminDotfilesCrash(t *testing.T) {
	first := map[string]string{".bashrc": "bashrc 20\n", ".inputrc": "inputrc 20\n"}
	second := map[string]string{".bashrc": "bashrc 21\n", ".vimrc": "vimrc 21\n"}
	base := newHost(t)
	base.mustApply(withAdminFiles(active, 20, first))
	base.fake.Files[path.Join(adminHome, ".bashrc")] = []byte("edited\n")
	before := base.save()

	clean := restore(t, before)
	clean.mustApply(withAdminFiles(active, 21, second))
	steps := clean.fake.Changes()
	homeOf := func(files map[string][]byte) map[string]string {
		out := map[string]string{}
		for p, b := range files {
			if strings.HasPrefix(p, adminHome+"/") {
				out[p] = string(b)
			}
		}
		return out
	}
	want := homeOf(clean.fake.Files)
	for k := 1; k <= steps; k++ {
		t.Run(fmt.Sprint("crash at ", k), func(t *testing.T) {
			h := restore(t, before)
			h.fake.CrashAt = k
			func() {
				defer func() {
					if r := recover(); r != nil {
						if _, ok := r.(fakesystem.Crash); !ok {
							panic(r)
						}
					}
				}()
				h.apply(withAdminFiles(active, 21, second))
			}()
			h.fake.CrashAt = 0
			h.reopen()
			h.mustApply(withAdminFiles(active, 21, second))
			h.mustApply(withAdminFiles(active, 21, second))
			if got := homeOf(h.fake.Files); !maps.Equal(got, want) {
				t.Errorf("home %v, want %v", got, want)
			}
			if got := string(h.fake.Files[accountview.ReplacedDir+"/"+adminName+"/21/.bashrc"]); got != "edited\n" {
				t.Errorf("the edit kept is %q", got)
			}
			recs := h.store.State().InPlace.AdminDotfiles[adminName]
			if got := slices.Sorted(maps.Keys(recs)); !slices.Equal(got, []string{".bashrc", ".vimrc"}) {
				t.Errorf("records %v", recs)
			}
			for p, rec := range recs {
				if rec.Status != state.Done {
					t.Errorf("%s: %+v", p, rec)
				}
			}
		})
	}
}

// withUserView is pr's plan with a view for sarah: the team baseline, her
// own .vimrc, and a secret she reads with a variable.
func withUserView(pr protected) core.Plan {
	p := pr.plan()
	team := []outer.Dotfile{{Path: ".bashrc", Mode: 0o644, Content: []byte("team\n")}, {Path: "bin/hello", Mode: 0o755, Content: []byte("#!/bin/sh\n")}}
	own := []outer.Dotfile{{Path: ".vimrc", Mode: 0o644, Content: []byte("sarah\n")}}
	p.Dotfiles = core.DotfilesContent{Team: team, Own: map[string][]outer.Dotfile{userName: own}}
	p.Views = map[string]core.AccountView{userName: {
		Account: userName, PolicySerial: 20,
		Team: []accountview.ViewFile{{Path: ".bashrc", Mode: 0o644, Hash: signing.HashOf(team[0].Content).String()}, {Path: "bin/hello", Mode: 0o755, Hash: signing.HashOf(team[1].Content).String()}},
		Own:  []accountview.ViewFile{{Path: ".vimrc", Mode: 0o644, Hash: signing.HashOf(own[0].Content).String()}},
		Secrets: []accountview.ViewSecret{
			{Name: "hf-token", Path: system.SecretsDir + "/hf-token", Readable: true, EnvVar: "HF_TOKEN"},
			{Name: "db", Path: system.SecretsDir + "/db", WhyNot: "not in its reader group", EnvVar: "DB_URL"},
		},
	}}
	return p
}

func TestViews(t *testing.T) {
	h := newHost(t)
	h.mustApply(withUserView(active))
	for p, want := range map[string]fakesystem.Meta{
		accountview.TeamDir + "/.bashrc":                {Mode: 0o644},
		accountview.TeamDir + "/bin/hello":              {Mode: 0o755},
		accountview.OwnDir + "/" + userName + "/.vimrc": {GID: userUID, Mode: 0o640},
		accountview.Dir + "/" + userName + ".json":      {GID: userUID, Mode: 0o440},
		accountview.Dir + "/" + userName + ".env":       {GID: userUID, Mode: 0o440},
		accountview.Manifest:                            {Mode: 0o600},
	} {
		if _, ok := h.fake.Files[p]; !ok || h.fake.Meta[p] != want {
			t.Errorf("%s: %v %+v", p, ok, h.fake.Meta[p])
		}
	}
	if env := string(h.fake.Files[accountview.Dir+"/"+userName+".env"]); env != "HF_TOKEN="+system.SecretsDir+"/hf-token\n" {
		t.Errorf("env %q", env)
	}
	if v := h.view(userName); len(v.Team) != 2 || len(v.Own) != 1 || len(v.Secrets) != 2 {
		t.Errorf("view %+v", v)
	}

	// Again: nothing changes.
	h.fake.Ops = nil
	h.mustApply(withUserView(active))
	if len(h.fake.Ops) != 0 {
		t.Errorf("again: %v", h.fake.Ops)
	}

	// A team file leaves the list, and sarah's own file changes.
	p := withUserView(active)
	p.Dotfiles.Team = p.Dotfiles.Team[:1]
	p.Dotfiles.Own[userName][0].Content = []byte("sarah 2\n")
	h.mustApply(p)
	if _, ok := h.fake.Files[accountview.TeamDir+"/bin/hello"]; ok {
		t.Error("a team file that left the list is still there")
	}
	if got := string(h.fake.Files[accountview.OwnDir+"/"+userName+"/.vimrc"]); got != "sarah 2\n" {
		t.Errorf("own file %q", got)
	}

	// sarah is no longer served a view: her view and her own files go,
	// and with no normal account left, the team baseline.
	p = active.plan()
	h.mustApply(p)
	for f := range h.fake.Files {
		if strings.HasPrefix(f, accountview.Dir) || strings.HasPrefix(f, accountview.TeamDir) || strings.HasPrefix(f, accountview.OwnDir) {
			t.Errorf("%s is still there", f)
		}
	}
}
