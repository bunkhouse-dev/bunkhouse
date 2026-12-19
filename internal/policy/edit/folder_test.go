package edit_test

import (
	"fmt"
	"strings"
	"testing"

	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/source/dirsource"
	"bunkhouse.io/internal/policy/source/memsource"
)

// accessExample is a copy of the access example: the delegated tag dev
// with the shared folder /srv/eng, the protected tag gpu with
// /data/ml-research, and the admin-only tag inference; the groups
// engineering, ml-research and ml-readers.
func accessExample(t *testing.T) *memsource.Mem {
	t.Helper()
	d, err := dirsource.Open("../testdata/access")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	m, err := memsource.Copy(d, load.MaxFileSize)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

const (
	devHead = "schema: 1\nkind: delegated\nlogin: [group:engineering]\nsudo: [group:engineering, user:sarah]\nlocal_groups:\n  docker: [user:priya]\n"
	gpuHead = "schema: 1\nkind: protected\nlogin: [group:ml-research]\nstanding_admins: [user:ben, user:tim]\nallowed_local_groups: [render]\nlocal_groups:\n  render: [group:ml-research, user:tim]\n"
	gpuMLR  = "  - path: /data/ml-research\n    group: group:ml-research\n    needs_mount: /data\n    read_only_for: group:ml-readers\n"
)

// folderOf is the entry at path of the tag in m, as the loader reads it.
func folderOf(t *testing.T, m *memsource.Mem, tag, path string) (edit.Folder, bool) {
	t.Helper()
	p, findings := load.Load(m)
	if load.Blocked(findings) {
		t.Fatalf("the result does not load: %v", findings)
	}
	for _, tg := range p.Tags {
		if tg.Name != tag {
			continue
		}
		for _, sf := range tg.SharedFolders {
			if sf.Path.V == path {
				f := edit.Folder{Path: sf.Path.V, Group: sf.Group.String(), NeedsMount: sf.NeedsMount.V}
				if sf.ReadOnlyFor != nil {
					f.ReadOnlyFor = sf.ReadOnlyFor.String()
				}
				return f, true
			}
		}
	}
	return edit.Folder{}, false
}

// folder add writes the entry as a hand edit in C1's form would: in path
// order, every other byte kept, or with the key at the end of a file that
// lacks it. The result passes the checks, unsigned on a delegated tag and
// only once signed on a protected one, and loads back to the same entry.
func TestAddFolder(t *testing.T) {
	m := accessExample(t)
	c, err := edit.AddFolder(m, now, "dev", edit.Folder{Path: "/scratch/eng-tmp", Group: "engineering"})
	if err != nil {
		t.Fatal(err)
	}
	want := devHead + "shared_folders:\n  - path: /scratch/eng-tmp\n    group: group:engineering\n  - path: /srv/eng\n    group: group:engineering\n"
	if got := string(c.Files["machines/dev.yaml"]); got != want {
		t.Errorf("dev.yaml:\n%s\nwant:\n%s", got, want)
	}
	if c.Summary != "add the shared folder /scratch/eng-tmp to the tag dev" {
		t.Errorf("summary %q", c.Summary)
	}
	if note := strings.Join(c.Notes, "\n"); note != "Each machine of tag:dev keeps /scratch/eng-tmp for group:engineering, which owns it and writes in it. A machine makes only the folder itself, never a missing directory above it." {
		t.Errorf("note %q", note)
	}
	if err := edit.Check(m, c, now); err != nil {
		t.Fatal(err)
	}
	apply(m, c)

	// After the last, with every key, groups given as group:NAME.
	in := edit.Folder{Path: "/srv/web", Group: "group:engineering", NeedsMount: "/srv", ReadOnlyFor: "group:ml-readers"}
	c, err = edit.AddFolder(m, now, "dev", in)
	if err != nil {
		t.Fatal(err)
	}
	want += "  - path: /srv/web\n    group: group:engineering\n    needs_mount: /srv\n    read_only_for: group:ml-readers\n"
	if got := string(c.Files["machines/dev.yaml"]); got != want {
		t.Errorf("dev.yaml:\n%s\nwant:\n%s", got, want)
	}
	if !strings.Contains(c.Notes[0], "; group:ml-readers reads it and does not write. Nothing is made there until /srv is a mount point.") {
		t.Errorf("note %q", c.Notes[0])
	}
	if err := edit.Check(m, c, now); err != nil {
		t.Fatal(err)
	}
	apply(m, c)
	if got, ok := folderOf(t, m, "dev", "/srv/web"); !ok || got != in {
		t.Errorf("loads back as %+v, want %+v", got, in)
	}

	// A protected tag: the change passes the checks bunkhouse sign makes
	// before it signs; that it is signed is the command's to do.
	c, err = edit.AddFolder(m, now, "gpu", edit.Folder{Path: "/scratch/ml", Group: "ml-research"})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(c.Files["machines/gpu.yaml"]), gpuHead+"shared_folders:\n"+gpuMLR+"  - path: /scratch/ml\n    group: group:ml-research\n"; got != want {
		t.Errorf("gpu.yaml:\n%s\nwant:\n%s", got, want)
	}
	if err := edit.CheckBeforeSigning(m, c, now); err != nil {
		t.Fatal(err)
	}

	// A file without shared_folders gets the key at its end.
	fl := example(t)
	c, err = edit.AddFolder(fl, now, "dev", edit.Folder{Path: "/data/eng", Group: "engineering"})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(c.Files["machines/dev.yaml"]), "schema: 1\nkind: delegated\nlogin: [group:engineering]\nsudo: [user:tim]\nshared_folders:\n  - path: /data/eng\n    group: group:engineering\n"; got != want {
		t.Errorf("dev.yaml:\n%s\nwant:\n%s", got, want)
	}
	if err := edit.Check(fl, c, now); err != nil {
		t.Fatal(err)
	}
}

// Every rule of C1 for shared_folders refuses an entry before anything is
// written, in the words of bunkhouse check.
func TestAddFolderRules(t *testing.T) {
	long := "/data/" + strings.Repeat("a", 60) + "/" + strings.Repeat("b", 62)
	for name, tt := range map[string]struct {
		tag  string
		f    edit.Folder
		want string
	}{
		"the root itself": {"dev", edit.Folder{Path: "/data", Group: "engineering"},
			`the shared folder "/data" is not a shared folder path: a shared folder is under /data, /srv, /scratch, /shared or /mnt, and is not one of them itself`},
		"another root": {"dev", edit.Folder{Path: "/home/eng", Group: "engineering"},
			`the shared folder "/home/eng" is not a shared folder path: a shared folder is under /data, /srv, /scratch, /shared or /mnt`},
		"relative":  {"dev", edit.Folder{Path: "data/eng", Group: "engineering"}, "a folder path is absolute"},
		"dot-dot":   {"dev", edit.Folder{Path: "/data/../etc", Group: "engineering"}, "a folder path is in normal form"},
		"a space":   {"dev", edit.Folder{Path: "/data/a b", Group: "engineering"}, "a folder path holds only letters, digits"},
		"too long":  {"dev", edit.Folder{Path: long, Group: "engineering"}, "a folder path has at most 128 characters"},
		"no group":  {"dev", edit.Folder{Path: "/data/x", Group: "nope"}, `shared_folders names "group:nope", and there is no such group in groups.yaml or people/idp-groups.yaml`},
		"a person":  {"dev", edit.Folder{Path: "/data/x", Group: "user:tim"}, `--group "user:tim": a shared folder's group is a group, group:NAME`},
		"malformed": {"dev", edit.Folder{Path: "/data/x", Group: "Eng\nsudo: [user:tim]"}, "--group"},
		"no reader group": {"dev", edit.Folder{Path: "/data/x", Group: "engineering", ReadOnlyFor: "readers"},
			`shared_folders names "group:readers", and there is no such group`},
		"its own group": {"dev", edit.Folder{Path: "/data/x", Group: "engineering", ReadOnlyFor: "engineering"},
			"read_only_for is the folder's own group: it names another group, which may read the folder and not write it"},
		"inside another": {"dev", edit.Folder{Path: "/srv/eng/build", Group: "engineering"},
			`the shared folder "/srv/eng/build" is "/srv/eng", which this tag also shares: no two entries share a path or have one inside the other`},
		"twice": {"dev", edit.Folder{Path: "/srv/eng", Group: "engineering"},
			"which this tag also shares: no two entries share a path or have one inside the other"},
		"needs_mount below": {"dev", edit.Folder{Path: "/data/x", Group: "engineering", NeedsMount: "/data/x/y"},
			`needs_mount is "/data/x/y": needs_mount is the folder or a directory above it`},
		"needs_mount beside": {"dev", edit.Folder{Path: "/data/x", Group: "engineering", NeedsMount: "/scratch"},
			"needs_mount is the folder or a directory above it"},
		"admin_only": {"inference", edit.Folder{Path: "/data/x", Group: "ml-research"},
			"shared_folders is not empty, and the tag is admin_only: with admin_only: true, login, allowed_local_groups, local_groups and shared_folders are absent or empty"},
		"no tag": {"web", edit.Folder{Path: "/data/x", Group: "engineering"}, `there is no tag "web": no file machines/web.yaml`},
	} {
		m := accessExample(t)
		c, err := edit.AddFolder(m, now, tt.tag, tt.f)
		if err == nil {
			err = edit.CheckBeforeSigning(m, c, now)
		}
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v\nwant %q", name, err, tt.want)
		}
	}

	// A path beside another that starts the same is not inside it.
	m := accessExample(t)
	c, err := edit.AddFolder(m, now, "gpu", edit.Folder{Path: "/data/ml", Group: "ml-research"})
	if err != nil {
		t.Fatal(err)
	}
	if err := edit.CheckBeforeSigning(m, c, now); err != nil {
		t.Errorf("/data/ml beside /data/ml-research: %v", err)
	}

	// A path around another is refused too.
	m = accessExample(t)
	c, err = edit.AddFolder(m, now, "dev", edit.Folder{Path: "/srv/eng-all", Group: "engineering"})
	if err != nil {
		t.Fatal(err)
	}
	apply(m, c)
	c, err = edit.AddFolder(m, now, "dev", edit.Folder{Path: "/srv/eng-all/x", Group: "engineering"})
	if err == nil {
		err = edit.Check(m, c, now)
	}
	if err == nil || !strings.Contains(err.Error(), `the shared folder "/srv/eng-all/x" is "/srv/eng-all"`) {
		t.Errorf("inside, after: %v", err)
	}
	m = accessExample(t)
	c, err = edit.AddFolder(m, now, "dev", edit.Folder{Path: "/srv/eng/x", Group: "engineering"})
	if err == nil {
		err = edit.Check(m, c, now)
	}
	if err == nil || !strings.Contains(err.Error(), "no two entries share a path or have one inside the other") {
		t.Errorf("inside, before: %v", err)
	}

	// At most 16 entries: dev has one, and takes fifteen more.
	m = accessExample(t)
	for i := range 15 {
		c, err := edit.AddFolder(m, now, "dev", edit.Folder{Path: fmt.Sprintf("/data/p%02d", i), Group: "engineering"})
		if err == nil {
			err = edit.Check(m, c, now)
		}
		if err != nil {
			t.Fatalf("entry %d: %v", i+2, err)
		}
		apply(m, c)
	}
	c, err = edit.AddFolder(m, now, "dev", edit.Folder{Path: "/data/p99", Group: "engineering"})
	if err == nil {
		err = edit.Check(m, c, now)
	}
	if err == nil || !strings.Contains(err.Error(), "shared_folders has 17 entries, over the limit of 16") {
		t.Errorf("a 17th entry: %v", err)
	}
}

// folder set changes one entry's lines in place: a value replaced with
// its comment kept, a line taken out, a line added after the keys C1
// writes before it. Clearing both optional keys and setting them back
// gives the file it started from.
func TestChangeFolder(t *testing.T) {
	m := accessExample(t)
	orig := read(t, m, "machines/gpu.yaml")
	c, err := edit.ChangeFolder(m, now, "gpu", "/data/ml-research", edit.FolderChange{NoNeedsMount: true, NoReadOnlyFor: true})
	if err != nil {
		t.Fatal(err)
	}
	cleared := gpuHead + "shared_folders:\n  - path: /data/ml-research\n    group: group:ml-research\n"
	if got := string(c.Files["machines/gpu.yaml"]); got != cleared {
		t.Errorf("gpu.yaml:\n%s\nwant:\n%s", got, cleared)
	}
	if c.Summary != "change the shared folder /data/ml-research of the tag gpu: no needs_mount, no read_only_for" {
		t.Errorf("summary %q", c.Summary)
	}
	if err := edit.CheckBeforeSigning(m, c, now); err != nil {
		t.Fatal(err)
	}
	apply(m, c)
	if got, _ := folderOf(t, m, "gpu", "/data/ml-research"); got != (edit.Folder{Path: "/data/ml-research", Group: "group:ml-research"}) {
		t.Errorf("loads back as %+v", got)
	}

	// read_only_for first, then needs_mount, which goes before it.
	c, err = edit.ChangeFolder(m, now, "gpu", "/data/ml-research", edit.FolderChange{ReadOnlyFor: "ml-readers"})
	if err != nil {
		t.Fatal(err)
	}
	apply(m, c)
	c, err = edit.ChangeFolder(m, now, "gpu", "/data/ml-research", edit.FolderChange{NeedsMount: "/data"})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(c.Files["machines/gpu.yaml"]); got != orig {
		t.Errorf("gpu.yaml:\n%s\nwant:\n%s", got, orig)
	}
	apply(m, c)

	// A value replaced keeps its comment; other entries stay as they are.
	m.WriteString("machines/dev.yaml", devHead+"shared_folders:\n  - path: /srv/eng\n    group: group:engineering   # the whole team\n  # scratch\n  - path: /srv/tmp\n    group: group:engineering\n")
	c, err = edit.ChangeFolder(m, now, "dev", "/srv/eng", edit.FolderChange{Group: "group:ml-research", NeedsMount: "/srv"})
	if err != nil {
		t.Fatal(err)
	}
	want := devHead + "shared_folders:\n  - path: /srv/eng\n    group: group:ml-research   # the whole team\n    needs_mount: /srv\n  # scratch\n  - path: /srv/tmp\n    group: group:engineering\n"
	if got := string(c.Files["machines/dev.yaml"]); got != want {
		t.Errorf("dev.yaml:\n%s\nwant:\n%s", got, want)
	}
	if err := edit.Check(m, c, now); err != nil {
		t.Fatal(err)
	}

	for name, tt := range map[string]struct {
		path string
		fc   edit.FolderChange
		want string
	}{
		"nothing":       {"/srv/eng", edit.FolderChange{}, "nothing to change"},
		"the same":      {"/srv/eng", edit.FolderChange{Group: "engineering"}, "has those values already"},
		"no such":       {"/srv/eg", edit.FolderChange{Group: "engineering"}, `tag:dev has no shared folder "/srv/eg"; it has /srv/eng, /srv/tmp (did you mean "/srv/eng"?)`},
		"none to clear": {"/srv/eng", edit.FolderChange{NoReadOnlyFor: true}, "has no read_only_for to take out"},
		"both":          {"/srv/eng", edit.FolderChange{NeedsMount: "/srv", NoNeedsMount: true}, "give one"},
		"bad mount":     {"/srv/eng", edit.FolderChange{NeedsMount: "/data"}, `needs_mount is "/data": needs_mount is the folder or a directory above it`},
		"bad group":     {"/srv/eng", edit.FolderChange{Group: "user:tim"}, "a shared folder's group is a group"},
	} {
		if _, err := edit.ChangeFolder(m, now, "dev", tt.path, tt.fc); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v\nwant %q", name, err, tt.want)
		}
	}
	// A group that does not exist is check 5's.
	c, err = edit.ChangeFolder(m, now, "dev", "/srv/eng", edit.FolderChange{ReadOnlyFor: "nope"})
	if err != nil {
		t.Fatal(err)
	}
	if err := edit.Check(m, c, now); err == nil || !strings.Contains(err.Error(), `shared_folders names "group:nope", and there is no such group`) {
		t.Errorf("an unknown reader group: %v", err)
	}

	// An entry in another shape is left to people, and so is an empty
	// list written [].
	m.WriteString("machines/dev.yaml", devHead+"shared_folders:\n  -\n    path: /srv/eng\n    group: group:engineering\n")
	if _, err := edit.ChangeFolder(m, now, "dev", "/srv/eng", edit.FolderChange{NeedsMount: "/srv"}); err == nil || !strings.Contains(err.Error(), "change it there by hand") {
		t.Errorf("an entry with a bare -: %v", err)
	}
	m.WriteString("machines/dev.yaml", devHead+"shared_folders: []\n")
	if _, err := edit.AddFolder(m, now, "dev", edit.Folder{Path: "/srv/x", Group: "engineering"}); err == nil || !strings.Contains(err.Error(), "change it there by hand") {
		t.Errorf("an empty list: %v", err)
	}
}

// folder remove takes one entry's lines out and keeps the others; the
// last one takes the shared_folders line with it. An entry written in
// column 0 is found and kept in that style.
func TestRemoveFolder(t *testing.T) {
	m := accessExample(t)
	c, err := edit.AddFolder(m, now, "dev", edit.Folder{Path: "/srv/web", Group: "engineering"})
	if err != nil {
		t.Fatal(err)
	}
	apply(m, c)
	c, err = edit.RemoveFolder(m, now, "dev", "/srv/eng")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(c.Files["machines/dev.yaml"]), devHead+"shared_folders:\n  - path: /srv/web\n    group: group:engineering\n"; got != want {
		t.Errorf("dev.yaml:\n%s\nwant:\n%s", got, want)
	}
	if c.Summary != "remove the shared folder /srv/eng from the tag dev" {
		t.Errorf("summary %q", c.Summary)
	}
	if c.Notes[0] != "The machines of tag:dev stop managing /srv/eng. They delete nothing: the folder and its files stay as they are." {
		t.Errorf("note %q", c.Notes[0])
	}
	if err := edit.Check(m, c, now); err != nil {
		t.Fatal(err)
	}
	apply(m, c)
	c, err = edit.RemoveFolder(m, now, "dev", "/srv/web")
	if err != nil {
		t.Fatal(err)
	}
	if got := string(c.Files["machines/dev.yaml"]); got != devHead {
		t.Errorf("dev.yaml:\n%s\nwant:\n%s", got, devHead)
	}
	if err := edit.Check(m, c, now); err != nil {
		t.Fatal(err)
	}
	apply(m, c)
	if _, err := edit.RemoveFolder(m, now, "dev", "/srv/web"); err == nil || !strings.Contains(err.Error(), "tag:dev has no shared folders: bunkhouse folder add") {
		t.Errorf("none left: %v", err)
	}

	// A protected tag.
	c, err = edit.RemoveFolder(m, now, "gpu", "/data/ml-research")
	if err != nil {
		t.Fatal(err)
	}
	if got := string(c.Files["machines/gpu.yaml"]); got != gpuHead {
		t.Errorf("gpu.yaml:\n%s", got)
	}
	if err := edit.CheckBeforeSigning(m, c, now); err != nil {
		t.Fatal(err)
	}

	// Entries in column 0.
	m.WriteString("machines/dev.yaml", devHead+"shared_folders:\n- path: /srv/b\n  group: group:engineering\n- path: /srv/d\n  group: group:engineering\n")
	c, err = edit.AddFolder(m, now, "dev", edit.Folder{Path: "/srv/c", Group: "engineering"})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(c.Files["machines/dev.yaml"]), devHead+"shared_folders:\n- path: /srv/b\n  group: group:engineering\n- path: /srv/c\n  group: group:engineering\n- path: /srv/d\n  group: group:engineering\n"; got != want {
		t.Errorf("dev.yaml:\n%s\nwant:\n%s", got, want)
	}
	c, err = edit.AddFolder(m, now, "dev", edit.Folder{Path: "/srv/e", Group: "engineering"})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(c.Files["machines/dev.yaml"]), devHead+"shared_folders:\n- path: /srv/b\n  group: group:engineering\n- path: /srv/d\n  group: group:engineering\n- path: /srv/e\n  group: group:engineering\n"; got != want {
		t.Errorf("dev.yaml:\n%s\nwant:\n%s", got, want)
	}
	c, err = edit.RemoveFolder(m, now, "dev", "/srv/d")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(c.Files["machines/dev.yaml"]), devHead+"shared_folders:\n- path: /srv/b\n  group: group:engineering\n"; got != want {
		t.Errorf("dev.yaml:\n%q\nwant:\n%q", got, want)
	}
}
