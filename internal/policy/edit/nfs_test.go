package edit_test

import (
	"strings"
	"testing"

	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/load"
)

// The NFS entries are written as block lists, an entry per item, added at
// the end and taken out whole; every rule is bunkhouse check's.
func TestNFSEdit(t *testing.T) {
	m := example(t)
	dev := read(t, m, "machines/dev.yaml")

	// dev's one machine, dev-1, exports; dev is delegated, so nothing is
	// signed.
	c, err := edit.AddExport(m, now, edit.NewExport{Name: "projects", Server: "tag:dev", Path: "/data/projects", Network: []string{"10.0.0.0/24", "fd00:1::/64"}})
	if err != nil {
		t.Fatal(err)
	}
	want := dev + "nfs_exports:\n  - name: projects\n    path: /data/projects\n    network: [\"10.0.0.0/24\", \"fd00:1::/64\"]\n"
	if got := string(c.Files["machines/dev.yaml"]); got != want {
		t.Errorf("dev.yaml:\n%s\nwant:\n%s", got, want)
	}
	if err := edit.Check(m, c, now); err != nil {
		t.Fatal(err)
	}
	apply(m, c)
	p, _ := load.Load(m)
	if edit.NFSSigned(p, "dev") {
		t.Error("a delegated tag's NFS entries are signed")
	}

	// A second export goes after the last item of the block; a comment
	// after it stays where it is.
	m.WriteString("machines/dev.yaml", read(t, m, "machines/dev.yaml")+"  # more to come\n")
	c, err = edit.AddExport(m, now, edit.NewExport{Name: "scratch", Server: "dev", Path: "/scratch/team", Network: []string{"10.0.0.0/24"}, Address: "fd00:1::5"})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(c.Files["machines/dev.yaml"]); !strings.HasSuffix(got, "/64\"]\n  - name: scratch\n    path: /scratch/team\n    network: [\"10.0.0.0/24\"]\n    address: \"fd00:1::5\"\n  # more to come\n") {
		t.Errorf("dev.yaml:\n%s", got)
	}
	if err := edit.Check(m, c, now); err != nil {
		t.Fatal(err)
	}
	apply(m, c)

	// The rules are check's: dev-1 cannot mount its own export.
	if c, err := edit.AddMount(m, now, "projects", "dev", "/shared/projects"); err != nil {
		t.Fatal(err)
	} else if err := edit.Check(m, c, now); err == nil || !strings.Contains(err.Error(), "its own export") {
		t.Errorf("own export: %v", err)
	}

	// A delegated tag with no machine mounts it; a protected one may not.
	for name, kind := range map[string]string{"gpu": "delegated", "prod": "protected"} {
		c, err := edit.AddTag(m, now, edit.NewTag{Name: name, Kind: kind})
		if err != nil {
			t.Fatal(err)
		}
		apply(m, c)
		m.WriteString("retired-ids", read(t, m, "retired-ids")+"tag "+name+" "+kind+" 2026-12-18\n")
	}
	c, err = edit.AddMount(m, now, "projects", "tag:gpu", "/shared/projects")
	if err != nil {
		t.Fatal(err)
	}
	if got := string(c.Files["machines/gpu.yaml"]); got != "schema: 1\nkind: delegated\nnfs_mounts:\n  - from: tag:dev\n    export: projects\n    path: /shared/projects\n" {
		t.Errorf("gpu.yaml:\n%s", got)
	}
	if err := edit.CheckBeforeSigning(m, c, now); err != nil {
		t.Fatal(err)
	}
	apply(m, c)
	if c, err := edit.AddMount(m, now, "projects", "prod", "/shared/projects"); err != nil {
		t.Fatal(err)
	} else if err := edit.CheckBeforeSigning(m, c, now); err == nil || !strings.Contains(err.Error(), "never crosses kinds") {
		t.Errorf("across kinds: %v", err)
	}
	p, _ = load.Load(m)
	if !edit.NFSSigned(p, "gpu", "prod") {
		t.Error("a protected tag's NFS entries are not signed")
	}

	// Without networks, it is open to the tailnet addresses of its mounts.
	if c, err := edit.AddExport(m, now, edit.NewExport{Name: "tailnet", Server: "gpu", Path: "/data/t", Homes: true}); err != nil {
		t.Fatal(err)
	} else if got := string(c.Files["machines/gpu.yaml"]); !strings.HasSuffix(got, "nfs_exports:\n  - name: tailnet\n    path: /data/t\n    homes: true\n") {
		t.Errorf("gpu.yaml:\n%s", got)
	}

	// Refusals before check.
	for name, tt := range map[string]struct {
		err  error
		want string
	}{
		"export twice":    {errOf(edit.AddExport(m, now, edit.NewExport{Name: "projects", Server: "gpu", Path: "/data/x", Network: []string{"10.0.0.0/24"}})), "there is an export \"projects\" already, on tag:dev"},
		"no such tag":     {errOf(edit.AddExport(m, now, edit.NewExport{Name: "x", Server: "gpo", Path: "/data/x", Network: []string{"10.0.0.0/24"}})), "there is no tag \"gpo\""},
		"no such export":  {errOf(edit.AddMount(m, now, "projets", "gpu", "/shared/x")), `there is no NFS export "projets" (did you mean "projects"?)`},
		"mounted already": {errOf(edit.AddMount(m, now, "projects", "gpu", "/shared/y")), "tag:gpu mounts projects already"},
		"not mounted":     {errOf(edit.RemoveMount(m, now, "scratch", "gpu")), "tag:gpu does not mount \"scratch\""},
		"still mounted":   {errOf(edit.RemoveExport(m, now, "projects", false)), "projects is mounted by tag:gpu: give --and-mounts"},
	} {
		if tt.err == nil || !strings.Contains(tt.err.Error(), tt.want) {
			t.Errorf("%s: %v, want %q", name, tt.err, tt.want)
		}
	}

	// Taken out, the files are as they were.
	c, err = edit.RemoveExport(m, now, "projects", true)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(c.Files["machines/gpu.yaml"]); got != "schema: 1\nkind: delegated\n" {
		t.Errorf("gpu.yaml:\n%s", got)
	}
	if err := edit.CheckBeforeSigning(m, c, now); err != nil {
		t.Fatal(err)
	}
	apply(m, c)
	c, err = edit.RemoveExport(m, now, "scratch", false)
	if err != nil {
		t.Fatal(err)
	}
	apply(m, c)
	if got := read(t, m, "machines/dev.yaml"); got != dev+"  # more to come\n" {
		t.Errorf("dev.yaml:\n%s\nwant:\n%s", got, dev)
	}

	// An empty list written [] becomes a block list.
	m.WriteString("machines/dev.yaml", dev+"nfs_exports: []\n")
	c, err = edit.AddExport(m, now, edit.NewExport{Name: "y", Server: "dev", Path: "/data/y", Network: []string{"10.0.0.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(c.Files["machines/dev.yaml"]); got != dev+"nfs_exports:\n  - name: y\n    path: /data/y\n    network: [\"10.0.0.0/24\"]\n" {
		t.Errorf("dev.yaml:\n%s", got)
	}
}

func errOf(_ *edit.Change, err error) error { return err }
