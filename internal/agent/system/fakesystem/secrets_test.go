package fakesystem_test

import (
	"errors"
	"io/fs"
	"slices"
	"testing"

	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/agent/system/fakesystem"
)

func TestSecrets(t *testing.T) {
	f := fakesystem.New()
	if err := f.WriteSecret("hf-token", []byte("v"), 40107); err != nil {
		t.Fatal(err)
	}
	if err := f.WriteSecret("models-deploy-key", []byte("k"), 0); err != nil {
		t.Fatal(err)
	}
	if m := f.Meta[system.SecretsDir+"/hf-token"]; m != (fakesystem.Meta{GID: 40107, Mode: 0o440}) {
		t.Errorf("hf-token %+v", m)
	}
	if m := f.Meta[system.SecretsDir+"/models-deploy-key"]; m != (fakesystem.Meta{Mode: 0o400}) {
		t.Errorf("models-deploy-key %+v", m)
	}
	if err := f.WriteSecret("../etc/shadow", nil, 0); err == nil {
		t.Error("wrote outside the directory")
	}
	names, _ := f.ListSecrets()
	if !slices.Equal(names, []string{"hf-token", "models-deploy-key"}) {
		t.Errorf("list %q", names)
	}
	if err := f.RemoveSecret("hf-token"); err != nil || f.RemoveSecret("hf-token") != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.Ops, []string{"secret hf-token", "secret models-deploy-key", "unsecret hf-token"}) {
		t.Errorf("ops %q", f.Ops)
	}

	f.Procs = []fakesystem.Proc{
		{Proc: system.Proc{PID: 7, Start: 100, UID: 10042}, GIDs: []uint32{10042, 40107}},
		{Proc: system.Proc{PID: 3, Start: 50, UID: 10007}, GIDs: []uint32{10007}},
	}
	got, _ := f.GIDHolders(40107)
	if len(got) != 1 || got[0].PID != 7 {
		t.Fatalf("holders %+v", got)
	}
	// A PID taken over by another process is not killed.
	if err := f.Kill(system.Proc{PID: 7, Start: 99}); err != nil || len(f.Procs) != 2 {
		t.Errorf("killed another process: %v %+v", err, f.Procs)
	}
	if err := f.Kill(got[0]); err != nil || len(f.Procs) != 1 {
		t.Errorf("kill: %v %+v", err, f.Procs)
	}
}

func TestUnder(t *testing.T) {
	f := fakesystem.New()
	home := system.AdminHomesDir + "/tim-admin"
	if err := f.WriteUnder(home, ".config/x", []byte("x"), 0o644, 25000, 25000); err != nil {
		t.Fatal(err)
	}
	if m := f.Meta[home+"/.config/x"]; m != (fakesystem.Meta{UID: 25000, GID: 25000, Mode: 0o644}) {
		t.Errorf("meta %+v", m)
	}
	b, err := f.ReadUnder(home, ".config/x", 1)
	if err != nil || string(b) != "x" {
		t.Errorf("read %q %v", b, err)
	}
	if _, err := f.ReadUnder(home, ".config/x", 0); err == nil {
		t.Error("read over the limit")
	}
	if _, err := f.ReadUnder(home, ".bashrc", 10); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
	f.Links[home+"/.ssh"] = true
	for _, rel := range []string{".ssh/rc", "../sarah-admin/.bashrc", "/etc/passwd", "a//b", ""} {
		if err := f.WriteUnder(home, rel, nil, 0o644, 0, 0); err == nil {
			t.Errorf("wrote %q", rel)
		}
	}
	if err := f.RemoveUnder(home, ".config/x"); err != nil || f.Files[home+"/.config/x"] != nil {
		t.Errorf("remove: %v", err)
	}
	if err := f.WriteView("sarah", []byte("{}"), []byte("HF_TOKEN=x\n"), 10042); err != nil {
		t.Fatal(err)
	}
	if string(f.Files["/run/bunkhouse/accounts/sarah.env"]) != "HF_TOKEN=x\n" {
		t.Errorf("files %v", f.Files)
	}
}
