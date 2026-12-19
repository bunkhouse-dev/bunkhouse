//go:build !windows

// Fetch reads a Linux home over ssh; these stand in for ssh with sh and
// stat in a local directory.

package dotfiles

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// localSSH stands in for ssh: it runs the command as a login shell would,
// with sh, in home.
func localSSH(t *testing.T, home string) SSH {
	return func(ctx context.Context, target, command string) ([]byte, error) {
		if _, err := exec.LookPath("sh"); err != nil {
			t.Skip("no sh")
		}
		cmd := exec.CommandContext(ctx, "sh", "-c", command)
		cmd.Dir = home
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%v: %s", err, stderr.String())
		}
		return out, nil
	}
}

func TestFetch(t *testing.T) {
	home := t.TempDir()
	os.MkdirAll(filepath.Join(home, ".config", "nvim"), 0o755)
	os.WriteFile(filepath.Join(home, ".bashrc"), []byte("one\ntwo"), 0o644)
	os.WriteFile(filepath.Join(home, ".empty"), nil, 0o644)
	os.WriteFile(filepath.Join(home, "-dash"), []byte("d\n"), 0o755)
	os.WriteFile(filepath.Join(home, ".big"), make([]byte, 300), 0o644)
	os.Symlink(".bashrc", filepath.Join(home, ".profile"))
	os.Symlink(".config", filepath.Join(home, ".cfg"))
	paths := []string{".bashrc", ".empty", "-dash", ".big", ".profile", ".cfg/nvim/init.lua", ".config/nvim", ".nothing", ".bashrc/x"}
	got, err := Fetch(context.Background(), localSSH(t, home), "sarah@gpu-1", paths, 200)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]HomeFile{
		".bashrc":            {Path: ".bashrc", Kind: Regular, Mode: 420, Size: 7, Data: []byte("one\ntwo")},
		".empty":             {Path: ".empty", Kind: Regular, Mode: 420, Size: 0, Data: []byte{}},
		"-dash":              {Path: "-dash", Kind: Regular, Mode: 493, Size: 2, Data: []byte("d\n")},
		".big":               {Path: ".big", Kind: Regular, Mode: 420, Size: 300},
		".profile":           {Path: ".profile", Kind: Link, Mode: 420},
		".cfg/nvim/init.lua": {Path: ".cfg", Kind: Link, Mode: 420},
		".config/nvim":       {Path: ".config/nvim", Kind: Dir, Mode: 420},
		".nothing":           {Path: ".nothing", Kind: Missing, Mode: 420},
		".bashrc/x":          {Path: ".bashrc/x", Kind: Missing, Mode: 420},
	}
	for _, p := range paths {
		g, w := got.Files[p], want[p]
		if g.Path != w.Path || g.Kind != w.Kind || g.Mode != w.Mode || g.Size != w.Size || !bytes.Equal(g.Data, w.Data) || (g.Data == nil) != (w.Data == nil) {
			t.Errorf("%s: %+v, want %+v", p, g, w)
		}
	}
	if got.String() != "sarah@gpu-1" {
		t.Error(got.String())
	}
}
