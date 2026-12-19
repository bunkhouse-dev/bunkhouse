//go:build !windows

// An account's view is read on an enrolled host, which runs Linux.

package accountview_test

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/accountview"
)

func TestReadIn(t *testing.T) {
	dir := t.TempDir()
	me := uint32(os.Getuid())
	v := accountview.View{
		Account:      "sarah",
		PolicySerial: 18,
		Secrets: []accountview.ViewSecret{
			{Name: "aws-research", Path: "/run/bunkhouse/secrets/aws-research", Readable: true, HomeLink: ".aws/credentials"},
			{Name: "hf-token", Path: "/run/bunkhouse/secrets/hf-token", WhyNot: "the file is not delivered yet", EnvVar: "HF_TOKEN"},
		},
		Team:  []accountview.ViewFile{{Path: ".bashrc", Mode: 420, Hash: "sha256:" + strings.Repeat("a", 64)}},
		Own:   []accountview.ViewFile{{Path: ".vimrc", Mode: 420, Hash: "sha256:" + strings.Repeat("b", 64)}},
		Notes: []string{"bunkhouse: .bashrc differs from the team's version"},
	}
	b, err := accountview.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "sarah.json")
	if err := os.WriteFile(path, b, 0o640); err != nil {
		t.Fatal(err)
	}
	got, err := accountview.ReadIn(dir, "sarah", me)
	v.Format = accountview.Format
	if err != nil || !reflect.DeepEqual(*got, v) {
		t.Fatalf("read %+v, %v", got, err)
	}

	for name, change := range map[string]func(){
		"writable by the group": func() { os.Chmod(path, 0o660) },
		"writable by others":    func() { os.Chmod(path, 0o602) },
		"a symbolic link":       func() { os.Remove(path); os.Symlink(filepath.Join(dir, "other.json"), path) },
		"an unknown member":     func() { os.WriteFile(path, []byte(`{"format":1,"account":"sarah","x":1}`), 0o640) },
		"another format":        func() { os.WriteFile(path, []byte(`{"format":2,"account":"sarah"}`), 0o640) },
		"data after the view":   func() { os.WriteFile(path, []byte(`{"format":1,"account":"sarah"} {}`), 0o640) },
		"larger than its limit": func() { os.WriteFile(path, make([]byte, accountview.MaxView+1), 0o640) },
		"owned by someone else": func() {},
		"a name with a slash":   func() {},
		"a missing view":        func() { os.Remove(path) },
	} {
		t.Run(name, func(t *testing.T) {
			os.Remove(path)
			os.WriteFile(path, b, 0o640)
			os.WriteFile(filepath.Join(dir, "other.json"), b, 0o640)
			change()
			owner, account := me, "sarah"
			switch name {
			case "owned by someone else":
				owner = me + 1
			case "a name with a slash":
				account = "../sarah"
			}
			if _, err := accountview.ReadIn(dir, account, owner); err == nil {
				t.Error("read")
			}
		})
	}
}
