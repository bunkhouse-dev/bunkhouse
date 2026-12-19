package names_test

import (
	"strings"
	"testing"

	"bunkhouse.io/internal/names"
)

func TestSharedFolder(t *testing.T) {
	long := "/data/" + strings.Repeat("a", 64) + "/" + strings.Repeat("b", names.MaxSharedFolderPath-6-65)
	for _, c := range []struct {
		path string
		ok   bool
	}{
		{"/data/ml-research", true},
		{"/srv/team", true},
		{"/scratch/a/b/c", true},
		{"/shared/Team_1.x", true},
		{"/mnt/nas/ml", true},
		{long, true},
		{long + "b", false},
		{"/data", false},
		{"/data/", false},
		{"/", false},
		{"", false},
		{"data/x", false},
		{"/home/sarah", false},
		{"/etc/x", false},
		{"/database/x", false},
		{"/data//x", false},
		{"/data/./x", false},
		{"/data/../etc", false},
		{"/data/..", false},
		{"/data/a b", false},
		{"/data/x\n", false},
		{"/data/é", false},
		{"/data/" + strings.Repeat("a", 65), false},
	} {
		if err := names.SharedFolder(c.path); (err == nil) != c.ok {
			t.Errorf("%q: got %v, want accepted = %v", c.path, err, c.ok)
		}
	}
}

func TestNeedsMount(t *testing.T) {
	for _, c := range []struct {
		mount, path string
		ok          bool
	}{
		{"/data", "/data/ml", true},
		{"/data/ml", "/data/ml", true},
		{"/mnt/nas", "/mnt/nas/a/b", true},
		{"/dat", "/data/ml", false},
		{"/srv", "/data/ml", false},
		{"/data/ml/x", "/data/ml", false},
		{"/", "/data/ml", false},
		{"/data/", "/data/ml", false},
		{"/data/../data", "/data/ml", false},
	} {
		if err := names.NeedsMount(c.mount, c.path); (err == nil) != c.ok {
			t.Errorf("%q for %q: got %v, want accepted = %v", c.mount, c.path, err, c.ok)
		}
	}
}
