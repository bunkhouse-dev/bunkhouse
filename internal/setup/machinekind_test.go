package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestTagsKind: machine add prints the one kind of the machine's tags, which
// the machine records when it enrolls (C2, Enrollment, step 4).
func TestTagsKind(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "machines"), 0o755)
	for name, body := range map[string]string{
		"dev":   "schema: 1\nkind: delegated\nlogin: []\n",
		"ci":    "schema: 1\nkind: delegated\nlogin: []\n",
		"gpu":   "schema: 1\nkind: protected\nlogin: []\n",
		"plain": "schema: 1\nlogin: []\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, "machines", name+".yaml"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		tags []string
		want string
		err  string
	}{
		{tags: []string{"tag:dev", "tag:ci"}, want: "delegated"},
		{tags: []string{"tag:gpu"}, want: "protected"},
		{tags: []string{"tag:plain"}, want: "protected"},
		{tags: []string{"tag:gpu", "tag:dev"}, err: "two kinds, protected and delegated"},
		{tags: []string{"tag:dev", "tag:new"}, err: "tag:new has no machines/new.yaml"},
	} {
		got, err := tagsKind(dir, tt.tags)
		if tt.err != "" {
			if err == nil || !strings.Contains(err.Error(), tt.err) {
				t.Errorf("%v: got %q, %v; want %q", tt.tags, got, err, tt.err)
			}
			continue
		}
		if err != nil || got != tt.want {
			t.Errorf("%v: got %q, %v; want %s", tt.tags, got, err, tt.want)
		}
	}
}
