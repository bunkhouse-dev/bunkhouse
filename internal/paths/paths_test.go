package paths_test

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/paths"
)

func newRoot(t testing.TB, prefix string) paths.Root {
	t.Helper()
	root, err := paths.NewRoot(prefix)
	if err != nil {
		t.Fatalf("NewRoot(%q): %v", prefix, err)
	}
	return root
}

func TestPath(t *testing.T) {
	under := newRoot(t, t.TempDir())
	tmp := under.Prefix()
	system := paths.SystemRoot()

	tests := []struct {
		name     string
		root     paths.Root
		hostPath string
		want     string
	}{
		{"maps a host path under the root", under, "/etc/sudoers.d/bunkhouse-ml", tmp + "/etc/sudoers.d/bunkhouse-ml"},
		{"the system root maps a path to itself", system, "/run/bunkhouse/secrets", "/run/bunkhouse/secrets"},
		{"slash maps to the root itself", under, "/", tmp},
		{"slash under the system root", system, "/", "/"},

		// Redundant slashes and "." components collapse.
		{"two leading slashes", under, "//etc/subuid", tmp + "/etc/subuid"},
		{"three leading slashes", under, "///etc/subuid", tmp + "/etc/subuid"},
		{"a doubled slash inside", under, "/etc//subuid", tmp + "/etc/subuid"},
		{"a dot component and a trailing slash", under, "/etc/./subuid/", tmp + "/etc/subuid"},
		{"two leading slashes under the system root", system, "//etc/subuid", "/etc/subuid"},

		// Dots inside a name are not traversal.
		{"a name that starts with two dots", under, "/etc/..hidden", tmp + "/etc/..hidden"},
		{"a name of three dots", under, "/etc/...", tmp + "/etc/..."},
		{"two dots inside a name", under, "/etc/a..b", tmp + "/etc/a..b"},
		{"a name that ends with two dots", under, "/etc/trailing..", tmp + "/etc/trailing.."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.root.Path(tt.hostPath)
			if err != nil {
				t.Fatalf("%v.Path(%q): %v", tt.root, tt.hostPath, err)
			}
			if got != tt.want {
				t.Errorf("%v.Path(%q) = %q, want %q", tt.root, tt.hostPath, got, tt.want)
			}
		})
	}
}

func TestPathRefuses(t *testing.T) {
	under := newRoot(t, t.TempDir())
	system := paths.SystemRoot()
	const relative, traversal = "must be absolute", `must not contain ".."`

	tests := []struct {
		root     paths.Root
		hostPath string
		wantErr  string
	}{
		{under, "", relative},
		{under, ".", relative},
		{under, "etc/passwd", relative},
		{under, "./etc/passwd", relative},
		{under, "~/.ssh", relative},
		{under, "../etc", relative},
		{system, "etc/passwd", relative},

		{under, "/..", traversal},
		{under, "/../etc/passwd", traversal},
		{under, "/etc/..", traversal},
		{under, "/etc/../../etc/passwd", traversal},
		{under, "/etc/sudoers.d/../../../etc/shadow", traversal},
		// Refused even though it stays inside the root.
		{under, "/etc/sudoers.d/../sudoers.d/ok", traversal},
		{under, "//../etc/passwd", traversal},
		{under, "/run/bunkhouse/secrets/../../../root/.ssh/authorized_keys", traversal},
		{system, "/run/bunkhouse/secrets/../../../etc/shadow", traversal},

		// A Root that was never set must not act as "/".
		{paths.Root{}, "/etc/passwd", "root is not set"},
	}
	for _, tt := range tests {
		t.Run(tt.hostPath, func(t *testing.T) {
			got, err := tt.root.Path(tt.hostPath)
			if err == nil {
				t.Fatalf("%v.Path(%q) = %q, want an error", tt.root, tt.hostPath, got)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("%v.Path(%q): error %q, want it to include %q", tt.root, tt.hostPath, err, tt.wantErr)
			}
			if got != "" {
				t.Errorf("%v.Path(%q) returned %q with its error, want no path", tt.root, tt.hostPath, got)
			}
		})
	}
}

func TestNewRoot(t *testing.T) {
	tests := []struct {
		prefix     string
		wantPrefix string // empty means NewRoot must refuse
	}{
		{"/srv/fake", "/srv/fake"},
		{"/", "/"},
		{"/srv/fake/", "/srv/fake"},
		{"/srv//fake/.", "/srv/fake"},
		{"some/dir", ""},
		{"./some/dir", ""},
		{".", ""},
		{"", ""},
	}
	for _, tt := range tests {
		t.Run(tt.prefix, func(t *testing.T) {
			root, err := paths.NewRoot(tt.prefix)
			if tt.wantPrefix == "" {
				if err == nil {
					t.Fatalf("NewRoot(%q) = %v, want an error", tt.prefix, root)
				}
				if !strings.Contains(err.Error(), "root prefix must be absolute") {
					t.Errorf("NewRoot(%q): error %q", tt.prefix, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("NewRoot(%q): %v", tt.prefix, err)
			}
			if got := root.Prefix(); got != tt.wantPrefix {
				t.Errorf("NewRoot(%q).Prefix() = %q, want %q", tt.prefix, got, tt.wantPrefix)
			}
		})
	}
}

func TestSystemRoot(t *testing.T) {
	if got := paths.SystemRoot().Prefix(); got != "/" {
		t.Errorf("SystemRoot().Prefix() = %q, want %q", got, "/")
	}
}

func TestString(t *testing.T) {
	if got, want := newRoot(t, "/srv/fake").String(), `Root("/srv/fake")`; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
}

// FuzzPath checks what Path promises for any input: a path is either refused,
// or it is absolute with no ".." component and the result is its components,
// in order, under the root. A plain `go test` runs the seeds below.
func FuzzPath(f *testing.F) {
	for _, seed := range []string{
		"", "/", ".", "..", "/..", "/...", "etc", "/etc/passwd", "//etc//subuid/", "/etc/./subuid",
		"/etc/../shadow", "/a/..b/c..", "/\x00/..", "/ /\t", "/é/\xff", "../../etc", "/a/b/../../..",
	} {
		f.Add(seed)
	}
	const prefix = "/srv/fake-root"
	root := newRoot(f, prefix)

	f.Fuzz(func(t *testing.T, hostPath string) {
		components := strings.Split(hostPath, "/")
		mustRefuse := !strings.HasPrefix(hostPath, "/") || slices.Contains(components, "..")

		got, err := root.Path(hostPath)
		if mustRefuse {
			if err == nil {
				t.Fatalf("Path(%q) = %q, want an error", hostPath, got)
			}
			return
		}
		if err != nil {
			t.Fatalf("Path(%q): %v", hostPath, err)
		}

		want := prefix
		for _, c := range components {
			if c != "" && c != "." {
				want += "/" + c
			}
		}
		if got != want {
			t.Fatalf("Path(%q) = %q, want %q", hostPath, got, want)
		}
		if rel, err := filepath.Rel(prefix, got); err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
			t.Fatalf("Path(%q) = %q, which is outside %q", hostPath, got, prefix)
		}
	})
}
