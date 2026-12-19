// Package paths maps host paths onto a root prefix.
//
// Every component that writes host files takes a Root. In production it is "/".
// In tests it is a temporary directory, so code that writes
// /etc/sudoers.d/... runs unprivileged.
//
// This package does not define which host paths Bunkhouse uses.
package paths

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

// Root is the directory that stands in for "/".
//
// Make one with SystemRoot or NewRoot. The zero Root is not usable: Path
// returns an error for it, so that a Root nobody set cannot quietly mean the
// real "/".
type Root struct {
	prefix string
}

// SystemRoot returns the real root, "/".
func SystemRoot() Root {
	return Root{prefix: "/"}
}

// NewRoot returns the Root at prefix, which must be an absolute path.
func NewRoot(prefix string) (Root, error) {
	if !filepath.IsAbs(prefix) {
		return Root{}, fmt.Errorf("root prefix must be absolute: %q", prefix)
	}
	return Root{prefix: filepath.Clean(prefix)}, nil
}

// Prefix returns the directory that stands in for "/".
func (r Root) Prefix() string {
	return r.prefix
}

// String names the prefix, for messages and test output.
func (r Root) String() string {
	return fmt.Sprintf("Root(%q)", r.prefix)
}

// Path returns where the absolute hostPath lives under this root.
//
// It returns an error if hostPath is relative or has a ".." component, so the
// result is always inside the root. A ".." is refused even where it would stay
// inside, because under the production root "/" that is the only check there
// is.
//
// Pass the whole host path in one call. Joining a name onto the result
// afterwards skips the check.
//
// The check is on the text of the path. Symlinks are not resolved, so a symlink
// under the root can still point outside it.
func (r Root) Path(hostPath string) (string, error) {
	if r.prefix == "" {
		return "", errors.New("root is not set: use paths.SystemRoot or paths.NewRoot")
	}
	if !strings.HasPrefix(hostPath, "/") {
		return "", fmt.Errorf("host path must be absolute: %q", hostPath)
	}
	parts := []string{r.prefix}
	for part := range strings.SplitSeq(hostPath, "/") {
		switch part {
		case "", ".":
			// A repeated or trailing slash, or a "." component. Neither moves.
		case "..":
			return "", fmt.Errorf("host path must not contain \"..\": %q", hostPath)
		default:
			parts = append(parts, part)
		}
	}
	return filepath.Join(parts...), nil
}
