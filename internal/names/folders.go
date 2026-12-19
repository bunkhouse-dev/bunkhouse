package names

import (
	"errors"
	"fmt"
	"strings"
)

// The limits on shared folders. C1, "machines/<tag>.yaml": "at most 16
// entries" and "a path of at most 128 characters".
const (
	MaxSharedFolders    = 16
	MaxSharedFolderPath = 128
)

// SharedFolderRoots are the directories a shared folder is made under. C1:
// "under /data, /srv, /scratch, /shared or /mnt, and never one of them
// itself".
var SharedFolderRoots = [...]string{"/data", "/srv", "/scratch", "/shared", "/mnt"}

// SharedFolder checks the path of a shared folder. C1: "an absolute path in
// normal form: / and then segments of 1 to 64 characters of A-Z, a-z, 0-9,
// '.', '_' and '-', none of them . or .., at most 128 characters in all,
// under /data, /srv, /scratch, /shared or /mnt, and never one of them
// itself."
func SharedFolder(path string) error {
	if err := folderPath(path); err != nil {
		return err
	}
	for _, root := range SharedFolderRoots {
		if strings.HasPrefix(path, root+"/") {
			return nil
		}
	}
	return errors.New("a shared folder is under /data, /srv, /scratch, /shared or /mnt, and is not one of them itself")
}

// NeedsMount checks the needs_mount of a shared folder at path. C1: "a path
// of the same form that is the folder or a directory above it".
func NeedsMount(mount, path string) error {
	if err := folderPath(mount); err != nil {
		return err
	}
	if mount != path && !strings.HasPrefix(path, mount+"/") {
		return errors.New("needs_mount is the folder or a directory above it")
	}
	return nil
}

// folderPath checks the form that both a shared folder's path and its
// needs_mount have.
func folderPath(path string) error {
	if len(path) > MaxSharedFolderPath {
		return fmt.Errorf("a folder path has at most %d characters", MaxSharedFolderPath)
	}
	rest, ok := strings.CutPrefix(path, "/")
	if !ok || rest == "" {
		return errors.New("a folder path is absolute, and is not / itself")
	}
	for seg := range strings.SplitSeq(rest, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("a folder path is in normal form, with no empty segment and no segment that is . or .. in it")
		}
		if len(seg) > 64 {
			return errors.New("a segment of a folder path has 1 to 64 characters")
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '.' || c == '_' || c == '-') {
				return errors.New("a folder path holds only letters, digits, '.', '_', '-' and the / between segments")
			}
		}
	}
	return nil
}
