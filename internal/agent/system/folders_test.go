package system_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"bunkhouse.io/internal/agent/system"
)

// The ACLs in the kernel's format, as setfacl writes them for
// "u::rwx,g::rwx,o::---" and "u::rwx,g::rwx,g:40112:r-x,m::rwx,o::---".
func TestFolderACL(t *testing.T) {
	for _, c := range []struct {
		read uint32
		want string
	}{
		{0, "02000000" + "01000700ffffffff" + "04000700ffffffff" + "20000000ffffffff"},
		{40112, "02000000" + "01000700ffffffff" + "04000700ffffffff" + "08000500b09c0000" + "10000700ffffffff" + "20000000ffffffff"},
	} {
		if got := hex.EncodeToString(system.FolderACL(c.read)); got != c.want {
			t.Errorf("%d: got %s, want %s", c.read, got, c.want)
		}
	}
}

func TestMountedAt(t *testing.T) {
	info := []byte("22 1 0:21 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n" +
		"40 22 0:35 / /data rw,relatime shared:20 - xfs /dev/sdb1 rw\n" +
		"41 22 0:36 / /mnt/my\\040nas rw - nfs4 nas:/export rw\n")
	for _, c := range []struct {
		path string
		want bool
	}{
		{"/", true}, {"/data", true}, {"/mnt/my nas", true},
		{"/data/ml", false}, {"/mnt", false}, {"/mnt/my\\040nas", false}, {"/dat", false},
	} {
		if got := system.MountedAt(info, c.path); got != c.want {
			t.Errorf("%q: got %v", c.path, got)
		}
	}
}

// An automount that waits at a path is not an NFS mount there; the NFS
// mount on top of it is.
func TestNFSAt(t *testing.T) {
	waiting := []byte("22 1 0:21 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n" +
		"50 22 0:40 / /shared/home rw,relatime shared:30 - autofs systemd-1 rw,fd=50,pgrp=1,timeout=600,direct\n")
	mounted := append(waiting, "51 50 0:41 / /shared/home rw,nosuid,nodev,relatime shared:31 - nfs4 files-01:/srv/home rw,soft\n"...)
	for _, c := range []struct {
		info []byte
		path string
		want bool
	}{
		{waiting, "/shared/home", false}, {mounted, "/shared/home", true}, {mounted, "/shared", false}, {mounted, "/", false},
	} {
		if got := system.NFSAt(c.info, c.path); got != c.want {
			t.Errorf("%q in\n%s: got %v", c.path, c.info, got)
		}
	}
}

// TestEnsureSharedFolder runs as root, as the agent does: the container
// test runs it so. It makes a folder, sets it again when it was changed,
// leaves what is inside alone, and makes nothing through a link, a missing
// parent or a mount point that is not there.
func TestEnsureSharedFolder(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root, to give the folder to root and a group")
	}
	h, _, dir := newHost(t, nil)
	data := filepath.Join(dir, "data")
	if err := os.Mkdir(data, 0o755); err != nil {
		t.Fatal(err)
	}
	f := system.SharedFolder{Path: "/data/ml", GID: 40107, ReadGID: 40112}
	res, err := h.EnsureSharedFolder(f)
	if errors.Is(err, unix.EOPNOTSUPP) {
		t.Skipf("the test's file system has no POSIX ACLs: %v", err)
	}
	if err != nil || res != system.FolderCreated {
		t.Fatalf("%v %v", res, err)
	}
	folder := filepath.Join(data, "ml")
	check := func(read uint32) {
		t.Helper()
		var st unix.Stat_t
		if err := unix.Stat(folder, &st); err != nil {
			t.Fatal(err)
		}
		if st.Uid != 0 || st.Gid != 40107 || st.Mode&0o7777 != system.FolderMode {
			t.Errorf("owner %d:%d, mode %o", st.Uid, st.Gid, st.Mode&0o7777)
		}
		buf := make([]byte, 256)
		n, err := unix.Getxattr(folder, "system.posix_acl_default", buf)
		if err != nil || !bytes.Equal(buf[:n], system.FolderACL(read)) {
			t.Errorf("default ACL %x, %v", buf[:max(n, 0)], err)
		}
		n, err = unix.Getxattr(folder, "system.posix_acl_access", buf)
		if read == 0 && !errors.Is(err, unix.ENODATA) || read != 0 && (err != nil || !bytes.Equal(buf[:n], system.FolderACL(read))) {
			t.Errorf("access ACL %x, %v", buf[:max(n, 0)], err)
		}
	}
	check(40112)
	if res, err := h.EnsureSharedFolder(f); err != nil || res != system.FolderUnchanged {
		t.Errorf("again: %v %v", res, err)
	}

	// Changed by hand, it is set again, and only the folder itself.
	inside := filepath.Join(folder, "notes")
	if err := os.WriteFile(inside, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(folder, 0o777); err != nil {
		t.Fatal(err)
	}
	f.ReadGID = 0
	if res, err := h.EnsureSharedFolder(f); err != nil || res != system.FolderFixed {
		t.Errorf("fixed: %v %v", res, err)
	}
	check(0)
	if info, err := os.Stat(inside); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the file inside: %v %v", info.Mode(), err)
	}

	// Nothing is made through a missing parent or a link, or under a mount
	// point that is not mounted.
	if err := os.Symlink(data, filepath.Join(dir, "srv")); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		f    system.SharedFolder
		want error
	}{
		{system.SharedFolder{Path: "/scratch/a", GID: 40107}, system.ErrNoParent},
		{system.SharedFolder{Path: "/data/x/y", GID: 40107}, system.ErrNoParent},
		{system.SharedFolder{Path: "/srv/a", GID: 40107}, system.ErrFolderLink},
		{system.SharedFolder{Path: "/data/ml/notes", GID: 40107}, system.ErrNotFolder},
		{system.SharedFolder{Path: "/data/b", GID: 40107, NeedsMount: "/data"}, system.ErrNotMounted},
	} {
		if _, err := h.EnsureSharedFolder(c.f); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.f.Path, err, c.want)
		}
	}
	for _, p := range []string{"scratch", "data/x", "data/b"} {
		if _, err := os.Lstat(filepath.Join(dir, p)); !os.IsNotExist(err) {
			t.Errorf("%s was made: %v", p, err)
		}
	}
}
