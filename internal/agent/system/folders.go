package system

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// SharedFolder is one shared folder as the host keeps it: C3, "Shared
// folders".
type SharedFolder struct {
	// Path is the folder, an absolute path in normal form.
	Path string

	// GID is the group that owns the folder and may write in it.
	GID uint32

	// ReadGID, when not 0, is a group that may read the folder and not
	// write it.
	ReadGID uint32

	// NeedsMount, when set, must be a mount point before anything is
	// made or changed.
	NeedsMount string
}

// FolderResult says what EnsureSharedFolder did.
type FolderResult int

const (
	FolderUnchanged FolderResult = iota // it was as it should be
	FolderCreated                       // it was missing, and was made
	FolderFixed                         // its owner, mode or ACL was set again
)

// The reasons EnsureSharedFolder leaves a folder alone. Each is a state of
// the host to report, not a failure of the agent.
var (
	ErrNotMounted = errors.New("is not a mount point, so nothing is made under it")
	ErrNoParent   = errors.New("is missing, and only the folder itself is ever made")
	ErrFolderLink = errors.New("is a symbolic link, which is never followed")
	ErrNotFolder  = errors.New("is not a directory")
)

// FolderMode is the mode of every shared folder: setgid, and read, write and
// search for root and the group.
const FolderMode = 0o2770

// The POSIX ACL extended attributes, which the kernel reads and writes in
// the format of posix_acl_xattr.h: a version, then entries of a tag, a
// permission and an ID. They are written directly, with no ACL library.
const (
	aclAccessXattr  = "system.posix_acl_access"
	aclDefaultXattr = "system.posix_acl_default"

	aclVersion  = 2
	aclUserObj  = 0x01
	aclGroupObj = 0x04
	aclGroup    = 0x08
	aclMask     = 0x10
	aclOther    = 0x20
	aclNoID     = 0xffffffff
)

// folderACL returns the ACL of a shared folder in the kernel's format:
// rwx for the owner and the owning group, r-x for readGID when it is not 0,
// and nothing for anyone else. With a named group the ACL has a mask of rwx.
// As the default ACL of the folder it makes what is created inside writable
// by the group whatever the umask: a file's group class is taken from the
// mode the program asks for and the mask, not from the umask.
func folderACL(readGID uint32) []byte {
	le := binary.LittleEndian
	b := le.AppendUint32(nil, aclVersion)
	entry := func(tag, perm uint16, id uint32) {
		b = le.AppendUint32(le.AppendUint16(le.AppendUint16(b, tag), perm), id)
	}
	entry(aclUserObj, 7, aclNoID)
	entry(aclGroupObj, 7, aclNoID)
	if readGID != 0 {
		entry(aclGroup, 5, readGID)
		entry(aclMask, 7, aclNoID)
	}
	entry(aclOther, 0, aclNoID)
	return b
}

// EnsureSharedFolder makes f's folder as C3 says, or leaves it alone and
// says why. Every directory on the way is opened one name at a time without
// following a link, and a link anywhere on the path leaves the folder alone.
// Only the folder's last name is ever made; the folder is never made
// through a missing parent, and nothing inside it is touched. Owner, mode
// and ACLs are set on the folder itself, and only when they differ.
func (h Host) EnsureSharedFolder(f SharedFolder) (FolderResult, error) {
	if f.NeedsMount != "" {
		mounted, err := h.isMountPoint(f.NeedsMount)
		if err != nil {
			return FolderUnchanged, err
		}
		if !mounted {
			return FolderUnchanged, fmt.Errorf("%s %w", f.NeedsMount, ErrNotMounted)
		}
	}
	root, err := h.path("/")
	if err != nil {
		return FolderUnchanged, err
	}
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return FolderUnchanged, &os.PathError{Op: "open", Path: root, Err: err}
	}
	result := FolderUnchanged
	segs := strings.Split(strings.TrimPrefix(path.Clean(f.Path), "/"), "/")
	for i, seg := range segs {
		at := "/" + strings.Join(segs[:i+1], "/")
		next, err := unix.Openat(fd, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.ENOENT) && i == len(segs)-1 {
			// Made with no access for anyone, then given its owner,
			// mode and ACLs below.
			if err = unix.Mkdirat(fd, seg, 0); err == nil || errors.Is(err, unix.EEXIST) {
				result = FolderCreated
				next, err = unix.Openat(fd, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			}
		}
		if errors.Is(err, unix.ENOTDIR) {
			// O_NOFOLLOW with O_DIRECTORY gives ENOTDIR for a link too.
			var st unix.Stat_t
			if unix.Fstatat(fd, seg, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
				err = unix.ELOOP
			}
		}
		unix.Close(fd)
		switch {
		case err == nil:
		case errors.Is(err, unix.ENOENT):
			return FolderUnchanged, fmt.Errorf("%s %w", at, ErrNoParent)
		case errors.Is(err, unix.ELOOP):
			return FolderUnchanged, fmt.Errorf("%s %w", at, ErrFolderLink)
		case errors.Is(err, unix.ENOTDIR):
			return FolderUnchanged, fmt.Errorf("%s %w", at, ErrNotFolder)
		default:
			return FolderUnchanged, &os.PathError{Op: "open", Path: at, Err: err}
		}
		fd = next
	}
	defer unix.Close(fd)
	if result == FolderCreated {
		if err := h.Relabel(f.Path, false); err != nil {
			return result, err
		}
	}

	ok, err := folderIsSet(fd, f)
	if err != nil || ok {
		return result, err
	}
	if err := setFolder(fd, f); err != nil {
		return result, fmt.Errorf("%s: %w", f.Path, err)
	}
	if result == FolderUnchanged {
		result = FolderFixed
	}
	return result, nil
}

// folderIsSet reports whether the open folder has the owner, mode and ACLs
// that f gives it.
func folderIsSet(fd int, f SharedFolder) (bool, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return false, err
	}
	if st.Uid != 0 || st.Gid != f.GID || st.Mode&0o7777 != FolderMode {
		return false, nil
	}
	access, err := getXattr(fd, aclAccessXattr)
	if err != nil {
		return false, err
	}
	if f.ReadGID == 0 && access != nil || f.ReadGID != 0 && !bytes.Equal(access, folderACL(f.ReadGID)) {
		return false, nil
	}
	def, err := getXattr(fd, aclDefaultXattr)
	if err != nil {
		return false, err
	}
	return bytes.Equal(def, folderACL(f.ReadGID)), nil
}

// setFolder gives the open folder its owner, ACLs and mode, in that order:
// the mode comes last, so that the setgid bit is set after everything that
// may clear it.
func setFolder(fd int, f SharedFolder) error {
	if err := unix.Fchown(fd, 0, int(f.GID)); err != nil {
		return fmt.Errorf("chown: %w", err)
	}
	if f.ReadGID == 0 {
		if err := unix.Fremovexattr(fd, aclAccessXattr); err != nil && !errors.Is(err, unix.ENODATA) {
			return fmt.Errorf("remove the access ACL: %w", err)
		}
	} else if err := unix.Fsetxattr(fd, aclAccessXattr, folderACL(f.ReadGID), 0); err != nil {
		return fmt.Errorf("set the access ACL: %w", err)
	}
	if err := unix.Fsetxattr(fd, aclDefaultXattr, folderACL(f.ReadGID), 0); err != nil {
		return fmt.Errorf("set the default ACL: %w", err)
	}
	if err := unix.Fchmod(fd, FolderMode); err != nil {
		return fmt.Errorf("chmod: %w", err)
	}
	return nil
}

// getXattr returns the extended attribute name of the open file, or nil
// when it has none.
func getXattr(fd int, name string) ([]byte, error) {
	buf := make([]byte, 256)
	for {
		n, err := unix.Fgetxattr(fd, name, buf)
		switch {
		case errors.Is(err, unix.ENODATA):
			return nil, nil
		case errors.Is(err, unix.ERANGE) && len(buf) < 1<<16:
			buf = make([]byte, 4*len(buf))
			continue
		case err != nil:
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		return buf[:n], nil
	}
}

// MountInfo is the file that lists the mounts the agent sees.
const MountInfo = "/proc/self/mountinfo"

// isMountPoint reports whether p, a path on the host, is a mount point.
func (h Host) isMountPoint(p string) (bool, error) {
	real, err := h.path(p)
	if err != nil {
		return false, err
	}
	b, err := os.ReadFile(MountInfo)
	if err != nil {
		return false, err
	}
	return mountedAt(b, real), nil
}

// mountedAt reports whether the mountinfo text b lists a mount at p. The
// mount point is the fifth field, with space, tab, newline and backslash
// written as octal escapes.
func mountedAt(b []byte, p string) bool {
	for line := range strings.SplitSeq(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 5 && unescapeMount(fields[4]) == p {
			return true
		}
	}
	return false
}

// NFSMounted reads MountInfo.
func (h Host) NFSMounted(p string) (bool, error) {
	real, err := h.path(p)
	if err != nil {
		return false, err
	}
	b, err := os.ReadFile(MountInfo)
	if err != nil {
		return false, err
	}
	return nfsAt(b, real), nil
}

// nfsAt reports whether the mountinfo text b lists an NFS mount at p: one
// whose type, the field after the lone "-", is nfs or nfs4.
func nfsAt(b []byte, p string) bool {
	for line := range strings.SplitSeq(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || unescapeMount(fields[4]) != p {
			continue
		}
		if i := slices.Index(fields[5:], "-"); i >= 0 && 5+i+1 < len(fields) {
			if t := fields[5+i+1]; t == "nfs" || t == "nfs4" {
				return true
			}
		}
	}
	return false
}

func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
