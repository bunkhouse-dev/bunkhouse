// Package nofollow reads and writes files below a directory without
// following a symbolic link on the way, and without leaving the directory's
// file system. The agent uses it as root to write into a home that its
// account controls, and the session hook uses it as the account to write
// managed dotfiles: in both, a link or a mount point that the account put
// at a managed path is left alone and reported, never written through.
//
// Every path below a Dir is walked one name at a time from an open
// directory, so a link swapped in between two steps is found, not followed.
package nofollow

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	"golang.org/x/sys/unix"
)

// The ways a path is refused. Each error the package returns for one of
// these wraps it.
var (
	ErrLink     = errors.New("is a symbolic link")
	ErrNotDir   = errors.New("is not a directory")
	ErrNotFile  = errors.New("is not a regular file")
	ErrMount    = errors.New("is on another file system (a mount point)")
	ErrTooLarge = errors.New("is too large")
)

// Owner is who owns what Walk and Write make. With Chown unset the files
// keep the owner of the process that makes them, as for the session hook.
type Owner struct {
	UID, GID int
	Chown    bool
}

// Dir is an open directory.
type Dir struct {
	fd   int
	dev  uint64 // st_dev, whose Go type differs between systems
	name string // for messages
}

// Open opens the directory at path, following links as the system does:
// the caller trusts every part of it. Use Walk below it.
func Open(p string) (*Dir, error) {
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: p, Err: err}
	}
	return newDir(fd, p)
}

func newDir(fd int, name string) (*Dir, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, &fs.PathError{Op: "stat", Path: name, Err: err}
	}
	return &Dir{fd: fd, dev: uint64(st.Dev), name: name}, nil
}

// Close closes d.
func (d *Dir) Close() error { return unix.Close(d.fd) }

// Name is the path d was opened by, for messages.
func (d *Dir) Name() string { return d.name }

// checkRel refuses a path that is not clean and relative.
func checkRel(rel string) error {
	if rel == "" || path.IsAbs(rel) || path.Clean(rel) != rel || rel == ".." || strings.HasPrefix(rel, "../") || strings.ContainsRune(rel, 0) {
		return fmt.Errorf("nofollow: %q is not a clean relative path", rel)
	}
	return nil
}

// Walk opens the directory rel below d, one name at a time, following no
// link. With crossDevice unset it refuses a directory on another file
// system than d. With mode not 0 it makes each missing directory with mode,
// owned by own. rel "." is d itself, opened again.
func (d *Dir) Walk(rel string, crossDevice bool, mode fs.FileMode, own Owner) (*Dir, error) {
	if rel != "." {
		if err := checkRel(rel); err != nil {
			return nil, err
		}
	}
	fd, err := unix.Openat(d.fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: d.name, Err: err}
	}
	cur := &Dir{fd: fd, dev: d.dev, name: d.name}
	if rel == "." {
		return cur, nil
	}
	for _, part := range strings.Split(rel, "/") {
		next, err := cur.step(part, crossDevice, mode, own)
		cur.Close()
		if err != nil {
			return nil, err
		}
		cur = next
	}
	return cur, nil
}

// step opens the directory name in d.
func (d *Dir) step(name string, crossDevice bool, mode fs.FileMode, own Owner) (*Dir, error) {
	p := path.Join(d.name, name)
	fd, err := unix.Openat(d.fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) && mode != 0 {
		if err := unix.Mkdirat(d.fd, name, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
			return nil, &fs.PathError{Op: "mkdir", Path: p, Err: err}
		}
		fd, err = unix.Openat(d.fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err == nil {
			if err = setOwner(fd, mode, own); err != nil {
				unix.Close(fd)
				return nil, &fs.PathError{Op: "chown", Path: p, Err: err}
			}
		}
	}
	if err != nil {
		return nil, d.refusal(name, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, &fs.PathError{Op: "stat", Path: p, Err: err}
	}
	if !crossDevice && uint64(st.Dev) != d.dev {
		unix.Close(fd)
		return nil, fmt.Errorf("%s %w", p, ErrMount)
	}
	return &Dir{fd: fd, dev: uint64(st.Dev), name: p}, nil
}

// refusal turns the error of opening name in d into one that says why.
func (d *Dir) refusal(name string, err error) error {
	p := path.Join(d.name, name)
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
		var st unix.Stat_t
		if unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil {
			if st.Mode&unix.S_IFMT == unix.S_IFLNK {
				return fmt.Errorf("%s %w", p, ErrLink)
			}
			return fmt.Errorf("%s %w", p, ErrNotDir)
		}
	}
	return &fs.PathError{Op: "open", Path: p, Err: err}
}

// setOwner gives an open file or directory its mode and owner.
func setOwner(fd int, mode fs.FileMode, own Owner) error {
	if own.Chown {
		if err := unix.Fchown(fd, own.UID, own.GID); err != nil {
			return err
		}
	}
	return unix.Fchmod(fd, uint32(mode.Perm()))
}

// Lstat describes name in d without following a link. A missing name is an
// error that wraps fs.ErrNotExist.
func (d *Dir) Lstat(name string) (unix.Stat_t, error) {
	var st unix.Stat_t
	if err := checkName(name); err != nil {
		return st, err
	}
	if err := unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return st, &fs.PathError{Op: "lstat", Path: path.Join(d.name, name), Err: err}
	}
	return st, nil
}

// checkName refuses a name that is not one path element.
func checkName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return fmt.Errorf("nofollow: %q is not a file name", name)
	}
	return nil
}

// target checks that name in d is a regular file on d's file system, or
// missing. It reports whether it is there.
func (d *Dir) target(name string) (bool, error) {
	st, err := d.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	p := path.Join(d.name, name)
	switch {
	case st.Mode&unix.S_IFMT == unix.S_IFLNK:
		return true, fmt.Errorf("%s %w", p, ErrLink)
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		return true, fmt.Errorf("%s %w", p, ErrNotFile)
	case uint64(st.Dev) != d.dev:
		return true, fmt.Errorf("%s %w", p, ErrMount)
	}
	return true, nil
}

// Write makes content the file name in d with mode, owned by own: a new
// file with a name that starts with ".bunkhouse-new-", flushed and renamed
// over name, and d flushed. It refuses when name is a link, not a regular
// file, or a mount point.
func (d *Dir) Write(name string, content []byte, mode fs.FileMode, own Owner) error {
	if err := checkName(name); err != nil {
		return err
	}
	if _, err := d.target(name); err != nil {
		return err
	}
	var tmp string
	var fd int
	for range 10 {
		var b [8]byte
		rand.Read(b[:])
		tmp = ".bunkhouse-new-" + hex.EncodeToString(b[:])
		var err error
		fd, err = unix.Openat(d.fd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EEXIST) {
			return &fs.PathError{Op: "create", Path: path.Join(d.name, tmp), Err: err}
		}
		fd = -1
	}
	if fd < 0 {
		return fmt.Errorf("nofollow: no free name for a new file in %s", d.name)
	}
	f := os.NewFile(uintptr(fd), path.Join(d.name, tmp))
	err := func() error {
		if _, err := f.Write(content); err != nil {
			return err
		}
		if err := setOwner(fd, mode, own); err != nil {
			return &fs.PathError{Op: "chown", Path: f.Name(), Err: err}
		}
		return f.Sync()
	}()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		// The target is checked again just before the rename. A rename
		// replaces a link rather than follows it, so one put there after
		// this check is replaced, never written through.
		if _, err = d.target(name); err == nil {
			err = unix.Renameat(d.fd, tmp, d.fd, name)
			if err != nil {
				err = &fs.PathError{Op: "rename", Path: path.Join(d.name, name), Err: err}
			}
		}
	}
	if err != nil {
		unix.Unlinkat(d.fd, tmp, 0)
		return err
	}
	return unix.Fsync(d.fd)
}

// Read returns the content of the regular file name in d, opened without
// following a link, and fails for one larger than max bytes. A missing
// file is an error that wraps fs.ErrNotExist.
func (d *Dir) Read(name string, max int64) ([]byte, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	p := path.Join(d.name, name)
	fd, err := unix.Openat(d.fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ELOOP) {
		return nil, fmt.Errorf("%s %w", p, ErrLink)
	}
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: p, Err: err}
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s %w", p, ErrNotFile)
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s %w: more than %d bytes", p, ErrTooLarge, max)
	}
	return b, nil
}

// Remove removes the file or link name from d and flushes d. A name that
// is not there is not an error; a directory is.
func (d *Dir) Remove(name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	err := unix.Unlinkat(d.fd, name, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return &fs.PathError{Op: "remove", Path: path.Join(d.name, name), Err: err}
	}
	return unix.Fsync(d.fd)
}

// Symlink makes name in d a symbolic link to target. Something already at
// name is an error that wraps fs.ErrExist.
func (d *Dir) Symlink(target, name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := unix.Symlinkat(target, d.fd, name); err != nil {
		return &fs.PathError{Op: "symlink", Path: path.Join(d.name, name), Err: err}
	}
	return nil
}

// Readlink returns the target of the link name in d.
func (d *Dir) Readlink(name string) (string, error) {
	if err := checkName(name); err != nil {
		return "", err
	}
	buf := make([]byte, 4096)
	n, err := unix.Readlinkat(d.fd, name, buf)
	if err != nil {
		return "", &fs.PathError{Op: "readlink", Path: path.Join(d.name, name), Err: err}
	}
	return string(buf[:n]), nil
}

// Names returns the names in d, unsorted.
func (d *Dir) Names() ([]string, error) {
	fd, err := unix.Openat(d.fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: d.name, Err: err}
	}
	f := os.NewFile(uintptr(fd), d.name)
	defer f.Close()
	return f.Readdirnames(-1)
}

// Split splits a clean relative path into its directory, "." when it has
// none, and its last name.
func Split(rel string) (dir, name string) {
	dir, name = path.Split(rel)
	if dir == "" {
		return ".", name
	}
	return strings.TrimSuffix(dir, "/"), name
}
