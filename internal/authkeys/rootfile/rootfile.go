// Package rootfile reads and replaces the files of C4, "Rules for both kinds
// of file": the table and the keys files, which only root writes.
//
// Read is what every reader does before it trusts a byte. Replace and Remove
// are what the agent does to change one.
package rootfile

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// RootUID is the owner a production reader requires: C4, "Owned by root,
// written by nobody else". Tests that run without root pass their own UID
// instead; no program takes the owner from its command line, its
// environment or a file.
const RootUID = 0

// Mode is the mode of every file the agent writes, and of the two
// directories: C4, "each file is owned by root with mode 0644".
const Mode = 0o644

// The ways Read refuses a file. Each wraps nothing and says, in a few words,
// which rule of C4 the file broke.
var (
	ErrMissing    = errors.New("missing")
	ErrSymlink    = errors.New("a symbolic link")
	ErrNotRegular = errors.New("not a regular file")
	ErrOwner      = errors.New("not owned by root")
	ErrWritable   = errors.New("writable by its group or others")
	ErrTooLarge   = errors.New("larger than its limit")
	ErrChanged    = errors.New("changed size while being read")
)

// Read returns the whole content of the file at path, if the file passes
// C4's rules for both kinds of file:
//
//   - "It opens the file without following a symbolic link in the last part
//     of the path": O_NOFOLLOW. O_NONBLOCK as well, so that a FIFO put there
//     cannot hold the reader up before it is refused as not a regular file.
//   - "It then requires a regular file that is owned by UID 0, is not
//     writable by its group or by others, and is no larger than the limit":
//     checked with fstat on the descriptor it opened, never on the path.
//     owner is RootUID except in tests.
//   - "It checks the size before it reads the content."
//
// A file that grows or shrinks while it is read is refused too; the agent
// replaces files whole and never writes into one in place.
func Read(path string, limit int64, owner uint32) ([]byte, error) {
	fd, err := open(path)
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)

	var st syscall.Stat_t
	if err := fstat(fd, &st); err != nil {
		return nil, errors.New("cannot be examined")
	}
	switch {
	case st.Mode&syscall.S_IFMT != syscall.S_IFREG:
		return nil, ErrNotRegular
	case st.Uid != owner:
		return nil, ErrOwner
	case st.Mode&0o022 != 0:
		return nil, ErrWritable
	case st.Size < 0 || st.Size > limit:
		return nil, ErrTooLarge
	}

	// One byte more than fstat gave, so that a file that has grown since is
	// seen to have grown.
	buf := make([]byte, st.Size+1)
	n := 0
	for n < len(buf) {
		m, err := syscall.Read(fd, buf[n:])
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return nil, errors.New("cannot be read")
		}
		if m == 0 {
			break
		}
		n += m
	}
	if int64(n) != st.Size {
		return nil, ErrChanged
	}
	return buf[:n], nil
}

func open(path string) (int, error) {
	for {
		fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_NOCTTY, 0)
		switch err {
		case nil:
			return fd, nil
		case syscall.EINTR:
			continue
		case syscall.ENOENT:
			return -1, ErrMissing
		case syscall.ELOOP:
			// O_NOFOLLOW on a symbolic link in the last part of the path.
			return -1, ErrSymlink
		}
		return -1, errors.New("cannot be opened")
	}
}

func fstat(fd int, st *syscall.Stat_t) error {
	for {
		err := syscall.Fstat(fd, st)
		if err != syscall.EINTR {
			return err
		}
	}
}

// Replace makes content the file name in dir, as C4, "A file is replaced
// whole" says: "The agent writes the new content to a file in the same
// directory whose name starts with a dot, flushes it to disk, renames it
// over the old file and flushes the directory." A reader sees the old file
// or the new one and never a mixture.
//
// The new file has mode 0644 whatever the umask, and is owned by whoever
// runs this, which in production is root. name is one path element that
// does not start with a dot, because a name that starts with one is where a
// file is still being written.
func Replace(dir, name string, content []byte) (err error) {
	if !plainName(name) {
		return errors.New("rootfile: not a plain file name: " + quote(name))
	}
	tmp, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if _, err = tmp.Write(content); err != nil {
		return err
	}
	if err = tmp.Chmod(Mode); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), dir+"/"+name); err != nil {
		return err
	}
	return syncDir(dir)
}

// Remove takes the file name in dir away and flushes the directory, so that
// the removal lasts through a crash. C4, "The order of writes": a keys file
// is removed before the table that takes the login away is written. A file
// that is already gone is not an error.
func Remove(dir, name string) error {
	if !plainName(name) {
		return errors.New("rootfile: not a plain file name: " + quote(name))
	}
	if err := os.Remove(dir + "/" + name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	return err
}

// plainName reports whether name is one path element that does not start
// with a dot.
func plainName(name string) bool {
	return name != "" && name[0] != '.' && !strings.ContainsAny(name, "/\x00")
}

// quote returns s quoted and cut short, for an error message.
func quote(s string) string {
	const most = 64
	if len(s) > most {
		return strconv.QuoteToASCII(s[:most]) + "..."
	}
	return strconv.QuoteToASCII(s)
}
