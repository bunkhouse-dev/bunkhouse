// Package source is where a state of the policy directory is read from. C1,
// "Conventions": a state of the policy directory "is all of its files as they
// are at one moment". Where those files live is the team's choice, so the
// loader reads them through the Source interface, and each place a state can
// come from is a backend in its own package below this one: dirsource for a
// plain directory and memsource for a tree held in memory. A Git commit or
// the hosted service can stand in the same way.
//
// The interface is the two operations a walk of the tree needs, and no more.
// It never follows a symlink: a listing says what each entry is, and the
// loader decides what is allowed. That is how C1's "The tree" is kept: "A
// symlink is an error wherever it sits in the named files or under people/,
// machines/, secrets/, approvals/ and dotfiles/. So is a path that resolves
// outside the policy root."
package source

import "errors"

// Kind says what an entry of a directory is.
type Kind int

// The kinds of entry. The zero Kind is none of them.
const (
	// File is a regular file.
	File Kind = iota + 1
	// Dir is a directory.
	Dir
	// Symlink is a symbolic link, whatever it points at.
	Symlink
	// Other is anything else: a device, a socket, a named pipe, or a Git
	// submodule.
	Other
)

// String names the kind for a message.
func (k Kind) String() string {
	switch k {
	case File:
		return "a regular file"
	case Dir:
		return "a directory"
	case Symlink:
		return "a symlink"
	case Other:
		return "a special file"
	}
	return "an entry of unknown kind"
}

// An Entry is one name in a directory.
type Entry struct {
	// Name is the entry's name, with no "/". A backend passes on whatever
	// name it holds; the loader refuses one that is not a plain name.
	Name string

	// Kind says what the entry is, without following a symlink.
	Kind Kind

	// Executable says that a regular file is executable. C1 gives a file
	// under dotfiles/ and people/admin-dotfiles/ mode 0755 when it is.
	Executable bool

	// ModeUnknown says that the backend cannot tell whether a regular file
	// is executable, and Executable means nothing: on Windows, which has
	// no executable bit, a file that Git does not track.
	ModeUnknown bool
}

// A Source is one state of the policy directory.
//
// Paths are relative to the policy root, with "/" between segments and "."
// for the root itself. The loader asks only for directories and files that an
// earlier listing showed as a Dir or a File, so a backend need not resolve
// anything else.
type Source interface {
	// ReadDir lists the directory, sorted by name.
	ReadDir(dir string) ([]Entry, error)

	// ReadFile returns the content of a regular file. If the file holds more
	// than max bytes it returns an error that wraps ErrTooLarge, and if the
	// path is not a regular file one that wraps ErrNotRegular, so that a
	// state cannot make the loader hold more than it asked for.
	ReadFile(name string, max int64) ([]byte, error)
}

// The errors a backend wraps.
var (
	ErrTooLarge   = errors.New("the file is larger than the reader accepts")
	ErrNotRegular = errors.New("not a regular file")
)
