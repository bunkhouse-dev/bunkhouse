//go:build linux || darwin || freebsd || netbsd || openbsd

package setup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// terminalFD returns the file descriptor of r when it is a terminal, or
// -1.
func terminalFD(r io.Reader) int {
	f, ok := r.(*os.File)
	if !ok {
		return -1
	}
	fd := int(f.Fd())
	if _, err := unix.IoctlGetTermios(fd, ioctlGet); err != nil {
		return -1
	}
	return fd
}

// readHidden writes prompt to out and reads one line from the terminal in,
// which does not show what is typed. It takes the terminal's echo and its
// own line editing away while it reads, edits the line itself (erase, kill,
// end of input, and interrupt as the terminal's settings name them),
// refuses a line left with a control character in it, such as an arrow
// key's escape sequence, and
// puts the settings back when it returns, also on an interrupt, a cancelled
// ctx or an error; then it writes a newline to out. It keeps at most limit+1
// bytes of the line, so that the caller can refuse a longer one. The line
// is never written anywhere.
func readHidden(ctx context.Context, in io.Reader, out io.Writer, prompt string, limit int) (line []byte, err error) {
	fd := terminalFD(in)
	if fd < 0 {
		return nil, errors.New("standard input is not a terminal")
	}
	old, err := unix.IoctlGetTermios(fd, ioctlGet)
	if err != nil {
		return nil, err
	}
	raw := *old
	// ICANON off: the line is read a byte at a time, with no limit on its
	// length (a canonical line holds 1,024 bytes on macOS). ISIG off: an
	// interrupt is a byte here, so the settings are put back before the
	// command stops.
	raw.Lflag &^= unix.ECHO | unix.ECHOE | unix.ECHOK | unix.ECHONL | unix.ICANON | unix.ISIG
	raw.Cc[unix.VMIN], raw.Cc[unix.VTIME] = 1, 0
	if err := unix.IoctlSetTermios(fd, ioctlSet, &raw); err != nil {
		return nil, err
	}
	defer func() {
		restoreErr := unix.IoctlSetTermios(fd, ioctlSet, old)
		fmt.Fprint(out, "\n")
		if restoreErr != nil && err == nil {
			clear(line)
			line, err = nil, fmt.Errorf("the terminal's settings could not be put back (stty sane does): %v", restoreErr)
		}
	}()
	fmt.Fprint(out, prompt)

	// The bytes are read one at a time, and only while one is wanted, so
	// that what is typed after the line is left for the next question.
	type got struct {
		b   byte
		err error
	}
	want := make(chan struct{})
	next := make(chan got, 1)
	defer close(want)
	go func() {
		var buf [1]byte
		for range want {
			n, err := in.Read(buf[:])
			if n == 1 {
				next <- got{b: buf[0]}
				continue
			}
			if err == nil {
				err = io.EOF
			}
			next <- got{err: err}
		}
		clear(buf[:])
	}()

	cc := func(i int, def byte) byte {
		if c := old.Cc[i]; c != 0 {
			return c
		}
		return def
	}
	erase, kill, eof := cc(unix.VERASE, 0x7f), cc(unix.VKILL, 0x15), cc(unix.VEOF, 0x04)
	intr, quit := cc(unix.VINTR, 0x03), cc(unix.VQUIT, 0x1c)
	line = make([]byte, 0, 256)
	defer func() {
		if err != nil {
			clear(line[:cap(line)])
			line = nil
		}
	}()
	for {
		if ctx.Err() != nil {
			return line, errHiddenInterrupted
		}
		want <- struct{}{}
		var g got
		select {
		case <-ctx.Done():
			return line, errHiddenInterrupted
		case g = <-next:
		}
		if g.err != nil {
			return line, fmt.Errorf("the input ended before the line did: %v", g.err)
		}
		switch c := g.b; {
		case c == '\n' || c == '\r':
			if hasControl(line) {
				return line, errHiddenControl
			}
			return line, nil
		case c == intr || c == quit:
			return line, errHiddenInterrupted
		case c == eof:
			if len(line) == 0 {
				return line, errors.New("the input ended before the line did")
			}
		case c == erase || c == 0x7f || c == 0x08:
			_, n := utf8.DecodeLastRune(line)
			clear(line[len(line)-n:])
			line = line[:len(line)-n]
		case c == kill:
			clear(line)
			line = line[:0]
		case len(line) <= limit:
			line = appendWiped(line, c)
		}
	}
}

// errHiddenInterrupted is an interrupt at the hidden prompt.
var errHiddenInterrupted = errors.New("interrupted: nothing was written")

// errHiddenControl is a typed line with a control character in it, which
// an arrow key, Ctrl-Z or another key the prompt does not edit with leaves.
var errHiddenControl = errors.New("the value has a control character (an arrow key?), so nothing was written: type it again, or give it with --from-file")

// hasControl reports whether line has a control character: a byte below
// 0x20, or 0x7f.
func hasControl(line []byte) bool {
	for _, b := range line {
		if b < 0x20 || b == 0x7f {
			return true
		}
	}
	return false
}

// appendWiped appends c to line, and overwrites the old array with zeros
// when it moves to a bigger one.
func appendWiped(line []byte, c byte) []byte {
	if len(line) < cap(line) {
		return append(line, c)
	}
	grown := make([]byte, len(line), 2*cap(line)+1)
	copy(grown, line)
	clear(line[:cap(line)])
	return append(grown, c)
}
