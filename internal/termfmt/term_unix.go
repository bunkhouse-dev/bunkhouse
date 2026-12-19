//go:build linux || darwin || freebsd || netbsd || openbsd

package termfmt

import (
	"io"
	"os"

	"golang.org/x/sys/unix"
)

func inspectWriter(w io.Writer) (tty bool, cols int, color bool) {
	f, ok := w.(*os.File)
	if !ok {
		return false, 0, false
	}
	ws, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	if err != nil {
		return false, 0, false
	}
	return true, int(ws.Col), colorEnvOK()
}
