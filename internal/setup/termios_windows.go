package setup

import (
	"context"
	"errors"
	"io"
	"os"

	"golang.org/x/sys/windows"
)

// terminalFD returns the handle of r, as an int, when it is a console, or
// -1. A pipe or a file has no console mode.
func terminalFD(r io.Reader) int {
	f, ok := r.(*os.File)
	if !ok {
		return -1
	}
	var mode uint32
	if err := windows.GetConsoleMode(windows.Handle(f.Fd()), &mode); err != nil {
		return -1
	}
	return int(f.Fd())
}

// readHidden is not used on Windows, whose value is typed in the editor on
// a private file on disk (secrets.HasPrivateDir).
func readHidden(context.Context, io.Reader, io.Writer, string, int) ([]byte, error) {
	return nil, errors.New("there is no hidden prompt on Windows: give the value with --from-file")
}
