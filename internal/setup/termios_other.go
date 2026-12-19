//go:build !(linux || darwin || freebsd || netbsd || openbsd || windows)

package setup

import (
	"context"
	"errors"
	"io"
)

// terminalFD reports no terminal where Bunkhouse cannot read the terminal's
// settings.
func terminalFD(io.Reader) int { return -1 }

// readHidden cannot take the terminal's echo away here.
func readHidden(context.Context, io.Reader, io.Writer, string, int) ([]byte, error) {
	return nil, errors.New("there is no hidden prompt here: give the value with --from-file")
}
