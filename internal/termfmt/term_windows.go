//go:build windows

package termfmt

import (
	"io"
	"os"

	"golang.org/x/sys/windows"
)

func inspectWriter(w io.Writer) (tty bool, cols int, color bool) {
	f, ok := w.(*os.File)
	if !ok {
		return false, 0, false
	}
	h := windows.Handle(f.Fd())
	var info windows.ConsoleScreenBufferInfo
	if err := windows.GetConsoleScreenBufferInfo(h, &info); err != nil {
		return false, 0, false
	}
	cols = int(info.Window.Right - info.Window.Left + 1)
	if !colorEnvOK() {
		return true, cols, false
	}
	var mode uint32
	if err := windows.GetConsoleMode(h, &mode); err != nil {
		return true, cols, false
	}
	if mode&windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING == 0 {
		if err := windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING); err != nil {
			return true, cols, false
		}
	}
	return true, cols, true
}
