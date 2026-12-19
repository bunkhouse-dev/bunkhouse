//go:build !(linux || darwin || freebsd || netbsd || openbsd || windows)

package termfmt

import "io"

func inspectWriter(io.Writer) (bool, int, bool) { return false, 0, false }
