//go:build darwin || freebsd || netbsd || openbsd

package setup

import "golang.org/x/sys/unix"

const (
	ioctlGet = unix.TIOCGETA
	ioctlSet = unix.TIOCSETA
)
