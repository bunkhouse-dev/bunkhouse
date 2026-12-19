package system

import "time"

// SetEndPause sets how long EndSessions waits between its rounds, for the
// tests, and returns a function that puts it back.
func SetEndPause(d time.Duration) func() {
	old := endPause
	endPause = d
	return func() { endPause = old }
}

// FolderACL, MountedAt and NFSAt are folderACL, mountedAt and nfsAt, for
// the tests.
var (
	FolderACL = folderACL
	MountedAt = mountedAt
	NFSAt     = nfsAt
)

// SetLabelAttr sets the extended attribute that holds a file's label, for
// the tests, and returns a function that puts it back.
func SetLabelAttr(name string) func() {
	old := labelAttr
	labelAttr = name
	return func() { labelAttr = old }
}

// SetRelabelPause sets how long Relabel waits before it runs restorecon
// again, for the tests, and returns a function that puts it back.
func SetRelabelPause(d time.Duration) func() {
	old := relabelPause
	relabelPause = d
	return func() { relabelPause = old }
}
