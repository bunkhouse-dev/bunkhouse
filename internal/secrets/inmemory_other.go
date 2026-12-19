//go:build !linux

package secrets

// inMemory reports whether dir keeps its files in memory. Off Linux it is
// not known, so no directory is taken: a value is given with --from-file,
// on standard input, or typed at a prompt that does not show it.
func inMemory(string) bool { return false }
