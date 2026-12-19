//go:build !linux

package setup

// heldIn cannot tell here what this process holds open.
func heldIn(string) ([]string, bool) { return nil, false }
