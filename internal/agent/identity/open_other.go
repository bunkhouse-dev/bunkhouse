//go:build !unix

package identity

import (
	"fmt"
	"os"
)

// openOwned refuses: a host's identity is kept by the agent on an enrolled
// host, which runs Linux. The package builds elsewhere for the tests of
// the bunkhouse command, which make identities in memory.
func openOwned(path string, _ uint32) (*os.File, error) {
	return nil, fmt.Errorf("%s: a host's identity is read on an enrolled host, and this is not one", path)
}
