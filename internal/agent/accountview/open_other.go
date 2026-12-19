//go:build !unix

package accountview

import (
	"fmt"
	"os"
)

// openOwned refuses: views are written by the agent on an enrolled host,
// which runs Linux, and are read there.
func openOwned(path string, _ uint32) (*os.File, error) {
	return nil, fmt.Errorf("%s: an account's view is read on an enrolled host, and this is not one", path)
}
