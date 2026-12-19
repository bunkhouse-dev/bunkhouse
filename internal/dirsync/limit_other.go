//go:build !unix

package dirsync

import "errors"

func limitAndExec(uint64, []string) error {
	return errors.New("usernames.go runs under a memory limit, which needs Linux or macOS: the sync job runs in CI, on Linux")
}
