// Package filesource is the bundle source that reads a local file: for a
// host whose bundle is put in place by something else, such as a
// configuration management run or a shared file system.
package filesource

import (
	"context"
	"fmt"
	"os"
	"syscall"

	"bunkhouse.io/internal/agent/source"
)

// Source reads the bundle from Path.
type Source struct {
	Path string
}

var _ source.Source = Source{}

// Fetch reads the file whole, which must be a regular file. It always returns the bundle: verification
// stops at step 2, without error, for the bundle already held.
func (s Source) Fetch(ctx context.Context, _ source.Version) (source.Result, error) {
	if err := ctx.Err(); err != nil {
		return source.Result{}, err
	}
	// O_NONBLOCK, so that a FIFO or a device at the path is refused below
	// rather than waited on: opening a FIFO for reading blocks until
	// something opens it for writing. A regular file reads the same either
	// way.
	f, err := os.OpenFile(s.Path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return source.Result{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return source.Result{}, err
	}
	if !info.Mode().IsRegular() {
		return source.Result{}, fmt.Errorf("filesource: %s is not a regular file", s.Path)
	}
	b, err := source.ReadLimited(f)
	if err != nil {
		return source.Result{}, fmt.Errorf("filesource: %s: %w", s.Path, err)
	}
	return source.Result{Bundle: b}, nil
}
