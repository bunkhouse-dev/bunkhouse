// Package source is where the host agent fetches its bundle from: one small
// interface, Source, with one package per backend below this one. A team's
// choice of where the bundle lives enters here and nowhere else.
//
//   - filesource reads a local file.
//   - httpsource fetches over HTTPS, and asks the server whether the bundle
//     changed (ETag and Last-Modified).
//   - gitsshsource reads a bundle from a GitHub repository over SSH, with
//     the host's own read-only deploy key, as Git would but without Git.
//
// A source only fetches bytes. Nothing it returns is trusted: the bytes go
// to verification, which decides.
package source

import (
	"context"
	"fmt"
	"io"

	"bunkhouse.io/internal/signing"
)

// MaxBundle is the largest bundle a source returns. C2, Limits: bundle.json
// is at most 64 MiB, and step 1 checks it before anything else; a source
// stops reading past it so that a hostile server cannot fill the host's
// memory.
const MaxBundle = signing.MaxBundleFile

// Source fetches bundle.json.
type Source interface {
	// Fetch returns the bundle, or NotModified when since names the
	// version the source still has. since is the Version of the last
	// result that had a bundle, or the zero Version.
	Fetch(ctx context.Context, since Version) (Result, error)
}

// Version is what a source knows of the version it returned, so that it can
// ask next time whether it changed. Its fields are opaque to the caller.
type Version struct {
	ETag         string
	LastModified string

	// Commit is the commit a Git source read the bundle from.
	Commit string
}

// Result is the answer of a fetch.
type Result struct {
	// NotModified says the source still has the version the caller
	// named, and Bundle is then nil. C3: "A fetch that says 'not
	// modified' ... never [skips a reconcile]."
	NotModified bool

	Bundle  []byte
	Version Version
}

// ReadLimited reads all of r, and fails if it holds more than MaxBundle
// bytes, having read at most one byte more.
func ReadLimited(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxBundle+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxBundle {
		return nil, fmt.Errorf("source: the bundle is larger than %d bytes", MaxBundle)
	}
	return b, nil
}
