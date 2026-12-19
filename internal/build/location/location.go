// Package location is where bunkhouse build publishes bundle.json and reads
// the published one back. C2, Publishing: "bunkhouse build publishes one
// object per organisation, at the publishing location."
//
// Where that is, is the team's choice, so Location is a small interface and
// each place is a backend in its own package below this one: dirloc for a
// file in a directory, and github for a file in a GitHub repository.
//
// The interface is what the publishing steps of C2 need and no more: read
// the object "together with the publishing location's version token for it"
// (step 1), "replace the object only if its version token is still the one
// read in step 1" (step 6), and write it "only if no object exists" (first
// publish). Every backend writes conditionally. C2 allows a location that
// cannot "only when it is guaranteed that one build runs at a time for the
// organisation, and the builder is told so explicitly"; no backend here needs
// that.
package location

import (
	"context"
	"errors"
)

// Token is a location's version token for the object it holds: whatever the
// backend compares to tell that the object changed. It is opaque to the
// caller and holds no secret.
type Token string

// The errors a backend wraps. Test for them with errors.Is.
var (
	// ErrNotFound: no object is published.
	ErrNotFound = errors.New("location: no bundle is published there")
	// ErrChanged: the object is not the one the token was read with: it
	// was replaced or deleted since.
	ErrChanged = errors.New("location: the published bundle changed since it was read")
	// ErrExists: an object is already published, where Create expected
	// none.
	ErrExists = errors.New("location: a bundle is already published there")
	// ErrTooLarge: the object holds more bytes than the reader accepts.
	ErrTooLarge = errors.New("location: the published object is larger than the reader accepts")
)

// Location is one publishing location, holding at most one object.
type Location interface {
	// Read returns the object and its version token. It wraps ErrNotFound
	// when there is none, and ErrTooLarge when it holds more than max
	// bytes.
	Read(ctx context.Context, max int64) ([]byte, Token, error)

	// Replace writes data in place of the object only if the object's
	// version token is still token. It wraps ErrChanged when it is not,
	// and when the object is gone.
	Replace(ctx context.Context, data []byte, token Token) error

	// Create writes data only if there is no object. It wraps ErrExists
	// when there is one.
	Create(ctx context.Context, data []byte) error

	// String names the location for messages. It holds no secret.
	String() string
}
