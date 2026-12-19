package enroll

import (
	"io"
	"time"

	"bunkhouse.io/internal/agent/identity"
)

// IdentityPath holds the host's private keys. Only root may read it.
const IdentityPath = identity.Path

// Identity is the host's identity: see package identity.
type Identity = identity.Identity

// NewIdentity makes an identity from rand, created at now.
func NewIdentity(rand io.Reader, now time.Time) (*Identity, error) { return identity.New(rand, now) }

// ParseIdentity reads the identity file.
func ParseIdentity(b []byte) (*Identity, error) { return identity.Parse(b) }
