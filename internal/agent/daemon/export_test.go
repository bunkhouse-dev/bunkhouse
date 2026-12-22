package daemon

import (
	"time"

	"bunkhouse.io/internal/agent/core"
	"golang.org/x/crypto/ssh"
)

// HostKeys returns the host keys a "github-ssh" source of c accepts, or nil
// for the pinned ones.
func HostKeys(c Config) ([]ssh.PublicKey, error) { return c.hostKeys() }

// Checkpoint returns the checkpoint as resolution reads it.
func (a *Agent) Checkpoint() (*core.Checkpoint, error) {
	return a.checkpoint(a.Store.State())
}

// ResealFile makes checks 2 and 3 of a reseal and writes the file.
var ResealFile = resealFile

// UntilBoundary is how long until the next start or end of a held ticket.
func (a *Agent) UntilBoundary() time.Duration { return a.untilBoundary() }
