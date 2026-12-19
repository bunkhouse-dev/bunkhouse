package daemon

import (
	"bunkhouse.io/internal/agent/core"
)

// Checkpoint returns the checkpoint as resolution reads it.
func (a *Agent) Checkpoint() (*core.Checkpoint, error) {
	return a.checkpoint(a.Store.State())
}

// ResealFile makes checks 2 and 3 of a reseal and writes the file.
var ResealFile = resealFile
