// Package history is where the builder finds the accepted states of the
// policy directory. C1, "What bunkhouse check enforces", check 9: "At a
// build, the builder has the published state and every accepted state after
// it, in order. ... How the builder obtains those states is up to whoever
// holds the policy directory."
//
// The builder needs them for three things: to tell whether the state it
// builds is the published state or an accepted state after it (C2,
// Publishing, step 4), to check each step from one accepted snapshot to the
// next (check 9, "Lineage"), and to find the snapshots in between that
// lineage carries and that lead back to its anchor's snapshot (C2, "Where
// trust starts": "A tool takes them from earlier accepted states of the
// policy directory, as the builder does at a build").
//
// Where those states live is the team's choice, so History is a small
// interface and each place is a backend in its own package below this one:
// githistory for a Git repository whose first-parent line is the accepted
// policy, dirhistory for a plain directory that keeps only its current
// state, and memhistory for states held in memory.
package history

import (
	"context"
	"fmt"
	"iter"
	"regexp"

	"bunkhouse.io/internal/policy/source"
)

// State is one accepted state of the policy directory.
type State struct {
	// ID is the state's source id, which the outer payload carries as
	// source_id. C2: "It names the state of the policy directory that the
	// bundle was built from. Whoever holds the policy directory chooses its
	// form." Two states with one ID are the same state.
	ID string

	// Files reads the state's files.
	Files source.Source
}

// History is the accepted states of one policy directory.
type History interface {
	// States yields the accepted states newest first. The first is the
	// state to build: the accepted policy. After it come the states that
	// were the accepted policy before it, in order, as far back as the
	// history holds them. An error ends the sequence.
	States(ctx context.Context) iter.Seq2[State, error]
}

// sourceID is the rule for a source id. C2, Value rules: "is 1 to 128
// characters and matches ^[A-Za-z0-9._:-]+$".
var sourceID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// CheckID checks that id is a source id. A backend checks the IDs it makes.
func CheckID(id string) error {
	if !sourceID.MatchString(id) {
		return fmt.Errorf("history: %q is not a source id: 1 to 128 characters of [A-Za-z0-9._:-]", id)
	}
	return nil
}
