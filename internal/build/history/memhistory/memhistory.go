// Package memhistory holds the accepted states of a policy directory in
// memory. Tests use it, and so can a caller that has its states from
// somewhere no other backend reads.
package memhistory

import (
	"context"
	"iter"
	"slices"

	"bunkhouse.io/internal/build/history"
)

// Mem is a list of accepted states. The zero value has none.
type Mem struct {
	states []history.State // oldest first
}

var _ history.History = (*Mem)(nil)

// New returns the states, given oldest first: the last is the accepted
// policy. Each ID must be a source id.
func New(states ...history.State) (*Mem, error) {
	for _, s := range states {
		if err := history.CheckID(s.ID); err != nil {
			return nil, err
		}
	}
	return &Mem{states: slices.Clone(states)}, nil
}

// Accept adds a state that becomes the accepted policy.
func (m *Mem) Accept(s history.State) error {
	if err := history.CheckID(s.ID); err != nil {
		return err
	}
	m.states = append(m.states, s)
	return nil
}

// States yields the states newest first.
func (m *Mem) States(ctx context.Context) iter.Seq2[history.State, error] {
	states := slices.Clone(m.states)
	return func(yield func(history.State, error) bool) {
		for i := len(states) - 1; i >= 0; i-- {
			if err := ctx.Err(); err != nil {
				yield(history.State{}, err)
				return
			}
			if !yield(states[i], nil) {
				return
			}
		}
	}
}
