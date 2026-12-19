// Package tailnet keeps Bunkhouse's block of Tailscale SSH rules in a
// tailnet's policy file in step with the accepted policy.
//
// Where the policy file lives is a PolicyFile: read it with the version it
// has, check a changed one, and write it only over that version. Package
// tsapi is Tailscale's API; tests use its fake. This package imports no
// vendor library.
//
// Sync reads the file, puts the generated rules in Bunkhouse's block
// (sshrules/block), shows the difference, asks before it adds a block to a
// file that has none, has the PolicyFile check the result, and writes it over the version it read. When someone else wrote
// the file in between, it reads it again and starts over, a few times at
// most, so that it never overwrites an edit it did not see.
package tailnet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"bunkhouse.io/internal/tailscale/sshrules"
	"bunkhouse.io/internal/tailscale/sshrules/block"
	"bunkhouse.io/internal/textdiff"
)

// PolicyFile is a tailnet's policy file, where it lives.
type PolicyFile interface {
	// Read returns the file as it is, HuJSON, and its version: an opaque
	// value that Write takes.
	Read(ctx context.Context) (body []byte, version string, err error)

	// Validate checks body as the whole policy file, changing nothing. It
	// returns *Refused when the file would be refused, and the warnings
	// of a file that would be taken.
	Validate(ctx context.Context, body []byte) (warnings []string, err error)

	// Write replaces the file with body if it is still at version, and
	// returns ErrConflict if it is not.
	Write(ctx context.Context, body []byte, version string) error
}

// ErrConflict is a write refused because the file changed since it was
// read.
var ErrConflict = errors.New("the tailnet policy file changed since it was read")

// ErrNotAsked is a first sync that would add Bunkhouse's block with no one
// to ask and no --yes.
var ErrNotAsked = errors.New("the tailnet policy file has no Bunkhouse block yet, and adding one is asked first: run bunkhouse tailscale sync on a terminal, or with --yes")

// ErrDeclined is a first sync the person said no to.
var ErrDeclined = errors.New("nothing written: the block was not added")

// Refused is a policy file the service would not take, with what it said.
type Refused struct {
	Message string
	Details []string
}

func (r *Refused) Error() string {
	if len(r.Details) == 0 {
		return "Tailscale refuses the policy file: " + r.Message
	}
	return "Tailscale refuses the policy file: " + r.Message + ": " + strings.Join(r.Details, "; ")
}

// DefaultAttempts is how many times Sync reads and writes before it gives
// up on a file that keeps changing.
const DefaultAttempts = 3

// Options are how Sync runs.
type Options struct {
	// DryRun shows the difference, has the result validated, and writes
	// nothing.
	DryRun bool

	// Yes adds a block to a file that has none without asking.
	Yes bool

	// Ask asks a yes-or-no question, or is nil where no one can answer.
	Ask func(question string) (bool, error)

	// Out is where the difference and what Sync does are written.
	Out io.Writer

	// Attempts is DefaultAttempts when 0.
	Attempts int
}

// Outcome is what Sync did.
type Outcome struct {
	// Written reports that the file was written; Changed that it differed
	// from the rules, whether or not it was written (a dry run).
	Written, Changed bool

	// Added reports that the file had no block before.
	Added bool

	// Section is what the block holds.
	Section *sshrules.Section

	// Warnings are sshrules.Check's warnings on the file as written, or
	// as it would be: rules outside the block that reach a protected tag,
	// grant root, or let someone log in as another account.
	Warnings []string

	// Validation are the service's warnings on the file it took.
	Validation []string
}

// Sync puts the rules made from in into Bunkhouse's block of the policy
// file pf.
func Sync(ctx context.Context, pf PolicyFile, in sshrules.Input, o Options) (*Outcome, error) {
	attempts := o.Attempts
	if attempts == 0 {
		attempts = DefaultAttempts
	}
	section := sshrules.Generate(in)
	asked := false
	for range attempts {
		body, version, err := pf.Read(ctx)
		if err != nil {
			return nil, fmt.Errorf("reading the tailnet policy file: %w", err)
		}
		res, err := block.Put(body, section)
		if err != nil {
			return nil, err
		}
		warnings, err := sshrules.Check(res.File, in)
		if err != nil {
			return nil, err
		}
		out := &Outcome{Changed: res.Changed, Added: res.Added, Section: section, Warnings: warnings}
		if !res.Changed {
			return out, nil
		}
		fmt.Fprint(o.Out, textdiff.Unified("tailnet policy file", "tailnet policy file, with Bunkhouse's rules", body, res.File))
		if res.Added && !o.Yes && !asked && !o.DryRun {
			if o.Ask == nil {
				return out, ErrNotAsked
			}
			q := "Add Bunkhouse's block to the ssh section of the tailnet policy file, as shown?"
			if res.NewSection {
				q = "Add an ssh section with Bunkhouse's block to the tailnet policy file, as shown?"
			}
			ok, err := o.Ask(q)
			if err != nil {
				return out, err
			}
			if !ok {
				return out, ErrDeclined
			}
			asked = true
		}
		if out.Validation, err = pf.Validate(ctx, res.File); err != nil {
			return out, err
		}
		if o.DryRun {
			return out, nil
		}
		err = pf.Write(ctx, res.File, version)
		if errors.Is(err, ErrConflict) {
			fmt.Fprintln(o.Out, "Someone changed the tailnet policy file meanwhile, so nothing was written: reading it again.")
			continue
		}
		if err != nil {
			return out, err
		}
		out.Written = true
		return out, nil
	}
	return nil, fmt.Errorf("the tailnet policy file changed each of the %d times bunkhouse read it, so it wrote nothing: run it again", attempts)
}
