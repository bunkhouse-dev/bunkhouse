package dirsync

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/policy/edit"
	"bunkhouse.io/internal/policy/source"
)

// Store is where the sync job reads the accepted policy and makes its
// changes accepted: a Git working copy (GitStore), or a plain directory.
type Store interface {
	// State returns the accepted policy as it is now. done releases it.
	State(ctx context.Context) (src source.Source, done func(), err error)

	// Accept writes the change and makes it the accepted policy. It
	// returns what names the accepted state, such as a commit, or "".
	// ErrBehind means the accepted policy moved on while the change was
	// made: nothing was accepted, and the change is made again on the new
	// state.
	Accept(ctx context.Context, c *edit.Change) (string, error)

	// Head names the accepted state as it is now, as Accept does, or
	// returns "".
	Head(ctx context.Context) (string, error)
}

// ErrBehind is a change made on a state that is no longer the accepted
// policy.
var ErrBehind = errors.New("the accepted policy changed while the sync job worked")

// Options are a run's choices.
type Options struct {
	// DryRun says what both phases would change, and changes nothing.
	DryRun bool

	// Confirm is the exact set of people the run may remove or take out
	// of a group, when Confirmed. C1: "A person confirms by running the job
	// again with the exact set of people it may take access from; the run
	// then goes ahead only if the people it finds are exactly that set."
	Confirm   []string
	Confirmed bool

	// Wait, when set, returns once the state that Accept named for phase
	// one is published. C1: "It is accepted, and the bundle built from it
	// is published, before phase two starts." Without it, a run that
	// accepts removals stops there, and phase two waits for the next run.
	Wait func(ctx context.Context, accepted string) error

	// Now is the clock.
	Now func() time.Time
}

// tries is how often a phase is made again when the accepted policy moved
// on under it.
const tries = 3

// Run is one run of the sync job, "A run" in C1, "sync.yaml". It returns
// the exit code: 0, or 1 when the run failed or skipped an entry.
func Run(ctx context.Context, out io.Writer, dir Directory, store Store, namer Namer, o Options) int {
	fail := func(format string, args ...any) int {
		fmt.Fprintf(out, "sync: "+format+"\n", args...)
		return 1
	}
	src, done, err := store.State(ctx)
	if err != nil {
		return fail("%v", err)
	}
	p, err := open(src, o.Now())
	if err != nil {
		done()
		return fail("%v", err)
	}
	sync := p.Sync
	done()

	// 1. A complete listing, or no change.
	listing, err := List(ctx, dir, sync)
	if err != nil {
		return fail("%v; nothing was changed", err)
	}
	fmt.Fprintf(out, "Read %d %s and %d matching %s from the identity provider.\n",
		len(listing.Users), plural(len(listing.Users), "person", "people"),
		len(listing.Groups), plural(len(listing.Groups), "group", "groups"))

	// 2 to 4. The removals, the cap, phase one.
	var one *Phase
	var accepted string
	for try := 1; ; try++ {
		src, done, err := store.State(ctx)
		if err != nil {
			return fail("%v", err)
		}
		one, err = Removals(src, listing, o.Now())
		if err == nil {
			err = capRemovals(one.Affected, sync.MaxRemovals.V, o)
		}
		if err != nil {
			done()
			return fail("%v", err)
		}
		if o.DryRun {
			report(out, "Phase one, removals", one)
			if one.Change == nil {
				return dryAdditions(ctx, out, src, done, listing, namer, o)
			}
			return dryAdditions(ctx, out, edit.With(src, one.Change), done, listing, namer, o)
		}
		done()
		if one.Change == nil {
			break
		}
		accepted, err = store.Accept(ctx, one.Change)
		if errors.Is(err, ErrBehind) && try < tries {
			continue
		}
		if err != nil {
			return fail("phase one: %v", err)
		}
		report(out, "Phase one, removals, accepted", one)
		break
	}

	if one.Change != nil {
		if o.Wait == nil {
			fmt.Fprintln(out, "Phase two waits until the bundle with these removals is published: run bunkhouse sync again once it is.")
			return 0
		}
		fmt.Fprintln(out, "Waiting for the bundle with the removals to be published...")
		if err := o.Wait(ctx, accepted); err != nil {
			return fail("the removals are accepted, and were not seen published: %v; phase two did not run", err)
		}
	} else if o.Wait != nil {
		// An earlier run's removals may be accepted and not yet published:
		// its wait gave up, or the build failed. Phase two still comes
		// after them, so it waits for the accepted state as it is.
		head, err := store.Head(ctx)
		if err != nil {
			return fail("%v", err)
		}
		if head != "" {
			if err := o.Wait(ctx, head); err != nil {
				return fail("the accepted policy was not seen published: %v; phase two did not run, since removals an earlier run accepted may not be published yet", err)
			}
		}
	}

	// 5 to 7. Phase two.
	for try := 1; ; try++ {
		src, done, err := store.State(ctx)
		if err != nil {
			return fail("%v", err)
		}
		two, err := Additions(ctx, src, listing, namer, o.Now())
		done()
		if err != nil {
			return fail("phase two: %v", err)
		}
		if two.Change != nil {
			_, err = store.Accept(ctx, two.Change)
			if errors.Is(err, ErrBehind) && try < tries {
				continue
			}
			if err != nil {
				return fail("phase two: %v", err)
			}
		}
		report(out, "Phase two, additions and changes, accepted", two)
		if len(two.Skipped) > 0 {
			return 1
		}
		return 0
	}
}

func dryAdditions(ctx context.Context, out io.Writer, src source.Source, done func(), listing *Listing, namer Namer, o Options) int {
	defer done()
	two, err := Additions(ctx, src, listing, namer, o.Now())
	if err != nil {
		fmt.Fprintf(out, "sync: phase two: %v\n", err)
		return 1
	}
	report(out, "Phase two, additions and changes", two)
	fmt.Fprintln(out, "Dry run: nothing was changed.")
	if len(two.Skipped) > 0 {
		return 1
	}
	return 0
}

// capRemovals is step 3: "If phase one would take access from more than
// max_removals_per_run people, removing them or taking them out of a group,
// the run changes nothing, in either phase, and fails with their names." A
// group renamed at the identity provider, or no longer matching include,
// takes every member out at once, so members count as removals do.
func capRemovals(affected []string, most int64, o Options) error {
	if o.Confirmed {
		want, got := slices.Sorted(slices.Values(o.Confirm)), slices.Sorted(slices.Values(affected))
		want = slices.Compact(want)
		if !slices.Equal(want, got) {
			return fmt.Errorf("the run would remove or take out of a group %s, which is not the set confirmed (%s), so nothing was changed; confirm exactly the people it finds", names(got), names(want))
		}
		return nil
	}
	if int64(len(affected)) > most {
		return fmt.Errorf("the run would remove or take out of a group %d people, more than max_removals_per_run (%d), so nothing was changed: %s. Check them, then run again with --confirm-removals %s, or raise the cap in a proposed change",
			len(affected), most, strings.Join(affected, ", "), strings.Join(slices.Sorted(slices.Values(affected)), ","))
	}
	return nil
}

func names(list []string) string {
	if len(list) == 0 {
		return "no one"
	}
	return strings.Join(list, ", ")
}

// report writes a phase for the person who runs the job.
func report(out io.Writer, title string, ph *Phase) {
	if ph.Change == nil && len(ph.Skipped) == 0 {
		fmt.Fprintf(out, "%s: nothing to change.\n", title)
		return
	}
	fmt.Fprintf(out, "%s:\n", title)
	for _, l := range ph.Lines {
		fmt.Fprintf(out, "  %s\n", l)
	}
	for _, s := range ph.Skipped {
		fmt.Fprintf(out, "  skipped %s\n", s)
	}
	for _, n := range ph.Notes {
		fmt.Fprintf(out, "  note: %s\n", n)
	}
}
