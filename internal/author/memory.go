package author

import (
	"errors"
	"fmt"

	"bunkhouse.io/internal/author/anchors"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/signing"
)

// trustAnchor replaces the tools' memory by hand: `bunkhouse sign
// --trust-anchor <anchor>`. C1: "The memory can be replaced by hand with an
// anchor that came from outside the policy directory: the builder's anchor,
// or another admin's. That is the way out when someone with write access
// gets a snapshot published that is not built on what the tools remember."
//
// Unlike the memory after a verification of the base, this may move the
// memory backwards (signing.ReplaceMemory). When no configuration file
// holds an anchor yet, the anchor is written there too: that is how a new
// operator, "whose tool remembers nothing, gets the current anchor from
// another admin."
func trustAnchor(env *cli.Env, store anchors.Store, text string) int {
	a, err := signing.ParseAnchor(text)
	if err != nil {
		return failf(env, "%v", err)
	}
	unlock, err := store.Lock(a.OrgID)
	if err != nil {
		return failf(env, "%v", err)
	}
	defer unlock()
	remembered, err := store.Remembered(a.OrgID)
	if err != nil {
		return failf(env, "%v", err)
	}
	replaced, err := signing.ReplaceMemory(remembered, a)
	if err != nil {
		return failf(env, "%v", err)
	}
	if err := store.Remember(replaced); err != nil {
		return failf(env, "%v", err)
	}
	if remembered != nil {
		fmt.Fprintf(env.Stdout, "The tools remembered %s for %s.\n", remembered, a.OrgID)
	}
	fmt.Fprintf(env.Stdout, "The tools now remember %s for %s.\n", replaced, a.OrgID)
	if where, err := store.AnyConfigured("", ""); err == nil && where == "" {
		if err := store.Configure(a); err != nil {
			return failf(env, "%v", err)
		}
		fmt.Fprintf(env.Stdout, "No anchor was configured, so %s now holds this one.\n", store.ConfigFile())
	}
	return cli.ExitOK
}

// showAnchors prints the configured anchor, what the tools remember for its
// org_id, and which of the two is newer.
func showAnchors(env *cli.Env, store anchors.Store, option, envValue string) int {
	configured, err := store.Configured(option, envValue)
	if errors.Is(err, anchors.ErrNoAnchor) {
		fmt.Fprintf(env.Stdout, "No anchor is configured.\n")
		return cli.ExitOK
	}
	if err != nil {
		return failf(env, "%v", err)
	}
	fmt.Fprintf(env.Stdout, "Configured, from %s:\n  %s\n", configured.From, configured.Anchor)
	remembered, err := store.Remembered(configured.Anchor.OrgID)
	if err != nil {
		return failf(env, "%v", err)
	}
	if remembered == nil {
		fmt.Fprintf(env.Stdout, "The tools remember nothing for %s.\n", configured.Anchor.OrgID)
		return cli.ExitOK
	}
	fmt.Fprintf(env.Stdout, "Remembered, in %s:\n  %s\n", store.MemoryFile(configured.Anchor.OrgID), remembered)
	if remembered.Newer(configured.Anchor) {
		fmt.Fprintf(env.Stdout, "The remembered anchor is the newer. A base must be trusted from both.\n")
	}
	return cli.ExitOK
}
