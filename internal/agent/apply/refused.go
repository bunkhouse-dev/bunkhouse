package apply

import (
	"fmt"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/agent/state"
)

// refusals is what this reconcile refused or held back, for bunkhouse
// status (state.State.Refused): why the host serves nothing, each identity
// skipped under R9, each other report of the plan, each admin account whose
// dotfiles the bundle lacks, each admin dotfile that was not written, the
// shared homes while their server does not answer, and each copy kept of an
// admin account's edit (C3, "Replaced edits are kept").
func (r *run) refusals() []state.Refusal {
	p := r.plan
	var out []state.Refusal
	if p.Reason != "" {
		out = append(out, refusal("", p.Reason))
	}
	for _, s := range p.Skipped {
		kind := "account"
		if s.Group {
			kind = "group"
		}
		out = append(out, refusal(fmt.Sprintf("%s %s (%d)", kind, s.Name, s.ID), "not served: "+s.Reason))
	}
	for _, m := range p.Reports {
		out = append(out, refusal("", m))
	}
	for _, name := range slices.Sorted(maps.Keys(p.AdminDotfiles)) {
		if missing := p.AdminDotfiles[name].Missing; len(missing) > 0 {
			out = append(out, state.Refusal{
				What: name + "'s dotfiles",
				Why:  "none is written: this bundle lacks the content of " + strings.Join(missing, ", "),
				Fix:  "an admin runs bunkhouse build again",
			})
		}
	}
	out = append(out, r.held...)
	return append(out, r.keptRefusals()...)
}

// refusal splits a reason or a report at " Fix: " into why and what to do.
func refusal(what, text string) state.Refusal {
	why, fix, _ := strings.Cut(text, " Fix: ")
	return state.Refusal{What: what, Why: strings.TrimSuffix(why, "."), Fix: fix}
}

// keptRefusals lists the copies kept of admin accounts' edits that are
// still there: C3, "The agent reports each kept copy in bunkhouse status".
// A copy stays until root removes it, and then it is no longer listed.
func (r *run) keptRefusals() []state.Refusal {
	names, err := r.Sys.ListDir(accountview.ReplacedDir)
	if err != nil {
		r.Log.Warn("list the copies kept of admin accounts' edits", "error", err)
		return []state.Refusal{{What: accountview.ReplacedDir, Why: "the agent could not list the copies kept there: " + err.Error()}}
	}
	var out []state.Refusal
	for _, name := range names {
		if strings.HasPrefix(name, ".") {
			continue
		}
		for _, k := range r.keptCopies(name) {
			where := path.Join(accountview.ReplacedDir, name, strconv.FormatInt(k.Serial, 10), k.Path)
			out = append(out, state.Refusal{
				What: name + "'s " + k.Path,
				Why:  "the signed file replaced the account's own edit, and the edit is kept at " + where,
				Fix:  "give the copy to the account's owner if they want it, then remove it: sudo rm " + where,
			})
		}
	}
	return out
}
