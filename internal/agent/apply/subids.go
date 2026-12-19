package apply

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/state"
)

// The files where the agent writes each account's sub-ID block. Rootless
// containers read them through newuidmap and newgidmap.
const (
	SubUIDFile = "/etc/subuid"
	SubGIDFile = "/etc/subgid"
)

// subIDLine is the line the agent writes for one block, in both files:
// name:start:count, the form useradd writes.
func subIDLine(name string, start int64) string {
	return name + ":" + strconv.FormatInt(start, 10) + ":" + strconv.Itoa(core.SubIDBlock)
}

// editSubIDs returns content without the lines that remove names and with
// the lines of add at its end, each once. Every other line stays as it was,
// byte for byte, in its place: those are the host's own. A line is the
// agent's only when it is exactly one the agent wrote.
func editSubIDs(content []byte, remove, add []string) []byte {
	drop := map[string]bool{}
	for _, l := range remove {
		drop[l] = true
	}
	var out strings.Builder
	have := map[string]bool{}
	rest := string(content)
	for rest != "" {
		line, after, found := strings.Cut(rest, "\n")
		rest = after
		if drop[line] {
			continue
		}
		have[line] = true
		out.WriteString(line)
		if found {
			out.WriteString("\n")
		}
	}
	for _, l := range add {
		if have[l] {
			continue
		}
		if s := out.String(); s != "" && !strings.HasSuffix(s, "\n") {
			out.WriteString("\n")
		}
		out.WriteString(l + "\n")
		have[l] = true
	}
	return []byte(out.String())
}

// editBoth makes the same edit in /etc/subuid and /etc/subgid.
func (r *run) editBoth(remove, add []string) error {
	for _, file := range []string{SubUIDFile, SubGIDFile} {
		if err := r.Sys.EditShadowFile(file, func(old []byte) ([]byte, error) {
			return editSubIDs(old, remove, add), nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// withdrawSubIDs removes every block the agent wrote that the plan no
// longer has for the account, under the same UID and start, and every one
// whose withdrawal did not finish. C3, "Order within a reconcile": "the item
// stops saying 'in place', the thing is removed, the item is cleared." Only
// the lines the in-place record names are removed; the host's own lines stay
// byte for byte. One that fails holds back its account's teardown.
func (r *run) withdrawSubIDs() {
	st := r.Store.State()
	var gone []string
	for _, name := range slices.Sorted(maps.Keys(st.InPlace.SubIDs)) {
		rec := st.InPlace.SubIDs[name]
		want, ok := r.plan.SubIDs[name]
		if ok && want.UID == rec.UID && want.Start == rec.Start && rec.Status != state.Withdrawing {
			continue
		}
		gone = append(gone, name)
	}
	if len(gone) == 0 {
		return
	}
	fail := func(what string, err error) {
		r.fail(what, err)
		for _, name := range gone {
			r.failed[name] = true
		}
	}
	if err := r.update(func(st *state.State) {
		for _, name := range gone {
			rec := st.InPlace.SubIDs[name]
			rec.Status = state.Withdrawing
			st.InPlace.SubIDs[name] = rec
		}
	}); err != nil {
		fail("record the withdrawal of sub-IDs", err)
		return
	}
	var lines []string
	for _, name := range gone {
		lines = append(lines, subIDLine(name, st.InPlace.SubIDs[name].Start))
	}
	if err := r.editBoth(lines, nil); err != nil {
		fail("remove sub-ID blocks", err)
		return
	}
	if err := r.update(func(st *state.State) {
		for _, name := range gone {
			delete(st.InPlace.SubIDs, name)
		}
	}); err != nil {
		r.fail("clear the records of sub-IDs", err)
	}
}

// grantSubIDs writes the blocks of the plan for accounts that the table on
// disk serves active under the UID of the block, since newuidmap looks the
// name up: the record is entered, both files are written, the record is
// marked done. A block that is done and whose line a file no longer has is
// written again. Take-away mode has already left out every block the host did
// not have in place.
func (r *run) grantSubIDs(blocked map[string]bool) {
	if r.disk == nil {
		return
	}
	st := r.Store.State()
	files := map[string]map[string]bool{}
	for _, file := range []string{SubUIDFile, SubGIDFile} {
		b, _ := r.Sys.ReadFile(file)
		files[file] = map[string]bool{}
		for _, l := range strings.Split(string(b), "\n") {
			files[file][l] = true
		}
	}
	var write []string
	for _, name := range slices.Sorted(maps.Keys(r.plan.SubIDs)) {
		want := r.plan.SubIDs[name]
		if blocked[name] || r.failed[name] {
			continue
		}
		if a, ok := r.disk.Account(name); !ok || a.Locked || a.UID != want.UID {
			continue
		}
		line := subIDLine(name, want.Start)
		if rec, ok := st.InPlace.SubIDs[name]; ok && rec.Status == state.Done && rec.UID == want.UID && rec.Start == want.Start &&
			files[SubUIDFile][line] && files[SubGIDFile][line] {
			continue
		}
		write = append(write, name)
	}
	if len(write) == 0 {
		return
	}
	set := func(status state.Status) error {
		return r.update(func(st *state.State) {
			if st.InPlace.SubIDs == nil {
				st.InPlace.SubIDs = map[string]state.SubIDRecord{}
			}
			for _, name := range write {
				rec := r.plan.SubIDs[name]
				rec.Status = status
				st.InPlace.SubIDs[name] = rec
			}
		})
	}
	if err := set(state.Entered); err != nil {
		r.fail("enter sub-ID blocks", err)
		return
	}
	var lines []string
	for _, name := range write {
		lines = append(lines, subIDLine(name, r.plan.SubIDs[name].Start))
	}
	if err := r.editBoth(nil, lines); err != nil {
		r.fail("write sub-ID blocks", err)
		return
	}
	if err := set(state.Done); err != nil {
		r.fail("mark sub-ID blocks done", err)
	}
}
