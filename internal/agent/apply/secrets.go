package apply

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/identity"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/sopsfile"
	"bunkhouse.io/internal/sopsfile/agex25519"
)

// The process rule (C3, "Delivery to a reader group") scans the processes
// that hold a reader group's GID, ends those that are not a reader's or
// root's, and scans again, at most holderRounds times holderPause apart. A
// delivery that cannot get a clean scan waits for the next reconcile and is
// reported.
var (
	holderRounds = 3
	holderPause  = 100 * time.Millisecond
)

// withdrawSecrets is the withdrawal of secrets: C3, "Secrets on a host".
// It runs before any teardown ("Withdraw before ending sessions"). A
// delivered secret is removed when the plan no longer delivers it, when its
// reader group changed (the old group loses it; grantSecrets delivers it
// again, to the new group or root-only), and when a withdrawal of it had
// not finished. A file in system.SecretsDir that the agent has no record of
// is removed too: only what the checkpoint delivers is there. A secret whose
// reader set narrowed keeps its file, which the members that left can no
// longer read once the table has taken their membership away; its record
// stops listing them. If a removal fails, the teardowns of the secret's
// readers wait for it.
func (r *run) withdrawSecrets() {
	st := r.Store.State()
	disk, err := r.Sys.ListSecrets()
	if err != nil {
		r.fail("list the delivered secrets", err)
	}
	names := map[string]bool{}
	for _, n := range disk {
		names[n] = true
	}
	for n := range st.InPlace.Secrets {
		names[n] = true
	}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		rec, hasRec := st.InPlace.Secrets[name]
		sp, planned := r.plan.Secrets[name]
		switch {
		case !planned:
			r.removeSecret(name, "the checkpoint does not deliver it on this host")
		case !hasRec:
			r.removeSecret(name, "the agent has no record of delivering it")
		case rec.Status == state.Withdrawing:
			r.removeSecret(name, "its withdrawal had not finished")
		case rec.GID != 0 && rec.GID != sp.GID:
			r.removeSecret(name, "its reader group changed")
		case rec.Status == state.Done:
			left := slices.DeleteFunc(slices.Clone(rec.Readers), func(n string) bool { return !slices.Contains(sp.Readers, n) })
			if len(left) == len(rec.Readers) {
				continue
			}
			rec.Readers = left
			if err := r.update(func(st *state.State) { st.InPlace.Secrets[name] = rec }); err != nil {
				r.fail("record the readers of the secret "+name, err)
				r.failReaders(rec)
			}
		}
	}
}

// removeSecret removes a delivered secret in C3's order for a withdrawal:
// "the item stops saying 'in place', the thing is removed, the item is
// cleared." It reports whether the secret is gone.
func (r *run) removeSecret(name, why string) bool {
	st := r.Store.State()
	rec, hasRec := st.InPlace.Secrets[name]
	if hasRec && rec.Status != state.Withdrawing {
		withdrawing := rec
		withdrawing.Status = state.Withdrawing
		if err := r.update(func(st *state.State) { st.InPlace.Secrets[name] = withdrawing }); err != nil {
			r.fail("record the withdrawal of the secret "+name, err)
			r.failReaders(rec)
			return false
		}
	}
	if err := r.Sys.RemoveSecret(name); err != nil {
		r.fail("remove the secret "+name, err)
		r.failReaders(rec)
		return false
	}
	if hasRec {
		if err := r.update(func(st *state.State) { delete(st.InPlace.Secrets, name) }); err != nil {
			r.fail("clear the record of the secret "+name, err)
		}
	}
	r.Log.Info("secret withdrawn", "secret", name, "reason", why)
	return true
}

// failReaders holds back the teardowns of a secret's readers, whose
// withdrawal failed.
func (r *run) failReaders(rec state.SecretRecord) {
	for _, n := range rec.Readers {
		r.failed[n] = true
	}
}

// grantSecrets delivers the plan's secrets. C2, "A host delivers a secret
// called N only if" its file obeys the SOPS profile, decrypts with the
// host's key with a valid authentication code, and names the scope computed
// from the checkpoint's snapshot; C3: "Before each delivery the agent checks
// the scope", and "each delivery includes a new value, a changed reader
// group and a delivery again after a reboot". A secret is delivered when it
// has no record marked done, or its scope, file or group is not the
// record's, or its file is missing, as after a reboot. Only those are
// decrypted. A secret that fails a delivery rule is not delivered, any copy
// delivered earlier is removed, and the reason is reported, in the log and
// in the views; the rest are delivered all the same.
//
// The readers recorded are the plan's readers that the table on disk has in
// the group, less those whose grants blocked holds back.
func (r *run) grantSecrets(blocked map[string]bool) {
	if len(r.plan.Secrets) == 0 {
		return
	}
	disk, err := r.Sys.ListSecrets()
	if err != nil {
		r.fail("list the delivered secrets", err)
	}
	onDisk := map[string]bool{}
	for _, n := range disk {
		onDisk[n] = true
	}
	var key *agex25519.Identity
	var keyErr error
	for _, name := range slices.Sorted(maps.Keys(r.plan.Secrets)) {
		sp := r.plan.Secrets[name]
		readers := r.secretReaders(sp, blocked)
		file := signing.HashOf(sp.SOPS).String()
		rec, hasRec := r.Store.State().InPlace.Secrets[name]
		present := onDisk[name] || err != nil
		if hasRec && rec.Status == state.Done && rec.Scope == sp.Scope.String() && rec.File == file && rec.GID == sp.GID && present {
			if !slices.Equal(rec.Readers, readers) {
				rec.Readers = readers
				if err := r.update(func(st *state.State) { st.InPlace.Secrets[name] = rec }); err != nil {
					r.fail("record the readers of the secret "+name, err)
				}
			}
			continue
		}
		if key == nil && keyErr == nil {
			if key, keyErr = r.ageIdentity(); keyErr != nil {
				r.fail("read the host's age key", keyErr)
			}
		}
		if keyErr != nil {
			r.notDelivered(name, "the host cannot read its own age key")
			continue
		}
		r.deliver(name, sp, readers, file, key)
	}
}

// deliver decrypts one secret, checks it, ends the processes that must not
// keep its group, and writes it: C3, "A grant: the item is entered in the
// in-place record, the thing is written, the item is marked done." The
// value is cleared from memory when it is written.
func (r *run) deliver(name string, sp core.SecretPlan, readers []string, file string, key *agex25519.Identity) {
	value, err := openSecret(name, sp, key)
	if err != nil {
		// C2, Reject, drop or skip: "A secret that fails a delivery rule"
		// is dropped and the rest of the bundle applies.
		r.Log.Warn("secret not delivered", "secret", name, "reason", err.Error())
		r.notDelivered(name, err.Error())
		r.removeSecret(name, "it fails a delivery rule")
		return
	}
	defer clear(value)
	if sp.GID != 0 {
		if err := r.clearGroup(name, sp.GID, readers); err != nil {
			r.fail("deliver the secret "+name, err)
			r.notDelivered(name, "its delivery waits until no process of an account that does not read it holds its group")
			return
		}
	}
	rec := state.SecretRecord{Scope: sp.Scope.String(), GID: sp.GID, Readers: readers, File: file, Status: state.Entered}
	if err := r.update(func(st *state.State) {
		if st.InPlace.Secrets == nil {
			st.InPlace.Secrets = map[string]state.SecretRecord{}
		}
		st.InPlace.Secrets[name] = rec
	}); err != nil {
		r.fail("enter the secret "+name, err)
		r.notDelivered(name, "the agent could not record it")
		return
	}
	if err := r.Sys.WriteSecret(name, value, sp.GID); err != nil {
		r.fail("write the secret "+name, err)
		r.notDelivered(name, "the agent could not write it")
		return
	}
	if err := r.valueWritten(name, sp, value, key); err != nil {
		// Not marked done: the next reconcile delivers it again.
		r.fail("record when the value of "+name+" was written", err)
		return
	}
	rec.Status = state.Done
	if err := r.update(func(st *state.State) { st.InPlace.Secrets[name] = rec }); err != nil {
		r.fail("mark the secret "+name+" done", err)
	}
	r.Log.Info("secret delivered", "secret", name, "gid", sp.GID, "readers", len(readers))
}

// openSecret applies delivery rules 2 to 4 of C2 to the plan's file and
// returns the value. Its errors say which rule failed and what fixes it,
// and never hold the value.
func openSecret(name string, sp core.SecretPlan, key *agex25519.Identity) ([]byte, error) {
	f, err := sopsfile.Parse(sp.SOPS)
	if err != nil {
		return nil, fmt.Errorf("its file is not in the SOPS profile (%v); write it again with bunkhouse secret set %s", err, name)
	}
	doc, err := sopsfile.Open(f, key)
	switch {
	case errors.Is(err, sopsfile.ErrNotMine):
		return nil, fmt.Errorf("its file is not encrypted to this host's age key; run bunkhouse secret sync %s", name)
	case errors.Is(err, sopsfile.ErrMAC):
		return nil, fmt.Errorf("its file was changed after it was written: its authentication code does not verify; write it again with bunkhouse secret set %s", name)
	case err != nil:
		return nil, fmt.Errorf("its file does not decrypt with this host's age key: %v", err)
	}
	if err := doc.CheckScope(sp.Scope); err != nil {
		clear(doc.Value)
		return nil, fmt.Errorf("its file was written for another scope than the signed entry's (another secret's file, or one from before its entry changed); write it again with bunkhouse secret set %s after bunkhouse sign", name)
	}
	return doc.Value, nil
}

// ageIdentity reads the host's age key from its identity file.
func (r *run) ageIdentity() (*agex25519.Identity, error) {
	b, err := r.Sys.ReadFile(identity.Path)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	id, err := identity.Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", identity.Path, err)
	}
	return agex25519.ParseIdentity(id.AgeIdentity)
}

// secretReaders returns the readers a delivery has: the plan's readers that
// the table on disk lists in the reader group, less those that blocked
// holds back.
func (r *run) secretReaders(sp core.SecretPlan, blocked map[string]bool) []string {
	if sp.GID == 0 || r.disk == nil {
		return nil
	}
	var members []string
	for _, g := range r.disk.Groups {
		if g.GID == sp.GID {
			members = g.Members
		}
	}
	var out []string
	for _, n := range sp.Readers {
		if slices.Contains(members, n) && !blocked[n] {
			out = append(out, n)
		}
	}
	return out
}

// clearGroup is the rule before every delivery to a reader group: "the
// agent ends every process on the host that holds the group's GID in any of
// its credentials and does not belong to a reader. ... Processes of root are
// left alone." A process belongs to the account whose UID is its real UID.
// It returns an error when processes of others still hold the GID after
// holderRounds rounds.
func (r *run) clearGroup(name string, gid uint32, readers []string) error {
	uids := map[uint32]bool{}
	for _, n := range readers {
		if a, ok := r.disk.Account(n); ok {
			uids[a.UID] = true
		}
	}
	for round := 0; ; round++ {
		procs, err := r.Sys.GIDHolders(gid)
		if err != nil {
			return fmt.Errorf("find the processes that hold GID %d: %w", gid, err)
		}
		var others []system.Proc
		for _, p := range procs {
			if p.UID != 0 && !uids[p.UID] {
				others = append(others, p)
			}
		}
		if len(others) == 0 {
			return nil
		}
		if round == holderRounds {
			return fmt.Errorf("%d processes of accounts that do not read it still hold its group's GID %d; the delivery waits", len(others), gid)
		}
		for _, p := range others {
			r.Log.Warn("ending a process that holds a reader group's GID before the secret is delivered",
				"secret", name, "gid", gid, "pid", p.PID, "uid", p.UID, "process", p.Name)
			if err := r.Sys.Kill(p); err != nil {
				r.Log.Warn("could not end the process", "pid", p.PID, "error", err)
			}
		}
		time.Sleep(holderPause)
	}
}

// notDelivered marks the secret in every view as not readable, with why: the
// plan's views say what the plan meant, and writeViews, which runs after
// grantSecrets, writes what was done.
func (r *run) notDelivered(name, why string) {
	for account, v := range r.plan.Views {
		i := slices.IndexFunc(v.Secrets, func(s accountview.ViewSecret) bool { return s.Name == name })
		if i < 0 {
			continue
		}
		v.Secrets = slices.Clone(v.Secrets)
		v.Secrets[i] = accountview.ViewSecret{Name: name, Path: v.Secrets[i].Path, WhyNot: "it is not delivered on this host: " + why}
		r.plan.Views[account] = v
	}
}
