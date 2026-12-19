package apply

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"slices"
	"strings"

	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/sopsfile/agex25519"
)

// This file hands secrets to the systemd units their entries list: C3,
// "Services". The drop-ins are withdrawn in step 4 of a reconcile, with the
// other withdrawals and before any grant, and each running unit that lost a
// secret is restarted there. They are written in step 5, after the
// secrets' files, and the restarts of restart: auto follow.

// DropIn is the drop-in that hands secret to a unit. C3: "[Service]
// LoadCredential=<name>:/run/bunkhouse/secrets/<name>". The ExecStartPre
// line is the guard: inside an unprivileged container systemd may skip a
// credential without an error, and the line turns that into a failed start.
func DropIn(secret string) []byte {
	return []byte("# Written by bunkhoused: the secret " + secret + " for this unit. Do not edit.\n" +
		"[Service]\n" +
		"LoadCredential=" + secret + ":" + system.SecretsDir + "/" + secret + "\n" +
		"ExecStartPre=/usr/bin/test -f %d/" + secret + "\n")
}

// HandOff reports whether the agent hands a secret to unit, and why not.
// C3: "A template is listed by its full instance name ... A bare template
// name ... is not handed the secret, and that is reported."
func HandOff(unit string) (bool, string) {
	switch {
	case !system.UnitName(unit):
		return false, "it is not a unit name the agent writes a drop-in for"
	case strings.HasSuffix(unit, "@.service"):
		return false, "it is a template: list each instance by its full name, such as " + strings.TrimSuffix(unit, ".service") + "gpu0.service"
	}
	return true, ""
}

// pair is one unit's drop-in for one secret.
type pair struct{ secret, unit string }

// clock reads the host's clock as a moment of its boot.
func (r *run) clock() (state.Moment, error) {
	boot, usec, err := r.Sys.Clock()
	return state.Moment{Boot: boot, USec: usec}, err
}

// keepsSecret reports whether the secret stays delivered through the
// withdrawals: withdrawSecrets removes a secret the plan does not deliver,
// one it has no record of and one whose withdrawal had not finished.
func (r *run) keepsSecret(st state.State, name string) bool {
	_, planned := r.plan.Secrets[name]
	rec, hasRec := st.InPlace.Secrets[name]
	return planned && hasRec && rec.Status != state.Withdrawing
}

// wantsUnit reports whether the plan hands secret to unit.
func (r *run) wantsUnit(name, unit string) bool {
	ok, _ := HandOff(unit)
	return ok && slices.Contains(r.plan.Secrets[name].Services, unit)
}

// setUnit changes the record of one unit's drop-in, or clears it when rec
// is nil, and drops a secret's record that has nothing left.
func setUnit(st *state.State, p pair, rec *state.UnitRecord) {
	if st.InPlace.Services == nil {
		st.InPlace.Services = map[string]state.ServiceRecord{}
	}
	sr := st.InPlace.Services[p.secret]
	if rec == nil {
		delete(sr.Units, p.unit)
	} else {
		if sr.Units == nil {
			sr.Units = map[string]state.UnitRecord{}
		}
		sr.Units[p.unit] = *rec
	}
	st.InPlace.Services[p.secret] = sr
}

// tidyServices drops each secret's record that has no unit left and whose
// secret the plan does not hand to any unit.
func (r *run) tidyServices() {
	var drop []string
	for name, sr := range r.Store.State().InPlace.Services {
		if len(sr.Units) == 0 && len(r.plan.Secrets[name].Services) == 0 {
			drop = append(drop, name)
		}
	}
	if len(drop) == 0 {
		return
	}
	if err := r.update(func(st *state.State) {
		for _, name := range drop {
			delete(st.InPlace.Services, name)
		}
	}); err != nil {
		r.fail("clear the records of secrets no longer handed to services", err)
	}
}

// withdrawServices takes a secret away from every unit that is no longer to
// have it: C3, "When a service loses a secret". That is each unit of a
// secret that the withdrawals remove, and each unit that left a secret's
// list. "the item stops saying 'in place', the thing is removed": the
// record says withdrawing, the drop-in is removed. Then systemd is
// reloaded once, the moment after the reload is recorded as the restart
// owed, and the owed restarts are carried out. A drop-in on disk with no
// record is withdrawn the same way. A record of a drop-in that a reboot has
// removed, with nothing owed, is cleared.
func (r *run) withdrawServices() {
	st := r.Store.State()
	if !r.Sys.SystemdRunning() {
		if len(st.InPlace.Services) > 0 {
			r.Log.Warn("systemd does not run on this host; the records of secrets handed to services are kept")
		}
		return
	}
	disk, err := r.Sys.DropIns()
	if err != nil {
		r.fail("list the drop-ins of secrets for services", err)
	}
	onDisk := map[pair]bool{}
	for unit, secrets := range disk {
		for _, s := range secrets {
			onDisk[pair{s, unit}] = true
		}
	}
	all := maps.Clone(onDisk)
	for s, sr := range st.InPlace.Services {
		for unit := range sr.Units {
			all[pair{s, unit}] = true
		}
	}
	if len(all) == 0 {
		return
	}
	now, err := r.clock()
	if err != nil {
		r.fail("read the clock", err)
		return
	}
	var gone []pair
	for _, p := range sortedPairs(all) {
		rec, hasRec := st.InPlace.Services[p.secret].Units[p.unit]
		keep := r.keepsSecret(st, p.secret) && r.wantsUnit(p.secret, p.unit)
		switch {
		case keep && (!hasRec || rec.Status != state.Withdrawing):
			// It stays; a drop-in without a record is entered by the
			// grant, which writes it again.
		case hasRec && rec.Status == state.Withdrawing && rec.Owed != nil:
			// Removed and reloaded; its restart is owed below.
		case !onDisk[p] && hasRec && rec.Status != state.Withdrawing && (rec.Handed == nil || rec.Handed.Boot != now.Boot):
			// The drop-in went with the boot it was handed in, and no
			// unit runs since then.
			if err := r.update(func(st *state.State) { setUnit(st, p, nil) }); err != nil {
				r.fail("clear the record of the drop-in of "+p.secret+" for "+p.unit, err)
			}
		default:
			gone = append(gone, p)
		}
	}
	var removed []pair
	for _, p := range gone {
		if err := r.update(func(st *state.State) { setUnit(st, p, &state.UnitRecord{Status: state.Withdrawing}) }); err != nil {
			r.fail("record the withdrawal of the drop-in of "+p.secret+" for "+p.unit, err)
			continue
		}
		if err := r.Sys.RemoveDropIn(p.unit, p.secret); err != nil {
			r.fail("remove the drop-in of "+p.secret+" for "+p.unit, err)
			continue
		}
		removed = append(removed, p)
	}
	if len(removed) > 0 {
		// A failed reload leaves the records withdrawing with nothing
		// owed yet: the next reconcile removes and reloads again.
		if err := r.Sys.DaemonReload(); err != nil {
			r.fail("reload systemd after removing drop-ins", err)
			return
		}
		at, err := r.clock()
		if err != nil {
			r.fail("read the clock", err)
			return
		}
		if err := r.update(func(st *state.State) {
			for _, p := range removed {
				setUnit(st, p, &state.UnitRecord{Status: state.Withdrawing, Owed: &at})
			}
		}); err != nil {
			r.fail("record the restarts owed to units that lost a secret", err)
			return
		}
		for _, p := range removed {
			r.Log.Info("secret taken from a service", "secret", p.secret, "unit", p.unit)
		}
	}
	r.restartOwed()
}

// restartOwed carries out the restarts owed to units that lost a secret.
// C3: the agent "restarts each listed unit that is still running and
// started before the reload, whatever restart says. A unit that is not
// running is not started." A unit that started after the moment owed, or
// in a later boot, no longer holds the copy, and its record is cleared,
// unless the unit has failed, which bunkhouse status shows until it no
// longer has. A restart is tried once; one that fails is reported, and the
// unit is listed in bunkhouse status, not restarted again.
func (r *run) restartOwed() {
	st := r.Store.State()
	var owed []pair
	for s, sr := range st.InPlace.Services {
		for unit, rec := range sr.Units {
			if rec.Status == state.Withdrawing && rec.Owed != nil {
				owed = append(owed, pair{s, unit})
			}
		}
	}
	if len(owed) == 0 || !r.Sys.SystemdRunning() {
		return
	}
	now, err := r.clock()
	if err != nil {
		r.fail("read the clock", err)
		return
	}
	for _, p := range sortedPairs(setOf(owed)) {
		rec := st.InPlace.Services[p.secret].Units[p.unit]
		u, err := r.Sys.UnitStatus(p.unit)
		if err != nil {
			r.fail("ask systemd about "+p.unit, err)
			continue
		}
		stale := u.Running() && rec.Owed.Boot == now.Boot && u.Started < rec.Owed.USec
		if stale && !rec.Tried {
			err := r.Sys.TryRestart(p.unit)
			rec.Tried, rec.RestartFailed = true, ""
			if err != nil {
				rec.RestartFailed = err.Error()
				r.fail("restart "+p.unit+", which lost the secret "+p.secret, err)
			} else {
				r.Log.Info("restarted a service that lost a secret", "secret", p.secret, "unit", p.unit)
			}
			if u, err = r.Sys.UnitStatus(p.unit); err == nil {
				stale = u.Running() && u.Started < rec.Owed.USec
			}
		}
		var next *state.UnitRecord
		if stale || u.ActiveState == "failed" {
			next = &rec
		}
		if err := r.update(func(st *state.State) { setUnit(st, p, next) }); err != nil {
			r.fail("record the restart of "+p.unit, err)
		}
	}
}

// grantServices hands each delivered secret to the units its entry lists:
// C3, "The hand-off". For each unit without its drop-in in place, "the item
// is entered in the in-place record, the thing is written", and after
// systemd is reloaded once the item is marked done with the moment after
// the reload. In take-away mode no unit gets a secret it did not have.
// Then the restarts of restart: auto.
//
// It first takes away again what the withdrawals would: a secret that
// failed a delivery rule when grantSecrets decrypted it is removed there,
// and its units lose it before any unit is handed a secret.
func (r *run) grantServices() {
	r.withdrawServices()
	var names []string
	for _, name := range slices.Sorted(maps.Keys(r.plan.Secrets)) {
		if len(r.plan.Secrets[name].Services) > 0 {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return
	}
	if !r.Sys.SystemdRunning() {
		for _, name := range names {
			r.Log.Warn("secret not handed to its services: systemd does not run on this host", "secret", name)
		}
		return
	}
	disk, err := r.Sys.DropIns()
	if err != nil {
		r.fail("list the drop-ins of secrets for services", err)
		return
	}
	now, err := r.clock()
	if err != nil {
		r.fail("read the clock", err)
		return
	}
	st := r.Store.State()
	var written []pair
	for _, name := range names {
		if rec, ok := st.InPlace.Secrets[name]; !ok || rec.Status != state.Done {
			continue
		}
		for _, unit := range r.plan.Secrets[name].Services {
			if ok, why := HandOff(unit); !ok {
				r.Log.Warn("secret not handed to a service", "secret", name, "unit", unit, "reason", why)
				continue
			}
			p := pair{name, unit}
			rec, hasRec := st.InPlace.Services[name].Units[unit]
			had := hasRec && rec.Status == state.Done
			if had && slices.Contains(disk[unit], name) && rec.Handed != nil && rec.Handed.Boot == now.Boot {
				continue
			}
			if r.plan.TakeAway && !had {
				r.Log.Warn("secret not handed to a service: the host is in take-away mode and the service did not have it", "secret", name, "unit", unit)
				continue
			}
			if err := r.update(func(st *state.State) { setUnit(st, p, &state.UnitRecord{Status: state.Entered}) }); err != nil {
				r.fail("enter the drop-in of "+name+" for "+unit, err)
				continue
			}
			if err := r.Sys.WriteDropIn(unit, name, DropIn(name)); err != nil {
				r.fail("write the drop-in of "+name+" for "+unit, err)
				continue
			}
			written = append(written, p)
		}
	}
	if len(written) > 0 {
		if err := r.Sys.DaemonReload(); err != nil {
			r.fail("reload systemd after writing drop-ins", err)
			return
		}
		at, err := r.clock()
		if err != nil {
			r.fail("read the clock", err)
			return
		}
		if err := r.update(func(st *state.State) {
			for _, p := range written {
				setUnit(st, p, &state.UnitRecord{Status: state.Done, Handed: &at})
			}
		}); err != nil {
			r.fail("mark the drop-ins done", err)
			return
		}
		for _, p := range written {
			r.Log.Info("secret handed to a service", "secret", p.secret, "unit", p.unit)
		}
	}
	r.autoRestarts(names, now.Boot)
}

// currentSince returns the moment from which a unit's copy of a secret is
// current: the later of when the value was written and when the drop-in
// took effect, in boot. It is nil when the unit has not been handed the
// secret in boot.
func currentSince(sr state.ServiceRecord, rec state.UnitRecord, boot string) *state.Moment {
	if rec.Status != state.Done || rec.Handed == nil || rec.Handed.Boot != boot {
		return nil
	}
	since := *rec.Handed
	if sr.ValueAt != nil && sr.ValueAt.Boot == boot && sr.ValueAt.USec > since.USec {
		since = *sr.ValueAt
	}
	return &since
}

// autoRestarts restarts, for each secret with restart: auto, each listed
// unit that runs since before its copy became current, once for that
// moment: C3, "the agent restarts each listed unit that is stale, once for
// that value. A restart that fails, or after which the unit is still
// stale, is reported and not tried again for that value." The attempt is
// recorded after it is made; a crash in between makes no second restart,
// because the restarted unit is no longer stale.
func (r *run) autoRestarts(names []string, boot string) {
	st := r.Store.State()
	for _, name := range names {
		if !r.plan.Secrets[name].AutoRestart {
			continue
		}
		sr := st.InPlace.Services[name]
		for _, unit := range slices.Sorted(maps.Keys(sr.Units)) {
			rec := sr.Units[unit]
			since := currentSince(sr, rec, boot)
			if since == nil || (rec.RestartedFor != nil && *rec.RestartedFor == *since) {
				continue
			}
			u, err := r.Sys.UnitStatus(unit)
			if err != nil {
				r.fail("ask systemd about "+unit, err)
				continue
			}
			if !u.Running() || u.Started >= since.USec {
				continue
			}
			rec.RestartedFor, rec.RestartFailed = since, ""
			if err := r.Sys.TryRestart(unit); err != nil {
				rec.RestartFailed = err.Error()
				r.fail("restart "+unit+" for the new value of "+name, err)
			} else {
				r.Log.Info("restarted a service for the new value of its secret", "secret", name, "unit", unit)
			}
			p := pair{name, unit}
			if err := r.update(func(st *state.State) { setUnit(st, p, &rec) }); err != nil {
				r.fail("record the restart of "+unit, err)
			}
		}
	}
}

// valueWritten records, for a secret handed to services, that its value
// was written: C3, a value is new "when it differs from the value last
// handed; the same value written again, for other recipients or another
// reader group, is not new." The value is identified by an HMAC keyed with
// a hash of the host's age key, so that the record holds nothing a reader
// of it could test a guess against. It runs after the file is written and
// before the secret is marked done, so that a crash between the two
// delivers it again and records it then.
func (r *run) valueWritten(name string, sp core.SecretPlan, value []byte, key *agex25519.Identity) error {
	st := r.Store.State()
	sr, had := st.InPlace.Services[name]
	if len(sp.Services) == 0 && !had {
		return nil
	}
	k := sha256.Sum256([]byte("bunkhouse: the value of a secret handed to services\x00" + key.String()))
	m := hmac.New(sha256.New, k[:])
	m.Write(value)
	id := hex.EncodeToString(m.Sum(nil))
	now, err := r.clock()
	if err != nil {
		return err
	}
	if sr.Value == id && sr.ValueAt != nil && sr.ValueAt.Boot == now.Boot {
		return nil
	}
	return r.update(func(st *state.State) {
		if st.InPlace.Services == nil {
			st.InPlace.Services = map[string]state.ServiceRecord{}
		}
		sr := st.InPlace.Services[name]
		sr.Value, sr.ValueAt = id, &now
		st.InPlace.Services[name] = sr
	})
}

func setOf(ps []pair) map[pair]bool {
	m := map[pair]bool{}
	for _, p := range ps {
		m[p] = true
	}
	return m
}

func sortedPairs(m map[pair]bool) []pair {
	out := slices.Collect(maps.Keys(m))
	slices.SortFunc(out, func(a, b pair) int {
		if c := strings.Compare(a.secret, b.secret); c != 0 {
			return c
		}
		return strings.Compare(a.unit, b.unit)
	})
	return out
}
