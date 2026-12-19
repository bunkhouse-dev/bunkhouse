package apply

import (
	"maps"
	"slices"

	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/agent/verify"
)

// The states of a unit in bunkhouse status. C3, "Services": "bunkhouse
// status lists each secret's units as handed, stale, restart owed, restart
// failed or failed".
const (
	UnitHanded        = "handed"
	UnitStale         = "stale"
	UnitRestartOwed   = "restart owed"
	UnitRestartFailed = "restart failed"
	UnitFailed        = "failed"
	UnitLost          = "lost the secret"
	UnitNotHanded     = "not handed"
)

// UnitReport is how one unit stands with one secret.
type UnitReport struct {
	Unit  string `json:"unit"`
	State string `json:"state"`

	// Detail says more, and Fix is the command that puts it right, when
	// there is one.
	Detail string `json:"detail,omitempty"`
	Fix    string `json:"fix,omitempty"`
}

// SecretServices is one secret's units.
type SecretServices struct {
	Secret  string       `json:"secret"`
	Restart string       `json:"restart"`
	Units   []UnitReport `json:"units"`
}

// ServicesReport says how each unit stands with each secret the host
// hands to services, or has a record of: the secrets delivered here whose
// entries in the checkpoint list services, and those whose units lost them
// and have a restart owed or have failed since. It asks systemd how each
// unit stands now, so that a unit restarted by hand is no longer stale.
// snap is the checkpoint's snapshot, or nil.
func ServicesReport(st state.State, snap *verify.Snapshot, sys system.Systemd) ([]SecretServices, error) {
	entries := map[string][]string{}
	restart := map[string]string{}
	if snap != nil {
		for _, s := range snap.Secrets {
			entries[s.Name], restart[s.Name] = s.Services, s.Restart
		}
	}
	names := map[string]bool{}
	for name, rec := range st.InPlace.Secrets {
		if len(entries[name]) > 0 && rec.Status != state.Withdrawing {
			names[name] = true
		}
	}
	for name, sr := range st.InPlace.Services {
		if len(sr.Units) > 0 {
			names[name] = true
		}
	}
	if len(names) == 0 {
		return nil, nil
	}
	running := sys.SystemdRunning()
	var boot string
	if running {
		b, _, err := sys.Clock()
		if err != nil {
			return nil, err
		}
		boot = b
	}
	var out []SecretServices
	for _, name := range slices.Sorted(maps.Keys(names)) {
		sr := st.InPlace.Services[name]
		s := SecretServices{Secret: name, Restart: restart[name]}
		if s.Restart == "" {
			s.Restart = "manual"
		}
		units := map[string]bool{}
		for _, u := range entries[name] {
			units[u] = true
		}
		for u := range sr.Units {
			units[u] = true
		}
		rec, delivered := st.InPlace.Secrets[name]
		delivered = delivered && rec.Status == state.Done
		for _, unit := range slices.Sorted(maps.Keys(units)) {
			ur, err := unitReport(sys, running, boot, sr, unit, delivered)
			if err != nil {
				return nil, err
			}
			s.Units = append(s.Units, ur)
		}
		out = append(out, s)
	}
	return out, nil
}

// unitReport says how one unit stands with one secret.
func unitReport(sys system.Systemd, running bool, boot string, sr state.ServiceRecord, unit string, delivered bool) (UnitReport, error) {
	r := UnitReport{Unit: unit}
	rec, hasRec := sr.Units[unit]
	restart := "systemctl restart " + unit
	inspect := "systemctl status " + unit
	if !hasRec {
		r.State = UnitNotHanded
		if ok, why := HandOff(unit); !ok {
			r.Detail = why
		} else if !running {
			r.Detail = "systemd does not run on this host"
		} else if !delivered {
			r.Detail = "the secret is not delivered on this host"
		} else {
			r.Detail = "the agent hands it at its next reconcile, unless the host is in take-away mode"
		}
		return r, nil
	}
	if !running {
		r.State, r.Detail = UnitNotHanded, "systemd does not run on this host"
		return r, nil
	}
	if rec.Status == state.Entered {
		r.State, r.Detail = UnitNotHanded, "the agent is writing its drop-in"
		return r, nil
	}
	u, err := sys.UnitStatus(unit)
	if err != nil {
		return UnitReport{}, err
	}
	switch rec.Status {
	case state.Done:
		since := currentSince(sr, rec, boot)
		switch {
		case since == nil:
			r.State, r.Detail = UnitNotHanded, "not since the host started; the agent hands it at its next reconcile"
		case u.ActiveState == "failed":
			r.State, r.Detail, r.Fix = UnitFailed, "it is handed the secret and has failed", inspect
		case !u.Running():
			r.State, r.Detail = UnitHanded, "it is not running, and takes the current value when it starts"
		case u.Started < since.USec && rec.RestartedFor != nil && *rec.RestartedFor == *since && rec.RestartFailed != "":
			r.State, r.Detail, r.Fix = UnitRestartFailed, "it runs on an older value, and the agent's restart failed: "+rec.RestartFailed, restart
		case u.Started < since.USec:
			r.State, r.Detail, r.Fix = UnitStale, "it was started before the current value and runs on an older one, or none", restart
		default:
			r.State = UnitHanded
		}
	default:
		stale := u.Running() && rec.Owed != nil && rec.Owed.Boot == boot && u.Started < rec.Owed.USec
		switch {
		case rec.Owed == nil || stale && !rec.Tried:
			r.State, r.Detail = UnitRestartOwed, "it lost the secret, and the agent restarts it so that it loses its copy"
		case stale:
			r.State, r.Detail, r.Fix = UnitRestartFailed, "it lost the secret and still runs with its copy; the agent's restart failed: "+rec.RestartFailed, restart
		case u.ActiveState == "failed":
			r.State, r.Detail, r.Fix = UnitFailed, "it lost the secret, was restarted and has failed since", inspect
		default:
			r.State, r.Detail = UnitLost, "it was restarted without it"
		}
	}
	return r, nil
}
