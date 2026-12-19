package apply_test

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/apply"
	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/identity"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/agent/system/fakesystem"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/sopsfile/agex25519"
)

// The units of these tests: db-root, root-only, is handed to api.service
// and worker@gpu0.service, which run, and to idle.service, which does not.
// worker@.service is a bare template.
var dbUnits = []string{"api.service", "idle.service", "worker@.service", "worker@gpu0.service"}

const (
	apiDropIn    = system.DropInDir + "/api.service.d/bunkhouse-secret-db-root.conf"
	workerDropIn = system.DropInDir + "/worker@gpu0.service.d/bunkhouse-secret-db-root.conf"
)

// servicesHost is a host with a key and the two running services.
func servicesHost(t *testing.T) (*host, *identity.Identity) {
	t.Helper()
	h := newHost(t)
	id := withKey(t, h)
	for _, u := range []string{"api.service", "worker@gpu0.service"} {
		if err := h.fake.StartService(u); err != nil {
			t.Fatal(err)
		}
	}
	return h, id
}

// svcOps keeps the changes to secrets and services.
func svcOps(ops []string) []string {
	return opsWith(ops, "secret ", "unsecret ", "dropin ", "undropin ", "daemon-reload", "restart ")
}

// serial numbers the checkpoints of a test.
var serial int64

// dbCheckpoint is the example with db-root holding value, handed to units
// with restart, encrypted to the recipients; with no units, db-root is
// not in it at all.
func dbCheckpoint(h *host, value string, units []string, restart string, recipients ...string) *core.Checkpoint {
	return h.checkpoint(func(p *outer.Payload, s *verify.Snapshot) {
		serial++
		p.Serial += serial
		if units == nil {
			return
		}
		db := dbRoot
		db.Services, db.Restart = units, restart
		setSecret(s, p, db, seal(h.t, p, db, value, recipients...))
	})
}

func (h *host) svc(unit string) *fakesystem.Service {
	h.t.Helper()
	s, ok := h.fake.Services[unit]
	if !ok {
		h.t.Fatalf("no service %s", unit)
	}
	return s
}

// report returns how each unit of db-root stands, by unit.
func (h *host) report() map[string]apply.UnitReport {
	h.t.Helper()
	all, err := apply.ServicesReport(h.store.State(), h.cp.Snapshot, h.fake)
	if err != nil {
		h.t.Fatal(err)
	}
	out := map[string]apply.UnitReport{}
	for _, s := range all {
		if s.Secret != "db-root" {
			h.t.Errorf("a report of %s", s.Secret)
		}
		for _, u := range s.Units {
			out[u.Unit] = u
		}
	}
	return out
}

func (h *host) wantStates(want map[string]string) {
	h.t.Helper()
	got := h.report()
	for unit, state := range want {
		if got[unit].State != state {
			h.t.Errorf("%s is %q (%s), want %q", unit, got[unit].State, got[unit].Detail, state)
		}
	}
	if len(got) != len(want) {
		h.t.Errorf("report of %d units, want %d: %+v", len(got), len(want), got)
	}
}

func TestServicesHandOff(t *testing.T) {
	h, id := servicesHost(t)
	h.commit(dbCheckpoint(h, "db-v1", dbUnits, "manual", id.AgeRecipient()))
	h.mustReconcile()

	ops := opsWith(h.fake.Ops, "secret db-root", "dropin", "daemon-reload", "restart")
	want := []string{"secret db-root", "dropin api.service db-root", "dropin idle.service db-root", "dropin worker@gpu0.service db-root", "daemon-reload"}
	if !slices.Equal(ops, want) {
		t.Errorf("ops %q, want %q", ops, want)
	}
	if got := string(h.fake.Files[apiDropIn]); got != string(apply.DropIn("db-root")) {
		t.Errorf("the drop-in: %q", got)
	}
	for _, line := range []string{"[Service]\n", "LoadCredential=db-root:/run/bunkhouse/secrets/db-root\n", "ExecStartPre=/usr/bin/test -f %d/db-root\n"} {
		if !strings.Contains(string(apply.DropIn("db-root")), line) {
			t.Errorf("the drop-in lacks %q", line)
		}
	}
	if _, ok := h.fake.Files[system.DropInDir+"/worker@.service.d/bunkhouse-secret-db-root.conf"]; ok {
		t.Error("a drop-in for a bare template")
	}
	// Both were running before the hand-off: stale, and with restart:
	// manual nothing restarts them.
	h.wantStates(map[string]string{"api.service": apply.UnitStale, "worker@gpu0.service": apply.UnitStale,
		"idle.service": apply.UnitHanded, "worker@.service": apply.UnitNotHanded})
	if r := h.report()["api.service"]; r.Fix != "systemctl restart api.service" {
		t.Errorf("the fix: %q", r.Fix)
	}
	if r := h.report()["worker@.service"]; !strings.Contains(r.Detail, "worker@gpu0.service") {
		t.Errorf("the template: %q", r.Detail)
	}
	if h.svc("api.service").Starts != 1 {
		t.Error("api.service was restarted")
	}

	// The admin restarts it: it has the value, and is no longer stale.
	if err := h.fake.TryRestart("api.service"); err != nil {
		t.Fatal(err)
	}
	if got := string(h.svc("api.service").Creds["db-root"]); got != "db-v1" {
		t.Errorf("api.service has %q", got)
	}
	h.wantStates(map[string]string{"api.service": apply.UnitHanded, "worker@gpu0.service": apply.UnitStale,
		"idle.service": apply.UnitHanded, "worker@.service": apply.UnitNotHanded})

	// A unit not running is never started.
	if _, ok := h.fake.Services["idle.service"]; ok {
		t.Error("idle.service was started")
	}

	// A second reconcile changes nothing.
	n := len(h.fake.Ops)
	h.mustReconcile()
	if ops := svcOps(h.fake.Ops[n:]); len(ops) != 0 {
		t.Errorf("a second reconcile: %q", ops)
	}
}

func TestServicesNewValue(t *testing.T) {
	h, id := servicesHost(t)
	h.commit(dbCheckpoint(h, "db-v1", dbUnits, "manual", id.AgeRecipient()))
	h.mustReconcile()
	for _, u := range []string{"api.service", "worker@gpu0.service"} {
		h.fake.TryRestart(u)
	}
	h.wantStates(map[string]string{"api.service": apply.UnitHanded, "worker@gpu0.service": apply.UnitHanded,
		"idle.service": apply.UnitHanded, "worker@.service": apply.UnitNotHanded})

	// The same value for other recipients is not a new value.
	other, err := agex25519.Generate()
	if err != nil {
		t.Fatal(err)
	}
	h.commit(dbCheckpoint(h, "db-v1", dbUnits, "manual", id.AgeRecipient(), other.Recipient()))
	n := len(h.fake.Ops)
	h.mustReconcile()
	if ops := svcOps(h.fake.Ops[n:]); !slices.Equal(ops, []string{"secret db-root"}) {
		t.Errorf("ops %q", ops)
	}
	h.wantStates(map[string]string{"api.service": apply.UnitHanded, "worker@gpu0.service": apply.UnitHanded,
		"idle.service": apply.UnitHanded, "worker@.service": apply.UnitNotHanded})

	// restart: manual: a new value is reported, and nothing restarts.
	h.commit(dbCheckpoint(h, "db-v2", dbUnits, "manual", id.AgeRecipient()))
	n = len(h.fake.Ops)
	h.mustReconcile()
	if ops := svcOps(h.fake.Ops[n:]); !slices.Equal(ops, []string{"secret db-root"}) {
		t.Errorf("ops %q", ops)
	}
	h.wantStates(map[string]string{"api.service": apply.UnitStale, "worker@gpu0.service": apply.UnitStale,
		"idle.service": apply.UnitHanded, "worker@.service": apply.UnitNotHanded})
	if got := string(h.svc("api.service").Creds["db-root"]); got != "db-v1" {
		t.Errorf("api.service has %q", got)
	}

	// restart: auto: each stale unit that runs is restarted once, and
	// gets the value; one that does not run is not started.
	h.commit(dbCheckpoint(h, "db-v3", dbUnits, "auto", id.AgeRecipient()))
	n = len(h.fake.Ops)
	h.mustReconcile()
	want := []string{"secret db-root", "restart api.service", "restart worker@gpu0.service"}
	if ops := svcOps(h.fake.Ops[n:]); !slices.Equal(ops, want) {
		t.Errorf("ops %q, want %q", ops, want)
	}
	for _, u := range []string{"api.service", "worker@gpu0.service"} {
		if got := string(h.svc(u).Creds["db-root"]); got != "db-v3" {
			t.Errorf("%s has %q", u, got)
		}
	}
	if _, ok := h.fake.Services["idle.service"]; ok {
		t.Error("idle.service was started")
	}
	h.wantStates(map[string]string{"api.service": apply.UnitHanded, "worker@gpu0.service": apply.UnitHanded,
		"idle.service": apply.UnitHanded, "worker@.service": apply.UnitNotHanded})
	n = len(h.fake.Ops)
	h.mustReconcile()
	if ops := svcOps(h.fake.Ops[n:]); len(ops) != 0 {
		t.Errorf("a second reconcile: %q", ops)
	}

	// A restart that fails is reported, and not tried again: here
	// systemctl fails and the unit goes on with the old value.
	h.fake.Fail = map[string]error{"restart api.service": errors.New("job timed out")}
	h.commit(dbCheckpoint(h, "db-v4", dbUnits, "auto", id.AgeRecipient()))
	if err := h.reconcile(); err == nil || !strings.Contains(err.Error(), "restart api.service") {
		t.Errorf("the failed restart: %v", err)
	}
	h.wantStates(map[string]string{"api.service": apply.UnitRestartFailed, "worker@gpu0.service": apply.UnitHanded,
		"idle.service": apply.UnitHanded, "worker@.service": apply.UnitNotHanded})
	if r := h.report()["api.service"]; !strings.Contains(r.Detail, "job timed out") || r.Fix != "systemctl restart api.service" {
		t.Errorf("the report: %+v", r)
	}
	// A change that fails is counted and not recorded.
	n, ops := h.fake.Changes(), len(h.fake.Ops)
	h.mustReconcile()
	if tried := (h.fake.Changes() - n) - (len(h.fake.Ops) - ops); tried != 0 {
		t.Errorf("the failed restart was tried again: %d times", tried)
	}
	h.fake.Fail = nil

	// A unit that fails as it restarts is restarted once, and shows as
	// failed.
	h.svc("worker@gpu0.service").FailStart = true
	h.commit(dbCheckpoint(h, "db-v5", dbUnits, "auto", id.AgeRecipient()))
	if err := h.reconcile(); err == nil {
		t.Error("no error for the unit that failed")
	}
	if s := h.svc("worker@gpu0.service"); !s.Failed || s.Starts != 5 {
		t.Errorf("worker@gpu0.service: %+v", s)
	}
	h.wantStates(map[string]string{"api.service": apply.UnitHanded, "worker@gpu0.service": apply.UnitFailed,
		"idle.service": apply.UnitHanded, "worker@.service": apply.UnitNotHanded})
	h.mustReconcile()
	if s := h.svc("worker@gpu0.service"); s.Starts != 5 {
		t.Errorf("worker@gpu0.service was started again: %d", s.Starts)
	}
}

func TestServicesWithdrawn(t *testing.T) {
	h, id := servicesHost(t)
	h.commit(dbCheckpoint(h, "db-v1", dbUnits, "manual", id.AgeRecipient()))
	h.mustReconcile()
	for _, u := range []string{"api.service", "worker@gpu0.service"} {
		h.fake.TryRestart(u)
	}

	// api.service leaves the list: its drop-in goes, systemd is reloaded,
	// and it is restarted although restart is manual, so that it loses
	// its copy. worker@gpu0.service keeps it.
	h.commit(dbCheckpoint(h, "db-v1", []string{"idle.service", "worker@gpu0.service"}, "manual", id.AgeRecipient()))
	n := len(h.fake.Ops)
	h.mustReconcile()
	want := []string{"undropin api.service db-root", "daemon-reload", "restart api.service"}
	if ops := svcOps(h.fake.Ops[n:]); !slices.Equal(ops, want) {
		t.Errorf("ops %q, want %q", ops, want)
	}
	if s := h.svc("api.service"); !s.Active || s.Creds["db-root"] != nil {
		t.Errorf("api.service: %+v", s)
	}
	if got := string(h.svc("worker@gpu0.service").Creds["db-root"]); got != "db-v1" {
		t.Errorf("worker@gpu0.service has %q", got)
	}
	if _, ok := h.store.State().InPlace.Services["db-root"].Units["api.service"]; ok {
		t.Error("api.service still has a record after its restart")
	}
	h.wantStates(map[string]string{"worker@gpu0.service": apply.UnitHanded, "idle.service": apply.UnitHanded})

	// The secret is withdrawn: the drop-ins go before the file, systemd is
	// reloaded once, and the unit that runs is restarted; the one that
	// does not is not started.
	h.commit(dbCheckpoint(h, "", nil, "", id.AgeRecipient()))
	n = len(h.fake.Ops)
	h.mustReconcile()
	want = []string{"undropin idle.service db-root", "undropin worker@gpu0.service db-root", "daemon-reload",
		"restart worker@gpu0.service", "unsecret db-root"}
	if ops := opsWith(h.fake.Ops[n:], "undropin", "daemon-reload", "restart", "unsecret", "dropin"); !slices.Equal(ops, want) {
		t.Errorf("ops %q, want %q", ops, want)
	}
	if s := h.svc("worker@gpu0.service"); !s.Active || s.Creds["db-root"] != nil {
		t.Errorf("worker@gpu0.service: %+v", s)
	}
	if _, ok := h.fake.Services["idle.service"]; ok {
		t.Error("idle.service was started")
	}
	if dropIns, _ := h.fake.DropIns(); len(dropIns) != 0 {
		t.Errorf("drop-ins left: %v", dropIns)
	}
	if svc := h.store.State().InPlace.Services; len(svc) != 0 {
		t.Errorf("records left: %+v", svc)
	}
	if got := h.report(); len(got) != 0 {
		t.Errorf("a report: %+v", got)
	}
}

// A unit that fails once it has lost the secret is restarted once and
// shows as failed until it is not.
func TestServicesWithdrawnUnitFails(t *testing.T) {
	h, id := servicesHost(t)
	h.commit(dbCheckpoint(h, "db-v1", dbUnits, "auto", id.AgeRecipient()))
	h.mustReconcile()
	h.svc("api.service").FailStart = true
	h.commit(dbCheckpoint(h, "", nil, "", id.AgeRecipient()))
	if err := h.reconcile(); err == nil {
		t.Error("no error for the unit that failed")
	}
	if s := h.svc("api.service"); !s.Failed || s.Starts != 3 {
		t.Errorf("api.service: %+v", s)
	}
	h.wantStates(map[string]string{"api.service": apply.UnitFailed})
	h.mustReconcile()
	if s := h.svc("api.service"); s.Starts != 3 {
		t.Errorf("api.service was started again: %d", s.Starts)
	}
	h.wantStates(map[string]string{"api.service": apply.UnitFailed})
	// The admin sees to it; the record goes.
	h.fake.StopService("api.service")
	h.mustReconcile()
	if svc := h.store.State().InPlace.Services; len(svc) != 0 {
		t.Errorf("records left: %+v", svc)
	}
}

// TestServicesCrash crashes the agent in place of each change of a
// reconcile, and once just after each change (before the agent records
// it), restarts it from what is on disk, and checks that it ends where it
// would have without the crash: that a unit owed a restart was restarted
// exactly once, and no unit twice.
func TestServicesCrash(t *testing.T) {
	running := []string{"api.service", "worker@gpu0.service"}
	scenarios := []struct {
		name string
		// next is the checkpoint the reconcile under test applies, after
		// the services were handed db-v1 and restarted by hand.
		next  func(h *host, id *identity.Identity) *core.Checkpoint
		check func(t *testing.T, h *host)
	}{
		{"the secret withdrawn", func(h *host, id *identity.Identity) *core.Checkpoint {
			return dbCheckpoint(h, "", nil, "", id.AgeRecipient())
		}, func(t *testing.T, h *host) {
			for _, u := range running {
				if s := h.svc(u); s.Starts != 3 || !s.Active || s.Creds["db-root"] != nil {
					t.Errorf("%s: %+v", u, s)
				}
			}
			if dropIns, _ := h.fake.DropIns(); len(dropIns) != 0 {
				t.Errorf("drop-ins left: %v", dropIns)
			}
			if _, ok := h.fake.Files[dbPath]; ok {
				t.Error("the secret is left")
			}
			if svc := h.store.State().InPlace.Services; len(svc) != 0 {
				t.Errorf("records left: %+v", svc)
			}
		}},
		{"a new value with restart: auto, and a unit added", func(h *host, id *identity.Identity) *core.Checkpoint {
			if err := h.fake.StartService("new.service"); err != nil {
				h.t.Fatal(err)
			}
			return dbCheckpoint(h, "db-v2", append([]string{"new.service"}, dbUnits...), "auto", id.AgeRecipient())
		}, func(t *testing.T, h *host) {
			for _, u := range append([]string{"new.service"}, running...) {
				want := 3
				if u == "new.service" {
					want = 2
				}
				if s := h.svc(u); s.Starts != want || !s.Active || string(s.Creds["db-root"]) != "db-v2" {
					t.Errorf("%s: %+v", u, s)
				}
			}
			h.wantStates(map[string]string{"api.service": apply.UnitHanded, "worker@gpu0.service": apply.UnitHanded,
				"new.service": apply.UnitHanded, "idle.service": apply.UnitHanded, "worker@.service": apply.UnitNotHanded})
		}},
	}
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			setup := func(t *testing.T) (*host, *core.Checkpoint) {
				h, id := servicesHost(t)
				h.commit(dbCheckpoint(h, "db-v1", dbUnits, "manual", id.AgeRecipient()))
				h.mustReconcile()
				for _, u := range running {
					h.fake.TryRestart(u)
				}
				return h, sc.next(h, id)
			}
			h, next := setup(t)
			base := h.fake.Changes()
			h.commit(next)
			h.mustReconcile()
			steps := h.fake.Changes() - base
			sc.check(t, h)

			for k := 1; k <= steps; k++ {
				for _, after := range []bool{false, true} {
					t.Run(fmt.Sprintf("crash at %d, after it: %v", k, after), func(t *testing.T) {
						h, next := setup(t)
						h.commit(next)
						crashed := ""
						if after {
							at := h.fake.Changes() + k
							h.fake.After = func(f *fakesystem.Fake, op string) {
								if f.Changes() == at {
									panic(fakesystem.Crash{Op: op})
								}
							}
						} else {
							h.fake.CrashAt = h.fake.Changes() + k
						}
						func() {
							defer func() {
								if r := recover(); r != nil {
									c, ok := r.(fakesystem.Crash)
									if !ok {
										panic(r)
									}
									crashed = c.Op
								}
							}()
							h.reconcile()
						}()
						h.fake.CrashAt, h.fake.After = 0, nil
						if crashed == "" {
							t.Fatal("no crash")
						}
						// A crash between the removal and the restart
						// leaves the restart owed in the records.
						if crashed == "restart api.service" && !after && sc.name == "the secret withdrawn" {
							rec := h.store.State().InPlace.Services["db-root"].Units["api.service"]
							if rec.Status != state.Withdrawing || rec.Owed == nil || rec.Tried {
								t.Errorf("after the crash at %s: %+v", crashed, rec)
							}
						}
						h.reopen()
						h.mustReconcile()
						h.mustReconcile()
						sc.check(t, h)
					})
				}
			}
		})
	}
}

func TestServicesReboot(t *testing.T) {
	h, id := servicesHost(t)
	h.commit(dbCheckpoint(h, "db-v1", dbUnits, "manual", id.AgeRecipient()))
	h.mustReconcile()
	for _, u := range []string{"api.service", "worker@gpu0.service"} {
		h.fake.TryRestart(u)
	}

	// After a reboot the units started before the agent delivered the
	// secret, with no drop-in: they have no copy, and are stale.
	h.fake.Reboot()
	if s := h.svc("api.service"); !s.Active || s.Creds["db-root"] != nil {
		t.Fatalf("api.service after the reboot: %+v", s)
	}
	h.wantStates(map[string]string{"api.service": apply.UnitNotHanded, "worker@gpu0.service": apply.UnitNotHanded,
		"idle.service": apply.UnitNotHanded, "worker@.service": apply.UnitNotHanded})
	n := len(h.fake.Ops)
	h.mustReconcile()
	want := []string{"secret db-root", "dropin api.service db-root", "dropin idle.service db-root", "dropin worker@gpu0.service db-root", "daemon-reload"}
	if ops := svcOps(h.fake.Ops[n:]); !slices.Equal(ops, want) {
		t.Errorf("ops %q, want %q", ops, want)
	}
	h.wantStates(map[string]string{"api.service": apply.UnitStale, "worker@gpu0.service": apply.UnitStale,
		"idle.service": apply.UnitHanded, "worker@.service": apply.UnitNotHanded})

	// With restart: auto they are restarted.
	h.commit(dbCheckpoint(h, "db-v1", dbUnits, "auto", id.AgeRecipient()))
	n = len(h.fake.Ops)
	h.mustReconcile()
	want = []string{"restart api.service", "restart worker@gpu0.service"}
	if ops := svcOps(h.fake.Ops[n:]); !slices.Equal(ops, want) {
		t.Errorf("ops %q, want %q", ops, want)
	}
	if got := string(h.svc("api.service").Creds["db-root"]); got != "db-v1" {
		t.Errorf("api.service has %q", got)
	}

	// A unit that leaves the list during a reboot is not restarted for it:
	// its drop-in went with the boot.
	h.fake.Reboot()
	h.commit(dbCheckpoint(h, "db-v1", []string{"worker@gpu0.service"}, "manual", id.AgeRecipient()))
	n = len(h.fake.Ops)
	h.mustReconcile()
	if ops := opsWith(h.fake.Ops[n:], "restart", "undropin"); len(ops) != 0 {
		t.Errorf("ops %q", ops)
	}
	h.wantStates(map[string]string{"worker@gpu0.service": apply.UnitStale})
}

func TestServicesTakeAway(t *testing.T) {
	h, id := servicesHost(t)
	h.commit(dbCheckpoint(h, "db-v1", []string{"api.service"}, "manual", id.AgeRecipient()))
	h.mustReconcile()

	// The checkpoint goes stale: a unit added to the list is not handed
	// the secret; the one that had it keeps it.
	h.commit(dbCheckpoint(h, "db-v1", []string{"api.service", "worker@gpu0.service"}, "manual", id.AgeRecipient()))
	h.wall = issued + 8*24*3600
	n := len(h.fake.Ops)
	h.mustReconcile()
	if ops := opsWith(h.fake.Ops[n:], "dropin", "undropin", "restart"); len(ops) != 0 {
		t.Errorf("ops %q", ops)
	}
	h.wantStates(map[string]string{"api.service": apply.UnitStale, "worker@gpu0.service": apply.UnitNotHanded})
	if _, ok := h.fake.Files[apiDropIn]; !ok {
		t.Error("api.service lost its drop-in")
	}
	if _, ok := h.fake.Files[workerDropIn]; ok {
		t.Error("worker@gpu0.service got a drop-in")
	}
}

func TestServicesWithoutSystemd(t *testing.T) {
	h, id := servicesHost(t)
	h.fake.NoSystemd = true
	h.commit(dbCheckpoint(h, "db-v1", dbUnits, "auto", id.AgeRecipient()))
	h.mustReconcile()
	if got := string(h.fake.Files[dbPath]); got != "db-v1" {
		t.Errorf("db-root holds %q", got)
	}
	if ops := opsWith(h.fake.Ops, "dropin", "daemon-reload", "restart"); len(ops) != 0 {
		t.Errorf("ops %q", ops)
	}
	h.wantStates(map[string]string{"api.service": apply.UnitNotHanded, "worker@gpu0.service": apply.UnitNotHanded,
		"idle.service": apply.UnitNotHanded, "worker@.service": apply.UnitNotHanded})
}

// A drop-in of the agent's that it has no record of is withdrawn, and the
// unit restarted, as one it wrote.
func TestServicesStrayDropIn(t *testing.T) {
	h, id := servicesHost(t)
	h.commit(dbCheckpoint(h, "db-v1", []string{"api.service"}, "manual", id.AgeRecipient()))
	h.fake.Files[system.DropInDir+"/worker@gpu0.service.d/bunkhouse-secret-old.conf"] = apply.DropIn("old")
	h.mustReconcile()
	if ops := opsWith(h.fake.Ops, "undropin", "restart"); !slices.Equal(ops, []string{"undropin worker@gpu0.service old", "restart worker@gpu0.service"}) {
		t.Errorf("ops %q", ops)
	}
}

func TestHandOff(t *testing.T) {
	for _, ok := range []string{"api.service", "worker@gpu0.service", "a:b.service"} {
		if yes, why := apply.HandOff(ok); !yes {
			t.Errorf("%s: %s", ok, why)
		}
	}
	for _, bad := range []string{"worker@.service", "-x.service", "x.socket"} {
		if yes, _ := apply.HandOff(bad); yes {
			t.Errorf("%s is handed", bad)
		}
	}
}
