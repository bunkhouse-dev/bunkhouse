package agent

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/apply"
	"bunkhouse.io/internal/agent/core"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/system/fakesystem"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/cli/clitest"
)

func TestStatus(t *testing.T) {
	f := fakesystem.New()
	for _, u := range []string{"api.service", "worker@gpu0.service", "old.service"} {
		if err := f.StartService(u); err != nil {
			t.Fatal(err)
		}
	}
	_, now, _ := f.Clock()
	at := func(usec uint64) *state.Moment { return &state.Moment{Boot: "boot-1", USec: usec} }
	st := state.State{
		Checkpoint: &state.Checkpoint{PolicySerial: 18, Serial: 4812, IssuedAt: 1797500100, Snapshot: verify.Snapshot{
			Secrets: []verify.Secret{{Name: "db-root", Services: []string{"api.service", "idle.service", "worker@.service", "worker@gpu0.service"}, Restart: "manual"}},
		}},
		LastReconcile: 1797500200,
		InPlace: state.InPlace{
			Secrets: map[string]state.SecretRecord{"db-root": {Status: state.Done}},
			Services: map[string]state.ServiceRecord{
				"db-root": {Units: map[string]state.UnitRecord{
					"api.service":         {Status: state.Done, Handed: at(now + 1)},
					"idle.service":        {Status: state.Done, Handed: at(now + 1)},
					"worker@gpu0.service": {Status: state.Done, Handed: at(1)},
				}},
				"gone": {Units: map[string]state.UnitRecord{
					"old.service": {Status: state.Withdrawing, Owed: at(now + 1), Tried: true, RestartFailed: "job timed out"},
				}},
			},
		},
	}
	st.Bindings.AddAccount("sarah", 10042)
	if err := f.WriteLimits(10042, apply.LimitsContent(core.UserLimits{MemoryMax: 64 << 30, CPUQuota: 50, TasksMax: 4096})); err != nil {
		t.Fatal(err)
	}
	if err := f.WriteLimits(10107, []byte("[Slice]\nTasksMax=64\n")); err != nil {
		t.Fatal(err)
	}
	d := statusDeps{euid: func() int { return 0 }, state: func() (state.State, error) { return st, nil }, sys: f}
	commands := []cli.Command{statusCommand(d)}

	got := clitest.Run(t, commands, "status")
	if got.Code != 0 || got.Stderr != "" {
		t.Fatalf("%+v", got)
	}
	for _, want := range []string{
		"Bundle: policy serial 18, serial 4812, issued 2026-12-17T09:35:00Z.",
		"Secrets for services:",
		"  db-root (restart: manual)",
		"    api.service          stale: it was started before the current value",
		"                         run: sudo systemctl restart api.service",
		"    idle.service         handed: it is not running",
		"    worker@.service      not handed: it is a template",
		"    worker@gpu0.service  handed\n",
		"  gone (restart: manual)",
		"    old.service  restart failed: it lost the secret and still runs with its copy; the agent's restart failed: job timed out",
		"                 run: sudo systemctl restart old.service",
		"\nPer-person limits:\n  sarah (10042)  memory 64G, 0.5 CPUs, 4096 tasks\n  UID 10107      64 tasks\n",
	} {
		if !strings.Contains(got.Stdout, want) {
			t.Errorf("no %q in\n%s", want, got.Stdout)
		}
	}

	got = clitest.Run(t, commands, "status", "--json")
	var r statusReport
	if err := json.Unmarshal([]byte(got.Stdout), &r); err != nil || got.Code != 0 {
		t.Fatalf("%v %+v", err, got)
	}
	if len(r.Services) != 2 || r.Services[0].Units[0] != (apply.UnitReport{Unit: "api.service", State: apply.UnitStale,
		Detail: "it was started before the current value and runs on an older one, or none", Fix: "systemctl restart api.service"}) {
		t.Errorf("%+v", r.Services)
	}
	if len(r.Limits) != 2 || r.Limits[0] != (apply.AccountLimits{Account: "sarah", UID: 10042, MemoryMax: 64 << 30, CPUQuota: 50, TasksMax: 4096}) {
		t.Errorf("%+v", r.Limits)
	}

	if strings.Contains(got.Stdout, "Tailscale") {
		t.Errorf("a delegated host reports Tailscale SSH: %s", got.Stdout)
	}
	// C3, condition 8, on a protected host.
	protected := st
	protected.Kind = verify.Protected
	d.state = func() (state.State, error) { return protected, nil }
	for _, tt := range []struct {
		on   bool
		err  error
		want string
	}{
		{true, nil, "Tailscale SSH: on. No admin account is active"},
		{false, errors.New("no answer"), "Tailscale SSH: cannot tell whether it is on: no answer."},
		{false, nil, ""},
	} {
		d.tailscaleSSH = func() (bool, error) { return tt.on, tt.err }
		got := clitest.Run(t, []cli.Command{statusCommand(d)}, "status")
		if tt.want == "" && strings.Contains(got.Stdout, "Tailscale") || tt.want != "" &&
			(!strings.Contains(got.Stdout, tt.want) || !strings.Contains(got.Stdout, "run: sudo tailscale set --ssh=false")) {
			t.Errorf("%v %v:\n%s", tt.on, tt.err, got.Stdout)
		}
	}
	d.state = func() (state.State, error) { return st, nil }

	// C3, NFS exports and mounts: what the host keeps, and what is wrong.
	withNFS := st
	withNFS.InPlace.NFS = &state.NFSRecord{
		Exports:       []state.NFSExportRecord{{Name: "projects", Path: "/data/projects", Network: []string{"10.0.0.0/24", "fd00:1::/64"}}},
		ExportsStatus: state.Done,
		Mounts:        map[string]state.NFSMountRecord{"/shared/home": {Unit: "shared-home", What: "files-01:/data/home", Status: state.Done}},
		Problems:      []string{"firewalld is not running here, so the agent opened no port: let TCP port 2049 in from 10.0.0.0/24 in this host's firewall"},
	}
	d.state = func() (state.State, error) { return withNFS, nil }
	got = clitest.Run(t, []cli.Command{statusCommand(d)}, "status")
	for _, want := range []string{
		"NFS:\n  exports /data/projects (projects) to 10.0.0.0/24, fd00:1::/64\n",
		"  mounts files-01:/data/home at /shared/home\n",
		"  problem: firewalld is not running here",
	} {
		if !strings.Contains(got.Stdout, want) {
			t.Errorf("no %q in\n%s", want, got.Stdout)
		}
	}
	if strings.Contains(clitest.Run(t, commands, "status").Stdout, "NFS:") {
		t.Error("a host without NFS shows it")
	}
	d.state = func() (state.State, error) { return st, nil }

	// What the agent refused, and why its last run failed.
	if got := clitest.Run(t, commands, "status"); !strings.Contains(got.Stdout, "The agent refused nothing at its last reconcile.") ||
		strings.Contains(got.Stdout, "last run failed") {
		t.Errorf("nothing refused:\n%s", got.Stdout)
	}
	refused := st
	refused.LastTick = &state.Tick{Error: "fetch: no route to host"}
	refused.Refused = []state.Refusal{
		{What: "account sarah (10042)", Why: "not served: a local account has the name", Fix: "remove or rename that local account (getent passwd sarah shows it)"},
		{Why: "the add-on postgres-roles is switched on for this host and is not on it: it is skipped"},
	}
	d.state = func() (state.State, error) { return refused, nil }
	got = clitest.Run(t, []cli.Command{statusCommand(d)}, "status")
	for _, want := range []string{
		"\nThe last run failed: fetch: no route to host\n  The agent tries again at its next run. More in: sudo journalctl -u bunkhoused\n",
		"\nRefused or held back at the last reconcile:\n" +
			"  account sarah (10042): not served: a local account has the name.\n" +
			"    To fix: remove or rename that local account (getent passwd sarah shows it)\n" +
			"  the add-on postgres-roles is switched on for this host and is not on it: it is skipped.\n",
	} {
		if !strings.Contains(got.Stdout, want) {
			t.Errorf("no %q in\n%s", want, got.Stdout)
		}
	}
	got = clitest.Run(t, []cli.Command{statusCommand(d)}, "status", "--json")
	r = statusReport{}
	if err := json.Unmarshal([]byte(got.Stdout), &r); err != nil || r.LastRunError != "fetch: no route to host" || len(r.Refused) != 2 || r.Refused[0] != refused.Refused[0] {
		t.Errorf("%v %+v", err, r)
	}
	d.state = func() (state.State, error) { return st, nil }

	d.euid = func() int { return 1000 }
	if got := clitest.Run(t, []cli.Command{statusCommand(d)}, "status"); got.Code != 1 || !strings.Contains(got.Stderr, "run sudo bunkhouse status") {
		t.Errorf("not root: %+v", got)
	}
	d.euid = func() int { return 0 }
	d.state = func() (state.State, error) { return state.State{}, errors.New("this host is not enrolled") }
	if got := clitest.Run(t, []cli.Command{statusCommand(d)}, "status"); got.Code != 1 || !strings.Contains(got.Stderr, "not enrolled") {
		t.Errorf("not enrolled: %+v", got)
	}
	d.state = func() (state.State, error) { return state.State{}, nil }
	if got := clitest.Run(t, []cli.Command{statusCommand(d)}, "status"); got.Code != 0 || !strings.Contains(got.Stdout, "No secret is handed to a service") {
		t.Errorf("nothing: %+v", got)
	}
	f.NoSystemd = true
	if got := clitest.Run(t, []cli.Command{statusCommand(d)}, "status"); got.Code != 0 || !strings.Contains(got.Stdout, "No per-person limit is set on this host.") {
		t.Errorf("nothing: %+v", got)
	}
}
