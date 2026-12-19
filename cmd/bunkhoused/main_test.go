package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/enroll"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/agent/verify/verifytest"
)

func TestArguments(t *testing.T) {
	tests := []struct {
		name string
		args []string
		euid uint32
		code int
		want string
	}{
		{"an unknown option", []string{"--frobnicate"}, 0, 2, "flag provided but not defined"},
		{"an argument", []string{"run"}, 0, 2, `unexpected argument "run"`},
		{"not root", nil, 1000, 1, "must run as root"},
		{"no configuration", []string{"-config", "/nonexistent/agent.json"}, 0, 1, "no such file"},
		{"help, not root", []string{"-h"}, 1000, 0, "-once"},
		{"enroll help, not root", []string{"enroll", "--help"}, 1000, 0, "-anchor"},
		{"unenroll help, not root", []string{"unenroll", "-h"}, 1000, 0, "Usage"},
		{"tick help, not root", []string{"tick", "-h"}, 1000, 0, "-wait"},
		{"enroll, not root", []string{"enroll", "-anchor", "a", "-bundle", "/b", "-kind", "delegated"}, 1000, 1, "must run as root"},
		{"enroll without a kind", []string{"enroll", "-anchor", "a", "-bundle", "/b"}, 0, 2, "-kind is required"},
		{"enroll with another kind", []string{"enroll", "-anchor", "a", "-bundle", "/b", "-kind", "trusted"}, 0, 2, "-kind is required"},
		{"tick, not root", []string{"tick"}, 1000, 1, "must run as root"},
		{"session-open, not root", []string{"session-open"}, 1000, 0, ""},
		{"session-open with an argument", []string{"session-open", "--x"}, 1000, 0, "flag provided but not defined"},
		{"secret reseal, not root", []string{"secret", "reseal", "hf-token", "--snapshot", "sha256:x"}, 1000, 1, "must run as root"},
		{"secret reseal without a snapshot", []string{"secret", "reseal", "hf-token"}, 0, 2, "usage: bunkhoused secret reseal"},
		{"secret reseal without a name", []string{"secret", "reseal", "--snapshot", "sha256:x"}, 0, 2, "usage: bunkhoused secret reseal"},
		{"secret reseal, no configuration", []string{"secret", "reseal", "hf-token", "--snapshot", "sha256:x", "-config", "/nonexistent/agent.json"}, 0, 1, "no such file"},
		{"secret reseal help, not root", []string{"secret", "reseal", "-h"}, 1000, 0, "-snapshot"},
		{"secret, no subcommand", []string{"secret"}, 0, 2, "usage: bunkhoused secret reseal"},
		{"clear-binding, not root", []string{"clear-binding", "account", "sarah"}, 1000, 1, "must run as root"},
		{"clear-binding help, not root", []string{"clear-binding", "-h"}, 1000, 0, "account NAME"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stderr bytes.Buffer
			code := run(context.Background(), tt.args, io.Discard, &stderr, tt.euid)
			if code != tt.code || !strings.Contains(stderr.String(), tt.want) {
				t.Errorf("exit code %d, standard error %q; want %d and %q", code, stderr.String(), tt.code, tt.want)
			}
		})
	}
}

// TestServe starts the agent of this build on a configuration it can load.
// The bundle file is missing, so the tick fails to fetch, and the
// reconcile, with no checkpoint, changes nothing on the host.
func TestServe(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "agent.json")
	content := `{"anchor":"bha1:org-7f3k2m9xq4:3:` + strings.Repeat("0", 64) + `:18:` + strings.Repeat("1", 64) +
		`","host_key":"` + verifytest.HostKey("dev-1") + `","source":{"type":"file","path":"` + filepath.Join(dir, "bundle.json") +
		`"},"state_dir":"` + filepath.Join(dir, "state") + `","tick":"1h"}`
	if err := os.WriteFile(cfg, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	owner := uint32(os.Getuid())

	// The agent refuses to start without records, which enrollment makes.
	var stderr bytes.Buffer
	if code := serve(context.Background(), cfg, true, &stderr, owner); code != 1 || !strings.Contains(stderr.String(), "no state.json") {
		t.Errorf("no records: exit code %d, standard error %q", code, stderr.String())
	}
	stderr.Reset()
	if s, err := state.Create(filepath.Join(dir, "state"), owner); err != nil {
		t.Fatal(err)
	} else {
		s.Close()
	}

	if code := serve(context.Background(), cfg, true, &stderr, owner); code != 1 || !strings.Contains(stderr.String(), "fetch") {
		t.Errorf("exit code %d, standard error %q", code, stderr.String())
	}
	if strings.Contains(stderr.String(), "time=") {
		t.Error("the log has times")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	stderr.Reset()
	if code := serve(ctx, cfg, false, &stderr, owner); code != 0 {
		t.Errorf("exit code %d, standard error %q", code, stderr.String())
	}

	if code := serve(ctx, cfg, false, &stderr, owner+1); code != 1 {
		t.Errorf("loaded a configuration of another owner")
	}
	if err := os.WriteFile(filepath.Join(dir, "state"), nil, 0o600); err == nil {
		t.Fatal("the state directory is missing")
	}
	other := filepath.Join(dir, "other.json")
	if err := os.WriteFile(other, []byte(strings.Replace(content, filepath.Join(dir, "state"), "/proc/version/state", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := serve(ctx, other, false, &stderr, owner); code != 1 {
		t.Error("started without a state directory")
	}
}

// tick signals the running service and waits until its records show a tick
// that started after the signal; it refuses when the service is not running.
func TestTick(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "agent.json")
	state := filepath.Join(dir, "state")
	os.MkdirAll(state, 0o700)
	content := `{"anchor":"bha1:org-7f3k2m9xq4:3:` + strings.Repeat("0", 64) + `:18:` + strings.Repeat("1", 64) +
		`","host_key":"` + verifytest.HostKey("dev-1") + `","source":{"type":"file","path":"/b"},"state_dir":"` + state + `"}`
	if err := os.WriteFile(cfg, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	configOwner, tickPoll = uint32(os.Getuid()), time.Millisecond
	t.Cleanup(func() { configOwner, tickPoll = 0, 500*time.Millisecond })
	writeTick := func(started int64, failure string) {
		os.WriteFile(filepath.Join(state, "state.json"), []byte(fmt.Sprintf(`{"format":1,"last_completed_reconcile":100,"last_tick":{"started_ns":%d,"error":%q}}`, started, failure)), 0o600)
	}
	writeTick(100, "")
	yes := func() bool { return true }

	var calls []string
	active := 0
	// onKill is what the agent does when it is signalled.
	onKill := func() { writeTick(time.Now().UnixNano(), "") }
	fake := func(args ...string) (int, error) {
		calls = append(calls, strings.Join(args, " "))
		if args[0] == "is-active" {
			return active, nil
		}
		onKill()
		return 0, nil
	}
	var stdout, stderr bytes.Buffer
	if code := tickCommand(context.Background(), []string{"-config", cfg}, &stdout, &stderr, yes, fake); code != 0 || !strings.Contains(stdout.String(), "reconciled at") {
		t.Fatalf("exit %d: %s %s", code, stdout.String(), stderr.String())
	}
	if want := "kill --kill-whom=main --signal=SIGUSR1 bunkhoused.service"; len(calls) != 2 || calls[1] != want {
		t.Errorf("systemctl calls %q", calls)
	}

	onKill = func() {}
	stderr.Reset()
	if code := tickCommand(context.Background(), []string{"-config", cfg, "-wait", "20ms"}, io.Discard, &stderr, yes, fake); code != 1 || !strings.Contains(stderr.String(), "no tick ended") {
		t.Errorf("no tick: exit %d, %s", code, stderr.String())
	}

	active = 3
	stderr.Reset()
	if code := tickCommand(context.Background(), []string{"-config", cfg}, io.Discard, &stderr, yes, fake); code != 1 || !strings.Contains(stderr.String(), "is not running") {
		t.Errorf("service stopped: exit %d, %s", code, stderr.String())
	}
}

// TestReviewAgentM11: tick counts only a tick that started after its
// signal, and reports one that failed as failed, whatever the reconcile's
// time says.
func TestReviewAgentM11(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "agent.json")
	state := filepath.Join(dir, "state")
	os.MkdirAll(state, 0o700)
	content := `{"anchor":"bha1:org-7f3k2m9xq4:3:` + strings.Repeat("0", 64) + `:18:` + strings.Repeat("1", 64) +
		`","host_key":"` + verifytest.HostKey("dev-1") + `","source":{"type":"file","path":"/b"},"state_dir":"` + state + `"}`
	if err := os.WriteFile(cfg, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	configOwner, tickPoll = uint32(os.Getuid()), time.Millisecond
	t.Cleanup(func() { configOwner, tickPoll = 0, 500*time.Millisecond })
	writeTick := func(reconciled, started int64, failure string) {
		os.WriteFile(filepath.Join(state, "state.json"), []byte(fmt.Sprintf(`{"format":1,"last_completed_reconcile":%d,"last_tick":{"started_ns":%d,"error":%q}}`, reconciled, started, failure)), 0o600)
	}
	yes := func() bool { return true }
	run := func(onKill func()) (int, string) {
		writeTick(100, 100, "")
		fake := func(args ...string) (int, error) {
			if args[0] != "is-active" {
				onKill()
			}
			return 0, nil
		}
		var out bytes.Buffer
		code := tickCommand(context.Background(), []string{"-config", cfg, "-wait", "50ms"}, &out, &out, yes, fake)
		return code, out.String()
	}

	// A tick that was running when the signal came ends, and the one the
	// signal causes does not come within the wait.
	before := time.Now().Add(-time.Second).UnixNano()
	if code, out := run(func() { writeTick(200, before, "") }); code != 1 {
		t.Errorf("a tick that started before the signal counted: %d %s", code, out)
	}
	// The tick the signal causes cannot fetch.
	if code, out := run(func() { writeTick(200, time.Now().UnixNano(), "fetch: no route to host") }); code != 1 || !strings.Contains(out, "no route to host") {
		t.Errorf("a failed tick: %d %s", code, out)
	}
	// The reconcile's time is the floor, which a fast tick does not move.
	if code, out := run(func() { writeTick(100, time.Now().UnixNano(), "") }); code != 0 {
		t.Errorf("a tick that left the reconcile's time as it was: %d %s", code, out)
	}
}

func TestEnrollStatus(t *testing.T) {
	for _, tc := range []struct {
		outcome enroll.Outcome
		err     error
		want    int
	}{
		{enroll.Serving, nil, 0},
		{enroll.Waiting, nil, 3},
		{0, errors.New("no"), 1},
		{0, fmt.Errorf("fetch the bundle: %w", enroll.ErrNotAccepted), 4},
	} {
		if got := enrollStatus(tc.outcome, tc.err); got != tc.want {
			t.Errorf("%v %v: %d, want %d", tc.outcome, tc.err, got, tc.want)
		}
	}
}

// The enroller verifies bundles as the agent does, tickets included (step
// 9), so that enrollment does not refuse a bundle the agent accepts.
func TestEnrollerVerifies(t *testing.T) {
	e := newEnroller(io.Discard, io.Discard)
	if _, ok := e.Verifier.Snapshots.(verify.Signed); !ok {
		t.Errorf("snapshots %T", e.Verifier.Snapshots)
	}
	if _, ok := e.Verifier.Tickets.(verify.SignedTickets); !ok {
		t.Errorf("tickets %T", e.Verifier.Tickets)
	}
}

// The enroller's host installs packages with a limit of its own, longer
// than the minute every other program gets.
func TestEnrollerInstallLimit(t *testing.T) {
	h, ok := newEnroller(io.Discard, io.Discard).Host.(system.Host)
	if !ok || h.Install == nil {
		t.Fatalf("host %T, Install set: %v", h, ok && h.Install != nil)
	}
	if system.InstallLimit <= time.Minute {
		t.Errorf("InstallLimit %s", system.InstallLimit)
	}
}

// secret reseal on a host that has accepted no bundle refuses, says why, and
// writes nothing to standard output.
func TestResealRefuses(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "agent.json")
	stateDir := filepath.Join(dir, "state")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	content := `{"anchor":"bha1:org-7f3k2m9xq4:3:` + strings.Repeat("0", 64) + `:18:` + strings.Repeat("1", 64) +
		`","host_key":"` + verifytest.HostKey("dev-1") + `","source":{"type":"file","path":"/b"},"state_dir":"` + stateDir + `"}`
	if err := os.WriteFile(cfg, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	configOwner = uint32(os.Getuid())
	t.Cleanup(func() { configOwner = 0 })
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"secret", "reseal", "models-deploy-key", "--snapshot", "sha256:" + strings.Repeat("1", 64), "-config", cfg}, &stdout, &stderr, 0)
	if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "refused: this host has not accepted a bundle yet") {
		t.Errorf("exit code %d, standard output %q, standard error %q", code, stdout.String(), stderr.String())
	}
}

// clear-binding removes one binding from the records, refuses while the
// records are held, and changes nothing for a binding that is not there.
func TestClearBinding(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "agent.json")
	stateDir := filepath.Join(dir, "state")
	content := `{"anchor":"bha1:org-7f3k2m9xq4:3:` + strings.Repeat("0", 64) + `:18:` + strings.Repeat("1", 64) +
		`","host_key":"` + verifytest.HostKey("dev-1") + `","source":{"type":"file","path":"/b"},"state_dir":"` + stateDir + `"}`
	if err := os.WriteFile(cfg, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	configOwner = uint32(os.Getuid())
	t.Cleanup(func() { configOwner = 0 })
	s, err := state.Create(stateDir, configOwner)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Update(func(st *state.State) error {
		st.Bindings.Accounts = []state.Binding{{Name: "nadia", ID: 60002}, {Name: "sarah", ID: 60001}}
		st.Bindings.Groups = []state.Binding{{Name: "sarah", ID: 60001}}
		st.Bindings.SubIDs = []state.SubIDBinding{{UID: 60001, Start: 1881800704}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	yes := func() bool { return true }
	clear := func(args ...string) (int, string) {
		var out bytes.Buffer
		code := clearBindingCommand(append([]string{"-config", cfg}, args...), &out, &out, yes)
		return code, out.String()
	}

	if code, out := clear("account", "sarah"); code != 1 || !strings.Contains(out, "systemctl stop") {
		t.Errorf("records held: exit %d, %s", code, out)
	}
	s.Close()

	for _, tt := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"account", "sarah"}, 0, "account binding sarah=60001"},
		{[]string{"account", "sarah"}, 0, "nothing changed"},
		{[]string{"subid", "60001"}, 0, "subid binding 60001=1881800704"},
		{[]string{"subid", "sarah"}, 1, "by its UID"},
		{[]string{"user", "sarah"}, 1, "none of them"},
		{[]string{"account"}, 2, "usage"},
	} {
		if code, out := clear(tt.args...); code != tt.code || !strings.Contains(out, tt.want) {
			t.Errorf("%q: exit %d, %s; want %d and %q", tt.args, code, out, tt.code, tt.want)
		}
	}
	st, err := state.Read(stateDir, configOwner)
	if err != nil {
		t.Fatal(err)
	}
	b := st.Bindings
	if len(b.Accounts) != 1 || b.Accounts[0].Name != "nadia" || len(b.Groups) != 1 || len(b.SubIDs) != 0 {
		t.Errorf("bindings after clearing: %+v", b)
	}
}

// -tags takes each tag as NAME or tag:NAME, as bunkhouse machine add does.
func TestEnrollTags(t *testing.T) {
	got := enrollTags(" dev, tag:gpu,,cuda ")
	if want := []string{"tag:dev", "tag:gpu", "tag:cuda"}; !slices.Equal(got, want) {
		t.Errorf("enrollTags = %q, want %q", got, want)
	}
}
