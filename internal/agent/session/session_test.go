package session_test

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/agent/session"
	"bunkhouse.io/internal/agent/system/fakesystem"
)

// The hook never fails a session.
func TestOpen(t *testing.T) {
	var out, errs bytes.Buffer
	if code := session.Open(context.Background(), session.Env{Stdout: &out, Stderr: &errs, Getenv: func(string) string { return "" }}); code != 0 || out.Len() != 0 || errs.Len() != 0 {
		t.Errorf("exit %d, %q, %q", code, out.String(), errs.String())
	}
}

// A login whose home is in the homes mount that the agent holds back is
// told so, with the server; any other login is told nothing.
func TestHomesDownNotice(t *testing.T) {
	since := time.Date(2026, 12, 19, 2, 41, 7, 0, time.UTC)
	b := accountview.HomesDown{Path: "/shared/home", Server: "files-01", Since: since}.Marshal()
	n := session.HomesDownNotice("/shared/home/sarah", b)
	for _, want := range []string{"/shared/home/sarah is unavailable", "files-01", since.Local().Format("Jan 2 15:04 MST")} {
		if !strings.Contains(n, want) {
			t.Errorf("no %q in %q", want, n)
		}
	}
	for _, home := range []string{"/home/sarah", "/shared/homes/sarah", "/shared/home"} {
		if n := session.HomesDownNotice(home, b); n != "" {
			t.Errorf("%s: %q", home, n)
		}
	}
	if n := session.HomesDownNotice("/shared/home/sarah", []byte("{}")); n != "" {
		t.Errorf("an empty file: %q", n)
	}
}

// The check of the homes mount wakes the agent when it holds the homes back
// because the server does not answer, and only then: a hold because systemd
// gave up on the automount waits for the agent's next tick, which would try
// the homes again at once.
func TestCheckHomes(t *testing.T) {
	m := accountview.HomesMount{Path: "/shared/home", Server: "files-01"}
	for _, c := range []struct {
		label             string
		down, failed      bool
		agent             string
		wantHeld, wantRun bool
	}{
		{"the server answers", false, false, "bunkhoused.service", false, false},
		{"the server does not answer", true, false, "bunkhoused.service", true, true},
		{"systemd gave up on the automount", false, true, "bunkhoused.service", true, false},
		{"no agent to wake", true, false, "", true, false},
	} {
		f := fakesystem.New()
		f.Unreachable = map[string]bool{"files-01": c.down}
		f.Units = map[string]*fakesystem.Unit{"shared-home.automount": {Enabled: true, Active: !c.failed, Failed: c.failed}}
		var ran []string
		run := func(name string, args ...string) ([]byte, int, error) {
			ran = append(ran, strings.Join(append([]string{name}, args...), " "))
			return nil, 0, nil
		}
		session.CheckHomes(f, run, m, c.agent, time.Now())
		_, held := f.Files[accountview.HomesDownFile]
		wantRan := []string(nil)
		if c.wantRun {
			wantRan = []string{"systemctl kill --kill-whom=main --signal=SIGUSR1 bunkhoused.service"}
		}
		if held != c.wantHeld || !slices.Equal(ran, wantRan) {
			t.Errorf("%s: held %v, ran %q", c.label, held, ran)
		}
	}
}
