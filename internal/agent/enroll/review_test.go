package enroll_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/daemon"
	"bunkhouse.io/internal/agent/enroll"
	"bunkhouse.io/internal/agent/system/fakesystem"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/authkeys/keyfile"
	"bunkhouse.io/internal/authkeys/table"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/signingtest"
)

// TestReviewLoginpathC1: enrolling again over a drop-in that is already
// the one wanted still reloads sshd: a run that wrote it and stopped
// before the reload, or whose reload failed, must not leave sshd running
// without it while the lookup module serves managed names.
func TestReviewLoginpathC1(t *testing.T) {
	w := newWorld(t)
	if _, err := w.enroll(enroll.Options{}); err != nil {
		t.Fatal(err)
	}
	w.fake.Ops = nil
	if _, err := w.enroll(enroll.Options{}); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(w.fake.Ops, "reload ssh") {
		t.Errorf("sshd was not reloaded: %v", w.fake.Ops)
	}
}

// TestReviewLoginpathH5: an unenrollment whose withdrawal fails keeps the
// agent's configuration and records, so that running it again finishes
// the teardown instead of finding nothing to withdraw.
func TestReviewLoginpathH5(t *testing.T) {
	w := newWorld(t)
	if _, err := w.enroll(enroll.Options{}); err != nil {
		t.Fatal(err)
	}
	id := w.identity()
	w.listHost(id.HostKey(), id.AgeRecipient())
	if got, err := w.enroll(enroll.Options{Wait: time.Minute}); err != nil || got != enroll.Serving {
		t.Fatalf("%v %v", got, err)
	}
	f := w.fake
	f.Running[10042] = true
	f.Stubborn[10042] = true
	if err := w.enroller().Unenroll(); err == nil {
		t.Fatal("an unenrollment whose teardown failed passed")
	}
	if _, err := os.Stat(filepath.Join(w.state, "state.json")); err != nil {
		t.Fatalf("the records are gone after a failed teardown: %v", err)
	}
	f.Stubborn[10042] = false
	f.Ops = nil
	if err := w.enroller().Unenroll(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	if f.Running[10042] || !slices.Contains(f.Ops, "end 10042") {
		t.Errorf("the second run did not finish the teardown: %v", f.Ops)
	}
	if _, err := os.Stat(w.state); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the records are left: %v", err)
	}
	if _, ok := f.Files[enroll.ConfigDir+"/agent.json"]; ok {
		t.Error("the configuration is left")
	}
}

// TestReviewLoginpathH7: enrolling again keeps the host's own settings in
// the agent's configuration: a shorter ttl, the tick and its jitter.
func TestReviewLoginpathH7(t *testing.T) {
	w := newWorld(t)
	if _, err := w.enroll(enroll.Options{}); err != nil {
		t.Fatal(err)
	}
	cfg, err := daemon.ParseConfig(w.fake.Files[w.enroller().ConfigPath])
	if err != nil {
		t.Fatal(err)
	}
	cfg.TTL.Privileged = 3600
	cfg.Tick = daemon.Duration(time.Minute)
	cfg.Jitter = daemon.Duration(10 * time.Second)
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	w.fake.Files[w.enroller().ConfigPath] = b
	if _, err := w.enroll(enroll.Options{}); err != nil {
		t.Fatal(err)
	}
	after, err := daemon.ParseConfig(w.fake.Files[w.enroller().ConfigPath])
	if err != nil {
		t.Fatal(err)
	}
	if after.TTL.Privileged != 3600 || time.Duration(after.Tick) != time.Minute || time.Duration(after.Jitter) != 10*time.Second {
		t.Errorf("enrolling again left ttl %+v, tick %v, jitter %v", after.TTL, after.Tick, after.Jitter)
	}
}

// TestReviewLoginpathH10: a bundle that lists the host but that the agent
// does not come to serve is applied once, not over and over, and the wait
// ends at its deadline.
func TestReviewLoginpathH10(t *testing.T) {
	w := newWorld(t)
	if _, err := w.enroll(enroll.Options{}); err != nil {
		t.Fatal(err)
	}
	id := w.identity()
	w.listHost(id.HostKey(), id.AgeRecipient())
	// The table cannot be written, so the agent never serves the host.
	w.fake.Fail = map[string]error{"replace " + filepath.Dir(table.Path): errors.New("refused")}
	w.fake.Ops = nil
	stops := 0
	w.fake.After = func(f *fakesystem.Fake, op string) {
		if op == "systemctl stop "+enroll.UnitName {
			if stops++; stops > 5 {
				panic("enrollment keeps restarting the agent")
			}
		}
	}
	got, err := w.enroll(enroll.Options{Wait: 10 * time.Minute})
	if err != nil || got != enroll.Waiting {
		t.Fatalf("%v %v\n%s", got, err, w.out.String())
	}
	if stops != 1 {
		t.Errorf("the agent was restarted %d times for one bundle", stops)
	}
}

// TestReviewLoginpathM11: a keys file that a crash left half written, under
// a name that starts with a dot, does not stop unenrollment, and goes with
// its directory.
func TestReviewLoginpathM11(t *testing.T) {
	w := newWorld(t)
	if _, err := w.enroll(enroll.Options{}); err != nil {
		t.Fatal(err)
	}
	tmp := keyfile.Dir + "/.sarah.123456"
	w.fake.Files[tmp] = []byte("half")
	if err := w.enroller().Unenroll(); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	if _, ok := w.fake.Files[tmp]; ok {
		t.Error("the half-written file is left")
	}
}

// TestEnrollProtected: bunkhoused enroll on a protected host reaches
// "serving", on a tag with an admin account and on an admin-only tag that
// serves no account at all. Review finding loginpath H10 stays fixed: the
// bundle is applied once.
func TestEnrollProtected(t *testing.T) {
	for _, c := range []struct {
		name  string
		admin bool
	}{{"with an admin account", true}, {"admin-only, serving nothing", false}} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			if _, err := w.enroll(enroll.Options{Kind: verify.Protected}); err != nil {
				t.Fatal(err)
			}
			id := w.identity()
			key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(id.HostKey(), "ed25519:"))
			if err != nil {
				t.Fatal(err)
			}
			s3 := w.org.NextSnapshot(w.s2, func(s *signing.Snapshot) {
				if c.admin {
					signingtest.AddAdminAccount(s, "tim", 10001, 3)
					signingtest.AddProtectedTag(s, "inference", false, []string{"tim-admin"}, nil)
				} else {
					signingtest.AddProtectedTag(s, "inference", true, nil, nil)
				}
				s.Hosts = append(s.Hosts, signing.SnapshotHost{Name: "inf-2", HostKey: key, AgeRecipient: id.AgeRecipient(), Tags: []string{"inference"}, EnrolledAt: s.SignedAt})
			})
			login := []string{"sarah"}
			if !c.admin {
				login = nil
			}
			if err := os.WriteFile(w.bundle, w.org.Bundle(w.org.ProtectedPayload(t, 8, login, nil, s3, w.s1, w.s2)), 0o644); err != nil {
				t.Fatal(err)
			}
			stops := 0
			w.fake.After = func(f *fakesystem.Fake, op string) {
				if op == "systemctl stop "+enroll.UnitName {
					stops++
				}
			}
			got, err := w.enroll(enroll.Options{Kind: verify.Protected, Wait: 10 * time.Minute})
			if err != nil || got != enroll.Serving {
				t.Fatalf("%v %v\n%s\n%s", got, err, w.out.String(), w.log.String())
			}
			if stops != 1 {
				t.Errorf("the agent was restarted %d times", stops)
			}
			if st := w.records(); st.Kind != verify.Protected {
				t.Errorf("kind %s", st.Kind)
			}
			if c.admin {
				var names []string
				for _, a := range w.accounts() {
					names = append(names, a.Name)
				}
				if !slices.Equal(names, []string{"sarah", "tim-admin"}) {
					t.Errorf("accounts %v", names)
				}
			}
		})
	}
}
