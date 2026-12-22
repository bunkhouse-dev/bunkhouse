package enroll_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/accountview"
	"bunkhouse.io/internal/agent/apply"
	"bunkhouse.io/internal/agent/daemon"
	"bunkhouse.io/internal/agent/enroll"
	"bunkhouse.io/internal/agent/session"
	"bunkhouse.io/internal/agent/source"
	"bunkhouse.io/internal/agent/source/filesource"
	"bunkhouse.io/internal/agent/source/gitsshsource"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/agent/system/fakesystem"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/authkeys/keyfile"
	"bunkhouse.io/internal/authkeys/table"
	"bunkhouse.io/internal/osrelease"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/packaging"
)

const issued = 1797500100

const debianNsswitch = "# /etc/nsswitch.conf\n\npasswd:         files\ngroup:          files\nshadow:         files\ngshadow:        files\n\nhosts:          files dns\n"

// zeros is a reader of zero bytes, so that the identity is the same on
// every run and two hosts can be compared.
type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

// world is a fresh Debian host with Bunkhouse installed, and an
// organisation that publishes bundles to a file.
type world struct {
	t      *testing.T
	org    *verifytest.Org
	s1, s2 verifytest.Snap
	anchor string
	bundle string
	fake   *fakesystem.Fake
	state  string
	wall   int64
	out    bytes.Buffer
	log    bytes.Buffer

	// pam holds the arguments of each run of pam-auth-update.
	pam []string

	// sleeps counts the waits, and onSleep runs at each.
	sleeps  int
	onSleep func(w *world)
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, org: verifytest.NewOrg(t, issued-86400), fake: fakesystem.New(), wall: issued + 3600}
	w.s1 = w.org.FirstSnapshot(issued - 7200)
	w.s2 = w.org.NextSnapshot(w.s1, func(s *signing.Snapshot) { verifytest.AddDelegatedHost(s, "dev-1", "dev") })
	w.anchor = signing.Anchor{OrgID: verifytest.OrgID, Version: 1, RecordHash: w.org.First().Hash, PolicySerial: 1, SnapshotHash: w.s1.Hash}.String()
	w.bundle = filepath.Join(t.TempDir(), "bundle.json")
	w.state = filepath.Join(t.TempDir(), "agent")
	w.publish(7, w.s2, w.s1)

	f := w.fake
	f.Files["/etc/os-release"] = []byte("PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nNAME=\"Debian GNU/Linux\"\nID=debian\n")
	f.Files[enroll.NsswitchPath] = []byte(debianNsswitch)
	f.Files["/etc/ssh/sshd_config"] = []byte("Include /etc/ssh/sshd_config.d/*.conf\nKbdInteractiveAuthentication no\nUsePAM yes\n")
	module, err := enroll.ModulePath(osrelease.Debian, "amd64")
	if err != nil {
		t.Fatal(err)
	}
	f.Dirs = map[string]fs.FileMode{"/": 0o755, "/usr": 0o755, "/usr/libexec": 0o755, "/usr/libexec/bunkhouse": 0o755,
		"/usr/share/pam-configs": 0o755, "/etc/profile.d": 0o755}
	f.Modes = map[string]fs.FileMode{}
	for _, p := range []string{enroll.AgentPath, enroll.KeyLookup, module} {
		f.Files[p] = []byte("a program")
		f.Modes[p] = 0o755
	}
	return w
}

// publish writes a bundle with the given serial whose snapshot is privileged,
// built on the lineage.
func (w *world) publish(serial int64, privileged verifytest.Snap, lineage ...verifytest.Snap) {
	w.t.Helper()
	if err := os.WriteFile(w.bundle, w.org.Bundle(w.org.DelegatedPayload(w.t, serial, privileged, lineage...)), 0o644); err != nil {
		w.t.Fatal(err)
	}
}

// listHost publishes snapshot 3, which lists the host with key hostKey on
// the tag dev.
func (w *world) listHost(hostKey, ageRecipient string) {
	w.t.Helper()
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(hostKey, "ed25519:"))
	if err != nil {
		w.t.Fatal(err)
	}
	s3 := w.org.NextSnapshot(w.s2, func(s *signing.Snapshot) {
		s.Hosts = append(s.Hosts, signing.SnapshotHost{Name: "dev-2", HostKey: key, AgeRecipient: ageRecipient, Tags: []string{"dev"}, EnrolledAt: s.SignedAt})
	})
	w.publish(8, s3, w.s1, w.s2)
}

func (w *world) enroller() *enroll.Enroller {
	v := verify.Verifier{Snapshots: verify.Signed{}, Tickets: verify.SignedTickets{}}
	return &enroll.Enroller{
		Host:     w.fake,
		Out:      &w.out,
		Log:      slog.New(slog.NewTextHandler(&w.log, nil)),
		Verifier: v,
		Rand:     zeros{},
		Clock:    func() time.Time { return time.Unix(w.wall, 0) },
		Sleep: func(ctx context.Context, d time.Duration) error {
			w.sleeps++
			w.wall += int64(d / time.Second)
			if w.onSleep != nil {
				w.onSleep(w)
			}
			return ctx.Err()
		},
		Getenv:     func(string) string { return "" },
		Hostname:   "dev-2.example.internal",
		GOARCH:     "amd64",
		ConfigPath: "/etc/bunkhouse/agent.json",
		StateDir:   w.state,
		StateOwner: uint32(os.Getuid()),
		PAMAuthUpdate: func(args ...string) (int, error) {
			// As pam-auth-update does, in short: the profile's lines go
			// into the session stack, or out of it.
			w.pam = append(w.pam, strings.Join(args, " "))
			if slices.Contains(args, "--enable") {
				var stack []byte
				for _, name := range args[2:] {
					exec := map[string]string{"bunkhouse-homes": "session-open --homes", "bunkhouse-session": "session-open"}[name]
					stack = append(stack, "session\toptional\tpam_exec.so quiet /usr/sbin/bunkhoused "+exec+"\n"...)
				}
				w.fake.Files["/etc/pam.d/common-session"] = stack
			} else {
				delete(w.fake.Files, "/etc/pam.d/common-session")
			}
			return 0, nil
		},
	}
}

func (w *world) enroll(o enroll.Options) (enroll.Outcome, error) {
	w.t.Helper()
	if o.Anchor == "" {
		o.Anchor = w.anchor
	}
	if o.Bundle == "" {
		o.Bundle = w.bundle
	}
	if o.Retry == 0 {
		o.Retry = 15 * time.Second
	}
	if o.Kind == "" {
		o.Kind = verify.Delegated
	}
	return w.enroller().Enroll(context.Background(), o)
}

// changes returns ops without the reloads of sshd, which a run that
// changes nothing still does (installDropIn).
func changes(ops []string) []string {
	return slices.DeleteFunc(slices.Clone(ops), func(op string) bool { return op == "reload ssh" })
}

func (w *world) records() state.State {
	w.t.Helper()
	st, err := state.Read(w.state, uint32(os.Getuid()))
	if err != nil {
		w.t.Fatal(err)
	}
	return st
}

// identity is the identity the host made.
func (w *world) identity() *enroll.Identity {
	w.t.Helper()
	id, err := enroll.ParseIdentity(w.fake.Files[enroll.IdentityPath])
	if err != nil {
		w.t.Fatal(err)
	}
	return id
}

func (w *world) accounts() []table.Account {
	w.t.Helper()
	tb, err := table.Parse(w.fake.Files[table.Path])
	if err != nil {
		w.t.Fatal(err)
	}
	accounts, err := tb.Accounts()
	if err != nil {
		w.t.Fatal(err)
	}
	return accounts
}

func TestEnroll(t *testing.T) {
	w := newWorld(t)
	got, err := w.enroll(enroll.Options{Tags: []string{"tag:dev"}})
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, w.out.String(), w.log.String())
	}
	if got != enroll.Waiting {
		t.Fatalf("outcome %v", got)
	}
	f := w.fake

	// The changes, in their order: the account, the directories, the
	// drop-in and the module, the identity and the configuration, and
	// the unit.
	want := []string{
		"useradd _bunkhouse-keys",
		"mkdir /etc/bunkhouse", "mkdir /var/lib/bunkhouse", "mkdir /var/lib/bunkhouse/nss", "mkdir /var/lib/bunkhouse/keys",
		"write " + enroll.SSHDropIn, "reload ssh",
		"write " + enroll.NsswitchBackup, "write " + enroll.NsswitchPath,
		"write " + session.ProfilePath, "write " + session.PAMConfigPath, "write " + session.HomesPAMConfigPath,
		"write " + enroll.IdentityPath, "write /etc/bunkhouse/agent.json",
		"write " + enroll.UnitPath, "systemctl daemon-reload",
		"systemctl enable " + enroll.UnitName, "systemctl start " + enroll.UnitName,
	}
	if !slices.Equal(f.Ops, want) {
		t.Errorf("ops\n%q\nwant\n%q", f.Ops, want)
	}
	if !slices.Equal(w.pam, []string{"--package --enable bunkhouse-session bunkhouse-homes"}) || !bytes.Equal(f.Files[session.PAMConfigPath], session.PAMConfig) ||
		!bytes.Equal(f.Files[session.HomesPAMConfigPath], session.HomesPAMConfig) ||
		f.Modes[session.ProfilePath] != 0o644 {
		t.Errorf("the session hook: %q", w.pam)
	}

	if !strings.Contains(string(f.Files["/etc/passwd"]), "_bunkhouse-keys:x:998:998:Bunkhouse key lookup:/nonexistent:/usr/sbin/nologin\n") {
		t.Errorf("/etc/passwd\n%s", f.Files["/etc/passwd"])
	}
	wantDropIn := "Match User !root,!lou,!_bunkhouse-keys,*\n" +
		"\tAuthorizedKeysFile none\n" +
		"\tAuthorizedKeysCommand /usr/libexec/bunkhouse/authorized-keys %u %U\n" +
		"\tAuthorizedKeysCommandUser _bunkhouse-keys\n" +
		"\tTrustedUserCAKeys none\n" +
		"\tAuthenticationMethods publickey\n" +
		"Match all\n"
	if d := string(f.Files[enroll.SSHDropIn]); !strings.HasSuffix(d, wantDropIn) || f.Modes[enroll.SSHDropIn] != 0o644 {
		t.Errorf("the drop-in, mode %o\n%s", f.Modes[enroll.SSHDropIn], d)
	}
	if string(f.Files[enroll.NsswitchBackup]) != debianNsswitch {
		t.Errorf("the backup\n%s", f.Files[enroll.NsswitchBackup])
	}
	if !strings.Contains(string(f.Files[enroll.NsswitchPath]), "passwd:         files bunkhouse\ngroup:          files bunkhouse\nshadow:         files\n") {
		t.Errorf("nsswitch.conf\n%s", f.Files[enroll.NsswitchPath])
	}
	for p, mode := range map[string]fs.FileMode{"/etc/bunkhouse": 0o755, "/var/lib/bunkhouse": 0o755, "/var/lib/bunkhouse/nss": 0o755, "/var/lib/bunkhouse/keys": 0o755} {
		if f.Dirs[p] != mode {
			t.Errorf("%s has mode %o", p, f.Dirs[p])
		}
	}
	if info, err := os.Stat(w.state); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("the state directory %v %v", info, err)
	}
	if f.Modes[enroll.IdentityPath] != 0o600 || f.Modes["/etc/bunkhouse/agent.json"] != 0o600 {
		t.Errorf("modes %v", f.Modes)
	}
	id := w.identity()
	cfg := string(f.Files["/etc/bunkhouse/agent.json"])
	for _, s := range []string{w.anchor, id.HostKey(), `"type": "file"`, w.bundle, w.state} {
		if !strings.Contains(cfg, s) {
			t.Errorf("the configuration lacks %s\n%s", s, cfg)
		}
	}
	if !bytes.Equal(f.Files[enroll.UnitPath], packaging.Unit) {
		t.Error("the unit is not the packaged one")
	}
	if u := f.Units[enroll.UnitName]; u == nil || !u.Enabled || !u.Active {
		t.Errorf("the unit %+v", u)
	}

	// C2, Enrollment, step 3: the head is pinned and the bundle's serial,
	// policy_serial and snapshot hash are stored.
	st := w.records()
	if st.Checkpoint == nil || st.Checkpoint.Serial != 7 || st.Checkpoint.PolicySerial != 2 || st.Checkpoint.SnapshotHash != w.s2.Hash.String() || st.Kind != "" || st.EnrolledKind != verify.Delegated {
		t.Fatalf("records %+v", st)
	}
	// Step 4: the entry for machines/enrolled.yaml.
	entry := "  dev-2:\n    host_key: \"" + id.HostKey() + "\"\n    age_recipient: " + id.AgeRecipient() + "\n    tags: [tag:dev]\n    enrolled_at: 2026-12-17T10:35:00Z\n"
	if !strings.Contains(w.out.String(), entry) {
		t.Errorf("the entry is not printed\n%s\nwant\n%s", w.out.String(), entry)
	}

	// Running it again changes nothing and prints the same entry.
	f.Ops = nil
	w.out.Reset()
	if got, err := w.enroll(enroll.Options{Tags: []string{"tag:dev"}}); err != nil || got != enroll.Waiting {
		t.Fatalf("again: %v %v\n%s", got, err, w.out.String())
	}
	if ops := changes(f.Ops); len(ops) != 0 {
		t.Errorf("a second run changed %v", ops)
	}
	if !strings.Contains(w.out.String(), entry) {
		t.Errorf("the second run's entry\n%s", w.out.String())
	}

	// An admin lists the host. Enrolling again with a wait sees it, stops
	// the service, applies it and starts the service again.
	w.listHost(id.HostKey(), id.AgeRecipient())
	w.out.Reset()
	got, err = w.enroll(enroll.Options{Wait: time.Minute})
	if err != nil || got != enroll.Serving {
		t.Fatalf("%v %v\n%s\n%s", got, err, w.out.String(), w.log.String())
	}
	if !slices.Contains(f.Ops, "systemctl stop "+enroll.UnitName) || f.Units[enroll.UnitName].Active != true || f.Units[enroll.UnitName].Starts != 2 {
		t.Errorf("ops %v, unit %+v", f.Ops, f.Units[enroll.UnitName])
	}
	if st := w.records(); st.Checkpoint.Serial != 8 || st.Kind != verify.Delegated {
		t.Errorf("records %+v", st.Checkpoint)
	}
	names := []string{}
	for _, a := range w.accounts() {
		names = append(names, a.Name)
	}
	if !slices.Equal(names, []string{"priya", "sarah", "tim"}) {
		t.Errorf("accounts %v", names)
	}
	if _, ok := f.Files[keyfile.Dir+"/sarah"]; !ok {
		t.Error("no keys file for sarah")
	}

	// Serving, a run changes nothing either, and checks sshd for the
	// accounts it serves.
	f.Ops = nil
	if got, err := w.enroll(enroll.Options{}); err != nil || got != enroll.Serving || len(changes(f.Ops)) != 0 {
		t.Errorf("serving, again: %v %v %v", got, err, f.Ops)
	}
}

// TestEnrollKind: C2, Enrollment, step 4. The kind given at enrollment is
// recorded before any snapshot names the host, and a snapshot that lists the
// host under the other kind, an abandoned one among them, gets nothing from
// it (R5).
func TestEnrollKind(t *testing.T) {
	w := newWorld(t)
	if got, err := w.enroll(enroll.Options{Kind: verify.Protected, Tags: []string{"tag:gpu"}}); err != nil || got != enroll.Waiting {
		t.Fatalf("%v %v\n%s", got, err, w.out.String())
	}
	if st := w.records(); st.EnrolledKind != verify.Protected || st.Kind != "" {
		t.Fatalf("records: kind %q, enrolled as %q", st.Kind, st.EnrolledKind)
	}
	if !strings.Contains(w.out.String(), "Recorded this host's kind: protected.") {
		t.Errorf("output\n%s", w.out.String())
	}

	// A signed snapshot lists the host on the delegated tag dev.
	id := w.identity()
	w.listHost(id.HostKey(), id.AgeRecipient())
	w.out.Reset()
	if got, err := w.enroll(enroll.Options{Kind: verify.Protected, Wait: time.Minute}); err != nil || got != enroll.Waiting {
		t.Fatalf("%v %v\n%s", got, err, w.out.String())
	}
	st := w.records()
	if st.Checkpoint == nil || st.Checkpoint.Serial != 8 || st.Kind != "" || st.EnrolledKind != verify.Protected {
		t.Fatalf("records: %+v", st)
	}
	if _, ok := w.fake.Files[keyfile.Dir+"/sarah"]; ok || len(st.Bindings.Accounts) != 0 {
		t.Errorf("served under the other kind: bindings %v", st.Bindings.Accounts)
	}
	if !strings.Contains(w.log.String(), "the snapshot lists this protected host as delegated") {
		t.Errorf("not reported\n%s", w.log.String())
	}

	// Enrolling again as the other kind is refused.
	w.fake.Ops = nil
	_, err := w.enroll(enroll.Options{Kind: verify.Delegated})
	if err == nil || !strings.Contains(err.Error(), "this host is protected, and a machine keeps its kind") || len(w.fake.Ops) != 0 {
		t.Errorf("got %v, ops %v", err, w.fake.Ops)
	}
}

func TestEnrollWaits(t *testing.T) {
	w := newWorld(t)
	w.onSleep = func(w *world) {
		if w.sleeps == 3 {
			id := w.identity()
			w.listHost(id.HostKey(), id.AgeRecipient())
		}
	}
	got, err := w.enroll(enroll.Options{Wait: 10 * time.Minute})
	if err != nil || got != enroll.Serving {
		t.Fatalf("%v %v\n%s\n%s", got, err, w.out.String(), w.log.String())
	}
	if w.sleeps != 3 {
		t.Errorf("slept %d times", w.sleeps)
	}
	if len(w.accounts()) != 3 {
		t.Error("not serving")
	}

	// Waiting ends at its time, with the host set up and the service
	// running.
	w = newWorld(t)
	got, err = w.enroll(enroll.Options{Wait: time.Minute})
	if err != nil || got != enroll.Waiting {
		t.Fatalf("%v %v", got, err)
	}
	if w.sleeps != 4 || !strings.Contains(w.out.String(), "keeps checking") || !w.fake.Units[enroll.UnitName].Active {
		t.Errorf("slept %d times\n%s", w.sleeps, w.out.String())
	}
}

// snapshotOf is what a test compares of a host: its files with their modes,
// its directories and its units. The world's own temporary paths are
// written as names, so that two worlds compare.
func snapshotOf(w *world) string {
	f := w.fake
	var b strings.Builder
	for _, p := range slices.Sorted(maps.Keys(f.Files)) {
		b.WriteString(p + " " + f.Modes[p].String() + "\n" + string(f.Files[p]) + "\n")
	}
	for _, p := range slices.Sorted(maps.Keys(f.Dirs)) {
		b.WriteString(p + "/ " + f.Dirs[p].String() + "\n")
	}
	for _, u := range slices.Sorted(maps.Keys(f.Units)) {
		v := f.Units[u]
		b.WriteString(u + " enabled=" + boolString(v.Enabled) + " active=" + boolString(v.Active) + "\n")
	}
	return strings.NewReplacer(w.bundle, "<bundle>", w.state, "<state>").Replace(b.String())
}

func boolString(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func TestEnrollCrash(t *testing.T) {
	// A run that stops at any change, then a second run, leaves the host
	// as one run does.
	clean := newWorld(t)
	if _, err := clean.enroll(enroll.Options{}); err != nil {
		t.Fatal(err)
	}
	want := snapshotOf(clean)
	n := clean.fake.Changes()
	for at := 1; at <= n; at++ {
		w := newWorld(t)
		w.fake.CrashAt = at
		func() {
			defer func() {
				if r := recover(); r != nil {
					if _, ok := r.(fakesystem.Crash); !ok {
						panic(r)
					}
				}
			}()
			w.enroll(enroll.Options{})
		}()
		w.fake.CrashAt = 0
		if _, err := w.enroll(enroll.Options{}); err != nil {
			t.Errorf("crash at %d: the second run: %v", at, err)
			continue
		}
		if got := snapshotOf(w); got != want {
			t.Errorf("crash at %d (%s): the host differs\n%s\nwant\n%s", at, clean.fake.Ops[at-1], got, want)
		}
		if st := w.records(); st.Checkpoint == nil || st.Checkpoint.Serial != 7 {
			t.Errorf("crash at %d: records %+v", at, st.Checkpoint)
		}
	}
}

func TestEnrollSSHDRefuses(t *testing.T) {
	// sshd -t fails with the drop-in: it is taken back out, sshd is not
	// reloaded, and the module never reaches nsswitch.conf.
	w := newWorld(t)
	w.fake.SSHDCheck = func(f *fakesystem.Fake) string {
		if _, ok := f.Files[enroll.SSHDropIn]; ok {
			return "/etc/ssh/sshd_config.d/00-bunkhouse.conf line 4: Bad configuration option"
		}
		return ""
	}
	_, err := w.enroll(enroll.Options{})
	if err == nil || !strings.Contains(err.Error(), "Bad configuration option") || !strings.Contains(err.Error(), "taken back out") {
		t.Fatalf("got %v", err)
	}
	if _, ok := w.fake.Files[enroll.SSHDropIn]; ok {
		t.Error("the drop-in is left")
	}
	if slices.Contains(w.fake.Ops, "reload ssh") {
		t.Error("sshd was reloaded")
	}
	if string(w.fake.Files[enroll.NsswitchPath]) != debianNsswitch {
		t.Error("nsswitch.conf changed")
	}

	// A configuration that is broken before enrollment is not touched.
	w = newWorld(t)
	w.fake.SSHDCheck = func(*fakesystem.Fake) string { return "line 1: broken" }
	if _, err := w.enroll(enroll.Options{}); err == nil || !strings.Contains(err.Error(), "before the drop-in changes it") {
		t.Fatalf("got %v", err)
	}
	if slices.ContainsFunc(w.fake.Ops, func(op string) bool { return strings.Contains(op, "sshd_config.d") }) {
		t.Errorf("ops %v", w.fake.Ops)
	}
}

func TestEnrollEarlierMatch(t *testing.T) {
	// A drop-in read first that sets one of the keywords for managed names
	// fails the check of the effective configuration, and the drop-in is
	// taken back out. A drop-in that was there before is put back.
	w := newWorld(t)
	w.fake.Files["/etc/ssh/sshd_config.d/00-aaa.conf"] = []byte("Match User *\n  AuthorizedKeysFile .ssh/site_keys\n")
	_, err := w.enroll(enroll.Options{})
	if err == nil || !strings.Contains(err.Error(), "authorizedkeysfile") {
		t.Fatalf("got %v", err)
	}
	if _, ok := w.fake.Files[enroll.SSHDropIn]; ok {
		t.Error("the drop-in is left")
	}

	// A drop-in that changes a local account's configuration is refused:
	// lou's login stays as it was.
	w = newWorld(t)
	w.fake.Files["/etc/passwd"] = append(w.fake.Files["/etc/passwd"], "sp*ce:x:1001:1001::/home/x:/bin/bash\n"...)
	if _, err := w.enroll(enroll.Options{}); err == nil || !strings.Contains(err.Error(), "Match pattern") {
		t.Fatalf("got %v", err)
	}
}

func TestEnrollNewLocalAccount(t *testing.T) {
	// A local account added after enrollment is listed when enrollment
	// runs again, and its configuration then leaves the managed one.
	w := newWorld(t)
	if _, err := w.enroll(enroll.Options{}); err != nil {
		t.Fatal(err)
	}
	w.fake.Files["/etc/passwd"] = append(w.fake.Files["/etc/passwd"], "ana:x:1001:1001::/home/ana:/bin/bash\n"...)
	w.fake.Ops = nil
	if _, err := w.enroll(enroll.Options{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(w.fake.Files[enroll.SSHDropIn]), "Match User !root,!lou,!_bunkhouse-keys,!ana,*\n") {
		t.Errorf("the drop-in\n%s", w.fake.Files[enroll.SSHDropIn])
	}
	if !slices.Equal(w.fake.Ops, []string{"write " + enroll.SSHDropIn, "reload ssh"}) {
		t.Errorf("ops %v", w.fake.Ops)
	}
}

func TestEnrollRefuses(t *testing.T) {
	tests := []struct {
		name  string
		setup func(w *world, o *enroll.Options)
		want  string
	}{
		{"no kind", func(w *world, o *enroll.Options) { o.Kind = "other" }, "-kind protected or -kind delegated"},
		{"a kind other than the signed tags'", func(w *world, o *enroll.Options) {
			o.Kind, o.Tags = verify.Protected, []string{"tag:dev"}
		}, "the signed policy has tag:dev as delegated, and -kind is protected"},
		{"a protected host with Tailscale SSH on", func(w *world, o *enroll.Options) {
			o.Kind, o.Tags = verify.Protected, []string{"tag:gpu"}
			w.fake.TailscaleSSHOn = true
		}, "Run tailscale set --ssh=false, then enroll again"},
		{"a protected host that cannot tell whether Tailscale SSH is on", func(w *world, o *enroll.Options) {
			o.Kind, o.Tags = verify.Protected, []string{"tag:gpu"}
			w.fake.TailscaleSSHErr = errors.New("tailscaled does not answer")
		}, "cannot tell whether Tailscale SSH is on"},
		{"a sudo rule that names a managed group", func(w *world, o *enroll.Options) {
			w.fake.Files["/etc/sudoers"] = []byte("%sudo ALL=(ALL:ALL) ALL\n%engineering ALL=(ALL) ALL\n")
		}, "the host's sudo rules name %engineering, and engineering is a group that Bunkhouse manages"},
		{"a sudo rule that names bunkhouse-people", func(w *world, o *enroll.Options) {
			w.fake.Files["/etc/sudoers"] = []byte("%#40000 ALL=(ALL) ALL\n")
		}, "bunkhouse-people is a group that Bunkhouse manages"},
		{"an anchor that is not one", func(w *world, o *enroll.Options) { o.Anchor = "bha1:x" }, "the anchor"},
		{"a bundle that is neither a URL nor a path", func(w *world, o *enroll.Options) { o.Bundle = "http://x/b.json" }, "https URL or an absolute path"},
		{"a bad host name", func(w *world, o *enroll.Options) { o.Name = "Dev_2" }, "host name"},
		{"a bad tag", func(w *world, o *enroll.Options) { o.Tags = []string{"dev"} }, "tag: and a tag name"},
		{"another system", func(w *world, o *enroll.Options) {
			w.fake.Files["/etc/os-release"] = []byte("ID=\"opensuse-leap\"\nVERSION_ID=\"15.6\"\n")
		}, "Bunkhouse supports Debian, Ubuntu, and the RHEL family"},
		{"RHEL 8", func(w *world, o *enroll.Options) {
			w.fake.Files["/etc/os-release"] = []byte("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"8.10\"\n")
		}, "supports the RHEL family from version 9"},
		{"no module", func(w *world, o *enroll.Options) {
			delete(w.fake.Files, "/usr/lib/x86_64-linux-gnu/libnss_bunkhouse.so.2")
		}, "libnss_bunkhouse.so.2 is not installed"},
		{"a key lookup others may write", func(w *world, o *enroll.Options) { w.fake.Modes[enroll.KeyLookup] = 0o777 }, "no one else may write"},
		{"a directory others may write", func(w *world, o *enroll.Options) { w.fake.Dirs["/usr/libexec"] = 0o777 }, "sshd will not run the key lookup"},
		{"a key lookup of another owner", func(w *world, o *enroll.Options) {
			w.fake.Owners = map[string]uint32{enroll.KeyLookup: 1000}
		}, "owned by root"},
		{"a local sub-ID range over managed IDs", func(w *world, o *enroll.Options) {
			w.fake.Files["/etc/subuid"] = []byte("lou:100000:65536\nold:20000:100\n")
		}, "overlaps 10000-59999"},
		{"a local sub-ID range over the pool", func(w *world, o *enroll.Options) {
			w.fake.Files["/etc/subgid"] = []byte("lou:1879048000:65536\n")
		}, "overlaps 1879048192-2147352575"},
		{"a bundle off the anchor", func(w *world, o *enroll.Options) {
			other := verifytest.NewOrg(w.t, issued-3600)
			other.Rotate(issued-1800, "other-1", signing.TTL{}, 0)
			s := other.FirstSnapshot(issued - 600)
			os.WriteFile(w.bundle, other.Bundle(other.DelegatedPayload(w.t, 7, s)), 0o644)
		}, "does not verify from the anchor"},
		{"an old bundle", func(w *world, o *enroll.Options) { w.wall = issued + verifytest.TTLPrivileged }, "privileged window ended"},
		{"no bundle", func(w *world, o *enroll.Options) { os.Remove(w.bundle) }, "fetch the bundle"},
		{"no systemd", func(w *world, o *enroll.Options) { w.fake.NoSystemd = true }, "systemd is not running"},
		{"a local account named like the probe", func(w *world, o *enroll.Options) {
			w.fake.Files["/etc/passwd"] = append(w.fake.Files["/etc/passwd"], "bunkhouse-probe:x:1001:1001::/x:/bin/sh\n"...)
		}, "bunkhouse-probe"},
		{"a keys account that is not a system account", func(w *world, o *enroll.Options) {
			w.fake.Files["/etc/passwd"] = append(w.fake.Files["/etc/passwd"], "_bunkhouse-keys:x:1001:1001::/home/k:/bin/bash\n"...)
		}, "is there already"},
		{"an nsswitch.conf with an action after files", func(w *world, o *enroll.Options) {
			w.fake.Files[enroll.NsswitchPath] = []byte("passwd: files\ngroup: files [SUCCESS=merge] systemd\n")
		}, "SUCCESS=merge"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t)
			o := enroll.Options{}
			tt.setup(w, &o)
			_, err := w.enroll(o)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want %q", err, tt.want)
			}
		})
	}

	// The checks of the inputs and of the host come before any change.
	for _, tt := range tests[:22] {
		w := newWorld(t)
		o := enroll.Options{}
		tt.setup(w, &o)
		w.enroll(o)
		if len(w.fake.Ops) != 0 {
			t.Errorf("%s: changed %v", tt.name, w.fake.Ops)
		}
	}
}

func TestEnrollOtherAnchor(t *testing.T) {
	w := newWorld(t)
	if _, err := w.enroll(enroll.Options{}); err != nil {
		t.Fatal(err)
	}
	other := signing.Anchor{OrgID: verifytest.OrgID, Version: 1, RecordHash: w.org.First().Hash, PolicySerial: 2, SnapshotHash: w.s2.Hash}.String()
	w.fake.Ops = nil
	_, err := w.enroll(enroll.Options{Anchor: other})
	if err == nil || !strings.Contains(err.Error(), "unenroll first") || len(w.fake.Ops) != 0 {
		t.Errorf("got %v, ops %v", err, w.fake.Ops)
	}
}

// A host whose accounts come from a directory is refused before anything
// changes: the sshd drop-in would lock every directory account out. One
// that lists sss with no sssd domain, as RHEL's default profile does, is
// not.
func TestEnrollDirectory(t *testing.T) {
	w := newWorld(t)
	w.fake.Files[enroll.NsswitchPath] = []byte("passwd: files systemd sss\ngroup: files systemd sss\n")
	w.fake.Files["/etc/sssd/sssd.conf"] = []byte("[domain/corp.example]\nid_provider = ad\n")
	_, err := w.enroll(enroll.Options{})
	if err == nil || !strings.Contains(err.Error(), "lists sss (sssd's id_provider ad)") || !strings.Contains(err.Error(), "locked out") {
		t.Fatalf("got %v", err)
	}
	if len(w.fake.Ops) != 0 {
		t.Errorf("changed %v", w.fake.Ops)
	}

	delete(w.fake.Files, "/etc/sssd/sssd.conf")
	if _, err := w.enroll(enroll.Options{}); err != nil {
		t.Fatalf("sss with no sssd domain: %v", err)
	}
}

func TestEnrollInitgroups(t *testing.T) {
	w := newWorld(t)
	w.fake.Files[enroll.NsswitchPath] = []byte("passwd:   files systemd\ngroup:    files systemd # local first\ninitgroups: files\n")
	if _, err := w.enroll(enroll.Options{}); err != nil {
		t.Fatal(err)
	}
	if got := string(w.fake.Files[enroll.NsswitchPath]); got != "passwd:   files bunkhouse systemd\ngroup:    files bunkhouse systemd # local first\ninitgroups: files [SUCCESS=continue] bunkhouse\n" {
		t.Errorf("nsswitch.conf\n%s", got)
	}
}

func TestUnenroll(t *testing.T) {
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
	if _, ok := f.Files[system.SudoersDir+"/bunkhouse-priya"]; !ok {
		t.Fatal("no sudo rule to withdraw")
	}
	homes := maps.Clone(f.Homes)
	f.Running[10042] = true
	f.Ops = nil

	if err := w.enroller().Unenroll(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	// The order: the service, the withdrawal (sudo rules, keys, the
	// locked table, then every served account's sessions, by UID), the
	// module, the table, the drop-in, the account, the unit, the
	// directories.
	var ended []string
	ops := slices.DeleteFunc(slices.Clone(f.Ops), func(op string) bool {
		if uid, ok := strings.CutPrefix(op, "end "); ok {
			ended = append(ended, uid)
			return true
		}
		return false
	})
	want := []string{
		"systemctl stop " + enroll.UnitName, "systemctl disable " + enroll.UnitName,
		"unsudoers bunkhouse-priya", "unsudoers bunkhouse-sarah", "unsudoers bunkhouse-tim",
		"remove " + keyfile.Dir + "/priya", "remove " + keyfile.Dir + "/sarah", "remove " + keyfile.Dir + "/tim",
		"edit /etc/subuid", "edit /etc/subgid",
		"remove " + accountview.Dir + "/priya.env", "remove " + accountview.Dir + "/priya.json",
		"remove " + accountview.Dir + "/sarah.env", "remove " + accountview.Dir + "/sarah.json",
		"remove " + accountview.Dir + "/tim.env", "remove " + accountview.Dir + "/tim.json",
		"unwrite " + accountview.OwnDir + "/sarah/.vimrc", "unwrite " + accountview.TeamDir + "/.bashrc", "write " + accountview.Manifest,
		"replace " + table.Path,
		"remove " + session.PAMConfigPath, "remove " + session.HomesPAMConfigPath, "remove " + session.ProfilePath,
		"write " + enroll.NsswitchPath, "remove " + enroll.NsswitchBackup,
		"remove " + table.Path,
		"remove " + enroll.SSHDropIn, "reload ssh",
		"userdel _bunkhouse-keys",
		"remove " + enroll.UnitPath, "systemctl daemon-reload",
		"rmtree /etc/bunkhouse", "rmtree /var/lib/bunkhouse/nss", "rmtree /var/lib/bunkhouse/keys", "rmtree " + accountview.DotfilesDir, "rmtree /var/lib/bunkhouse",
	}
	if !slices.Equal(ops, want) {
		t.Errorf("ops\n%q\nwant\n%q", ops, want)
	}
	for _, file := range []string{"/etc/subuid", "/etc/subgid"} {
		if b := f.Files[file]; len(b) != 0 {
			t.Errorf("%s after unenroll: %q", file, b)
		}
	}
	if len(w.pam) == 0 || w.pam[len(w.pam)-1] != "--package --remove bunkhouse-session bunkhouse-homes" {
		t.Errorf("pam-auth-update runs %q", w.pam)
	}
	if slices.Sort(ended); !slices.Equal(ended, []string{"10001", "10007", "10042"}) {
		t.Errorf("ended %v", ended)
	}
	if i := slices.Index(f.Ops, "write "+enroll.NsswitchPath); i < 0 || slices.ContainsFunc(f.Ops[i:], func(op string) bool { return strings.HasPrefix(op, "end ") }) {
		t.Errorf("sessions are not ended before the module goes: %v", f.Ops)
	}
	if f.Running[10042] {
		t.Error("sarah's sessions are left")
	}
	if string(f.Files[enroll.NsswitchPath]) != debianNsswitch {
		t.Errorf("nsswitch.conf\n%s", f.Files[enroll.NsswitchPath])
	}
	if strings.Contains(string(f.Files["/etc/passwd"]), "_bunkhouse-keys") || strings.Contains(string(f.Files["/etc/group"]), "_bunkhouse-keys") {
		t.Error("the keys account is left")
	}
	for p := range f.Files {
		if strings.HasPrefix(p, "/etc/bunkhouse") || strings.HasPrefix(p, "/var/lib/bunkhouse") || strings.HasPrefix(p, "/etc/systemd") ||
			strings.HasPrefix(p, "/etc/ssh/sshd_config.d") || strings.HasPrefix(p, system.SudoersDir+"/") {
			t.Errorf("left %s", p)
		}
	}
	for p := range f.Dirs {
		if strings.Contains(p, "bunkhouse") && p != "/usr/libexec/bunkhouse" {
			t.Errorf("left %s/", p)
		}
	}
	if _, err := os.Stat(w.state); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the records are left: %v", err)
	}
	if !maps.Equal(f.Homes, homes) {
		t.Errorf("homes %v, were %v", f.Homes, homes)
	}

	// A second run changes nothing.
	f.Ops = nil
	if err := w.enroller().Unenroll(); err != nil || len(f.Ops) != 0 {
		t.Errorf("again: %v %v", err, f.Ops)
	}

	// The host can be enrolled again, with a new identity.
	w.out.Reset()
	if _, err := w.enroll(enroll.Options{}); err != nil {
		t.Fatal(err)
	}
}

func TestUnenrollCrash(t *testing.T) {
	setUp := func(t *testing.T) *world {
		w := newWorld(t)
		if _, err := w.enroll(enroll.Options{}); err != nil {
			t.Fatal(err)
		}
		id := w.identity()
		w.listHost(id.HostKey(), id.AgeRecipient())
		if _, err := w.enroll(enroll.Options{Wait: time.Minute}); err != nil {
			t.Fatal(err)
		}
		w.fake.Ops = nil
		return w
	}
	clean := setUp(t)
	start := clean.fake.Changes()
	if err := clean.enroller().Unenroll(); err != nil {
		t.Fatal(err)
	}
	want := snapshotOf(clean)
	n := clean.fake.Changes() - start
	for at := 1; at <= n; at++ {
		w := setUp(t)
		w.fake.CrashAt = w.fake.Changes() + at
		func() {
			defer func() {
				if r := recover(); r != nil {
					if _, ok := r.(fakesystem.Crash); !ok {
						panic(r)
					}
				}
			}()
			w.enroller().Unenroll()
		}()
		w.fake.CrashAt = 0
		if err := w.enroller().Unenroll(); err != nil {
			t.Errorf("crash at %d (%s): the second run: %v", at, clean.fake.Ops[at-1], err)
			continue
		}
		if got := snapshotOf(w); got != want {
			t.Errorf("crash at %d (%s): the host differs\n%s\nwant\n%s", at, clean.fake.Ops[at-1], got, want)
		}
	}
}

// Unenroll removes every drop-in that hands a secret to a service, the
// ones the withdrawal has no record of too, and reloads systemd once.
func TestUnenrollRemovesServiceDropIns(t *testing.T) {
	w := newWorld(t)
	if _, err := w.enroll(enroll.Options{}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"api.service.d/bunkhouse-secret-db-root.conf", "api.service.d/override.conf", "worker@gpu0.service.d/bunkhouse-secret-old.conf"} {
		w.fake.Files[system.DropInDir+"/"+p] = []byte("[Service]\n")
	}
	w.fake.Ops = nil
	if err := w.enroller().Unenroll(); err != nil {
		t.Fatal(err)
	}
	ops := slices.DeleteFunc(slices.Clone(w.fake.Ops), func(op string) bool {
		return !strings.HasPrefix(op, "undropin ") && op != "daemon-reload"
	})
	if want := []string{"undropin api.service db-root", "undropin worker@gpu0.service old", "daemon-reload"}; !slices.Equal(ops, want) {
		t.Errorf("ops %q, want %q", ops, want)
	}
	if got, _ := w.fake.DropIns(); len(got) != 0 {
		t.Errorf("drop-ins left: %v", got)
	}
	if _, ok := w.fake.Files[system.DropInDir+"/api.service.d/override.conf"]; !ok {
		t.Error("an admin's own drop-in was removed")
	}
	if !strings.Contains(w.out.String(), "Removed 2 drop-ins that handed secrets to services, and reloaded systemd.") {
		t.Errorf("it says\n%s", w.out.String())
	}
}

// TestUnenrollRemovesNFS: the exports, the drop-in and each mount's units
// the agent wrote go, even with no record of them; a unit of the admin's
// own stays.
func TestUnenrollRemovesNFS(t *testing.T) {
	w := newWorld(t)
	if _, err := w.enroll(enroll.Options{}); err != nil {
		t.Fatal(err)
	}
	ours := []string{
		apply.NFSExportsFile, apply.NFSConfFile,
		"/etc/systemd/system/shared-projects.mount", "/etc/systemd/system/shared-projects.automount",
	}
	for _, p := range ours {
		w.fake.Files[p] = []byte(apply.NFSMarker + " for a test.\n")
	}
	w.fake.Files["/etc/systemd/system/mnt-nas.mount"] = []byte("[Mount]\nWhat=nas:/vol\n")
	w.fake.Files[accountview.HomesDownFile] = []byte(`{"path":"/shared/home","server":"files-01","since":"2026-12-19T02:41:07Z"}` + "\n")
	ours = append(ours, accountview.HomesDownFile)
	w.fake.Ops = nil
	if err := w.enroller().Unenroll(); err != nil {
		t.Fatal(err)
	}
	for _, p := range ours {
		if _, ok := w.fake.Files[p]; ok {
			t.Errorf("%s is left", p)
		}
	}
	if _, ok := w.fake.Files["/etc/systemd/system/mnt-nas.mount"]; !ok {
		t.Error("an admin's own mount unit was removed")
	}
	if !slices.Contains(w.fake.Ops, "systemctl stop shared-projects.automount") {
		t.Errorf("ops %q", w.fake.Ops)
	}
	if !strings.Contains(w.out.String(), "Removed 5 files the agent wrote for NFS.") {
		t.Errorf("it says\n%s", w.out.String())
	}
}

// Unenroll removes the agent's staging directory when it is empty, and
// /var/lib/bunkhouse with it; a file a crash left there keeps both.
func TestUnenrollRemovesStaging(t *testing.T) {
	for _, left := range []bool{false, true} {
		w := newWorld(t)
		if _, err := w.enroll(enroll.Options{}); err != nil {
			t.Fatal(err)
		}
		w.fake.Dirs[system.StagingDir] = 0o700
		if left {
			w.fake.Files[system.StagingDir+"/nfs-123"] = []byte("[Unit]\n")
		}
		if err := w.enroller().Unenroll(); err != nil {
			t.Fatal(err)
		}
		_, staging := w.fake.Stat(system.StagingDir)
		_, varDir := w.fake.Stat(enroll.VarDir)
		if (staging == nil) != left || (varDir == nil) != left {
			t.Errorf("a file left %v: staging %v, %s %v", left, staging, enroll.VarDir, varDir)
		}
	}
}

// Unenroll removes every drop-in of per-person limits, which the
// withdrawal leaves, and reloads systemd once, so that nobody logged in is
// held by them; an admin's own drop-in in a user slice stays.
func TestUnenrollRemovesLimits(t *testing.T) {
	w := newWorld(t)
	if _, err := w.enroll(enroll.Options{}); err != nil {
		t.Fatal(err)
	}
	for _, uid := range []uint32{10007, 10042} {
		if err := w.fake.WriteLimits(uid, []byte("[Slice]\nTasksMax=4096\n")); err != nil {
			t.Fatal(err)
		}
	}
	admins := system.LimitsDir + "/" + system.SliceDir(10042) + "/override.conf"
	w.fake.Files[admins] = []byte("[Slice]\nMemoryMax=1G\n")
	w.fake.Ops = nil
	if err := w.enroller().Unenroll(); err != nil {
		t.Fatal(err)
	}
	ops := slices.DeleteFunc(slices.Clone(w.fake.Ops), func(op string) bool {
		return !strings.HasPrefix(op, "unlimits ") && op != "daemon-reload"
	})
	if want := []string{"unlimits 10007", "unlimits 10042", "daemon-reload"}; !slices.Equal(ops, want) {
		t.Errorf("ops %q, want %q", ops, want)
	}
	if got, _ := w.fake.Limits(); len(got) != 0 || len(w.fake.SliceLimits) != 0 {
		t.Errorf("limits left: %v, systemd holds %v", got, w.fake.SliceLimits)
	}
	if _, ok := w.fake.Files[admins]; !ok {
		t.Error("an admin's own drop-in was removed")
	}
	if !strings.Contains(w.out.String(), "Removed the per-person limits of 2 accounts, and reloaded systemd.") {
		t.Errorf("it says\n%s", w.out.String())
	}
}

func TestUnenrollKeepsAChangedNsswitch(t *testing.T) {
	w := newWorld(t)
	if _, err := w.enroll(enroll.Options{}); err != nil {
		t.Fatal(err)
	}
	w.fake.Files[enroll.NsswitchPath] = append(w.fake.Files[enroll.NsswitchPath], "netgroup: nis\n"...)
	if err := w.enroller().Unenroll(); err != nil {
		t.Fatal(err)
	}
	if string(w.fake.Files[enroll.NsswitchPath]) != debianNsswitch+"netgroup: nis\n" {
		t.Errorf("nsswitch.conf\n%s", w.fake.Files[enroll.NsswitchPath])
	}
	if _, ok := w.fake.Files[enroll.NsswitchBackup]; !ok || !strings.Contains(w.out.String(), "is kept") {
		t.Error("the backup is not kept")
	}
}

// gate is a source that refuses the fetch key until it is open, as GitHub
// does until the key is a deploy key of the repository.
type gate struct {
	open   bool
	bundle string
	seen   []daemon.SourceConfig
}

func (g *gate) Fetch(ctx context.Context, v source.Version) (source.Result, error) {
	if !g.open {
		return source.Result{}, fmt.Errorf("%w (test)", gitsshsource.ErrNoAccess)
	}
	return filesource.Source{Path: g.bundle}.Fetch(ctx, v)
}

func TestEnrollGitHubSSH(t *testing.T) {
	w := newWorld(t)
	g := &gate{bundle: w.bundle}
	enroller := func() *enroll.Enroller {
		e := w.enroller()
		e.OpenSource = func(cfg daemon.Config) (source.Source, error) {
			g.seen = append(g.seen, cfg.Source)
			return g, nil
		}
		return e
	}
	o := enroll.Options{Anchor: w.anchor, Bundle: "github:acme/bundles.git@main", Tags: []string{"tag:dev"}, Kind: verify.Delegated, Retry: 15 * time.Second}

	// The key may not read the repository: the host makes its identity,
	// prints its entry with the fetch key, and stops with nothing else
	// changed.
	_, err := enroller().Enroll(context.Background(), o)
	if !errors.Is(err, enroll.ErrNotAccepted) {
		t.Fatalf("got %v\n%s", err, w.out.String())
	}
	if want := []string{"mkdir /etc/bunkhouse", "write " + enroll.IdentityPath}; !slices.Equal(w.fake.Ops, want) {
		t.Errorf("ops %q, want %q", w.fake.Ops, want)
	}
	id := w.identity()
	if id.FetchKey() == "" || w.fake.Modes[enroll.IdentityPath] != 0o600 {
		t.Fatalf("no fetch key, or mode %o", w.fake.Modes[enroll.IdentityPath])
	}
	entry := "  dev-2:\n    host_key: \"" + id.HostKey() + "\"\n    age_recipient: " + id.AgeRecipient() +
		"\n    tags: [tag:dev]\n    enrolled_at: 2026-12-17T10:35:00Z\n    fetch_key: \"" + id.FetchKey() + " bunkhouse dev-2\"\n"
	if !strings.Contains(w.out.String(), entry) || !strings.Contains(w.out.String(), "github:acme/bundles@main") {
		t.Errorf("output\n%s\nwant the entry\n%s", w.out.String(), entry)
	}
	want := daemon.SourceConfig{Type: "github-ssh", Repo: "acme/bundles@main", KeyFile: enroll.IdentityPath}
	if len(g.seen) != 1 || g.seen[0] != want {
		t.Errorf("sources %+v", g.seen)
	}

	// Run again with a wait: an admin accepts the host while it waits,
	// and enrollment goes on with the same identity.
	w.fake.Ops = nil
	w.out.Reset()
	w.onSleep = func(w *world) {
		if w.sleeps == 2 {
			g.open = true
		}
	}
	o.Wait = 10 * time.Minute
	got, err := enroller().Enroll(context.Background(), o)
	if err != nil || got != enroll.Waiting {
		t.Fatalf("%v %v\n%s\n%s", got, err, w.out.String(), w.log.String())
	}
	if w.sleeps < 2 || slices.Contains(w.fake.Ops, "write "+enroll.IdentityPath) {
		t.Errorf("slept %d times; ops %q", w.sleeps, w.fake.Ops)
	}
	if again := w.identity(); again.FetchKey() != id.FetchKey() || again.HostKey() != id.HostKey() {
		t.Error("the identity changed")
	}
	cfg, err := daemon.ParseConfig(w.fake.Files["/etc/bunkhouse/agent.json"])
	if err != nil || cfg.Source != want {
		t.Errorf("configuration %+v %v", cfg.Source, err)
	}
	if st := w.records(); st.Checkpoint == nil || st.Checkpoint.Serial != 7 {
		t.Errorf("records %+v", st.Checkpoint)
	}
	if !strings.Contains(w.out.String(), "fetch_key: \""+id.FetchKey()) {
		t.Errorf("the entry has no fetch key\n%s", w.out.String())
	}

	// The same command once more changes nothing.
	w.fake.Ops = nil
	if got, err := enroller().Enroll(context.Background(), o); err != nil || got != enroll.Waiting || len(changes(w.fake.Ops)) != 0 {
		t.Errorf("again: %v %v %q", got, err, w.fake.Ops)
	}
}

func TestEnrollGitHubSSHOldIdentity(t *testing.T) {
	// A host whose identity was made before fetch keys gets one, and
	// keeps its other keys.
	w := newWorld(t)
	old := `{"host_key_seed":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","age_identity":"AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ8H00W3","created_at":"2026-12-17T09:30:00Z"}`
	w.fake.Dirs[enroll.ConfigDir] = 0o755
	w.fake.Files[enroll.IdentityPath] = []byte(old)
	w.fake.Modes[enroll.IdentityPath] = 0o600
	before, err := enroll.ParseIdentity([]byte(old))
	if err != nil {
		t.Fatal(err)
	}
	g := &gate{bundle: w.bundle, open: true}
	e := w.enroller()
	e.OpenSource = func(daemon.Config) (source.Source, error) { return g, nil }
	if _, err := e.Enroll(context.Background(), enroll.Options{Anchor: w.anchor, Bundle: "github:acme/bundles", Kind: verify.Delegated, Retry: time.Second}); err != nil {
		t.Fatalf("%v\n%s", err, w.out.String())
	}
	id := w.identity()
	if id.FetchKey() == "" || id.HostKey() != before.HostKey() || id.AgeRecipient() != before.AgeRecipient() {
		t.Errorf("identity %s %s", id.FetchKey(), id.HostKey())
	}
	if !strings.Contains(w.out.String(), "Made this host's fetch key") {
		t.Errorf("output\n%s", w.out.String())
	}
}

func TestEnrollGitHubSSHRefuses(t *testing.T) {
	for name, o := range map[string]enroll.Options{
		"no repository":   {Bundle: "github:acme"},
		"a quote":         {Bundle: "github:acme/b'x"},
		"an empty branch": {Bundle: "github:acme/bundles@"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			if _, err := w.enroll(o); err == nil {
				t.Error("enrolled")
			}
			if len(w.fake.Ops) != 0 {
				t.Errorf("changed %q", w.fake.Ops)
			}
		})
	}
}
