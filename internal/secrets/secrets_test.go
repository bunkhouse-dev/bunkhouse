package secrets_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/build/buildtest"
	"bunkhouse.io/internal/localfile"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/secrets"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/signing/sshsig/sshsigtest"
	"bunkhouse.io/internal/sopsfile"
	"bunkhouse.io/internal/sopsfile/agex25519"
)

type softKey struct{ *sshsigtest.SoftKey }

func (k softKey) SignSSH(t testing.TB, namespace string, msg []byte) string {
	return k.Sign(t, msg, sshsigtest.Good(namespace))
}

// org is C2's example of secrets, signed.
func org(t *testing.T) *buildtest.Org {
	t.Helper()
	o := buildtest.New(t, softKey{sshsigtest.NewSoftKeyFromSeed(t, sshsig.KeyTypeEd25519, "", "secrets/tim")}, "secrets")
	o.AddSecretsExample()
	o.Sign()
	return o
}

// state is the state of o's files, with its newest snapshot in hand and
// as the base.
func state(t *testing.T, o *buildtest.Org) *secrets.State {
	t.Helper()
	p, findings := load.Load(o.Tree)
	if load.Blocked(findings) {
		t.Fatalf("the tree does not load: %v", findings)
	}
	s := o.Snapshot()
	return &secrets.State{OrgID: o.Head().OrgID, Snapshot: s, Base: s, Policy: p}
}

// key is the age identity of a host or laptop of buildtest.
func key(t *testing.T, name string) *agex25519.Identity {
	t.Helper()
	id, err := agex25519.ParseIdentity(buildtest.Identity(t, name).AgeIdentity)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

var now = time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)

// A sealed file obeys the profile and opens with the key of each expected
// recipient, a host's and each member's laptop key, and nobody else's.
func TestSealForExpectedRecipients(t *testing.T) {
	o := org(t)
	st := state(t, o)
	data, rc, err := st.Seal("hf-token", []byte("hf_secret"), now)
	if err != nil {
		t.Fatal(err)
	}
	f, err := sopsfile.Parse(data)
	if err != nil {
		t.Fatalf("the file breaks the profile: %v", err)
	}
	if got := rc.HostNames(); !slices.Equal(got, []string{"gpu-3"}) {
		t.Errorf("machines %v", got)
	}
	want := []string{key(t, "gpu-3").Recipient(), key(t, "priya-laptop").Recipient(), key(t, "sarah-laptop").Recipient()}
	slices.Sort(want)
	if !slices.Equal(f.Recipients(), want) || !slices.Equal(rc.All(), want) {
		t.Errorf("recipients %v, want %v", f.Recipients(), want)
	}
	for _, name := range []string{"gpu-3", "priya-laptop", "sarah-laptop"} {
		value, err := st.Open("hf-token", data, key(t, name), st.Snapshot)
		if err != nil || string(value) != "hf_secret" {
			t.Errorf("%s: %q, %v", name, value, err)
		}
	}
	if _, err := st.Open("hf-token", data, key(t, "inf-1"), st.Snapshot); !errors.Is(err, sopsfile.ErrNotMine) {
		t.Errorf("inf-1 opens it: %v", err)
	}

	// A root-only secret: its machines only.
	data, rc, err = st.Seal("models-deploy-key", []byte("k"), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(rc.Laptops) != 0 || !slices.Equal(rc.HostNames(), []string{"inf-1"}) {
		t.Errorf("root-only recipients %+v", rc)
	}
	if _, err := st.Open("models-deploy-key", data, key(t, "inf-1"), st.Snapshot); err != nil {
		t.Error(err)
	}
}

// C1: "If the entry was changed and not yet signed, the tool stops and says
// to sign first."
func TestUnsignedEntryRefused(t *testing.T) {
	o := org(t)
	o.Edit("secrets/access.yaml", "  hf-token:\n    generation: 1\n", "  hf-token:\n    generation: 2\n")
	st := state(t, o)
	_, _, err := st.Seal("hf-token", []byte("v"), now)
	// One sentence, said once: the end-to-end test found it said twice.
	if !errors.Is(err, secrets.ErrUnsigned) || err.Error() != "hf-token's entry changed and is not signed: run bunkhouse sign, or ask an admin" {
		t.Errorf("%v", err)
	}
	if _, _, err := st.Seal("hf-tokn", []byte("v"), now); err == nil || !strings.Contains(err.Error(), "did you mean hf-token?") {
		t.Errorf("a typo: %v", err)
	}
}

// C2's two examples of a file that fails the scope check: another secret's
// file planted under this name, and a file of an earlier generation. Both
// are refused, with what to do.
func TestScopeCheck(t *testing.T) {
	o := org(t)
	st := state(t, o)
	planted, _, err := st.Seal("aws-research", []byte("planted"), now)
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.Open("hf-token", planted, key(t, "sarah-laptop"), st.Snapshot)
	if !errors.Is(err, sopsfile.ErrScope) || !strings.Contains(err.Error(), "bunkhouse secret set hf-token") {
		t.Errorf("planted: %v", err)
	}

	old, _, err := st.Seal("hf-token", []byte("gen 1"), now)
	if err != nil {
		t.Fatal(err)
	}
	o.Edit("secrets/access.yaml", "  hf-token:\n    generation: 1\n", "  hf-token:\n    generation: 2\n")
	o.Sign()
	st2 := state(t, o)
	if _, err := st2.Open("hf-token", old, key(t, "sarah-laptop"), st2.Snapshot); !errors.Is(err, sopsfile.ErrScope) {
		t.Errorf("an earlier generation: %v", err)
	}
	// Carried over a scope change: checked against the accepted entry it
	// was written for (PLAN, unclear line 3).
	st2.Base = st.Snapshot
	if v, err := st2.Open("hf-token", old, key(t, "sarah-laptop"), st2.Snapshot, st2.Base); err != nil || string(v) != "gen 1" {
		t.Errorf("against the base: %q, %v", v, err)
	}
}

// C1: "A retired recipient is refused as well": a machine the working copy
// took out of machines/enrolled.yaml, while the signed snapshot still lists
// it.
func TestRetiredRecipientRefused(t *testing.T) {
	o := org(t)
	data, _ := o.Tree.Read("machines/enrolled.yaml")
	text := string(data)
	i := strings.Index(text, "  gpu-3:\n")
	j := strings.Index(text, "  inf-1:\n")
	o.Tree.WriteString("machines/enrolled.yaml", text[:i]+text[j:])
	st := state(t, o)
	_, _, err := st.Seal("hf-token", []byte("v"), now)
	if err == nil || !strings.Contains(err.Error(), "gpu-3 is no longer in machines/enrolled.yaml") || !strings.Contains(err.Error(), "retired") {
		t.Errorf("%v", err)
	}
}

// PLAN, section 1.3: "too big (the value is 900 KiB; with 6 recipients the
// largest value that fits a 1 MiB file is 760 KiB)".
func TestTooBig(t *testing.T) {
	st := state(t, org(t))
	_, _, err := st.Seal("hf-token", bytes.Repeat([]byte("x"), 900<<10), now)
	if err == nil || !strings.Contains(err.Error(), "the value of hf-token is 900 KiB; with 3 recipients the largest value that fits a 1 MiB file is") {
		t.Errorf("%v", err)
	}
}

// A secret on a tag with no machine, read by root alone: nobody could read
// it.
func TestNoRecipients(t *testing.T) {
	o := org(t)
	o.Tree.WriteString("machines/cpu.yaml", "schema: 1\nkind: protected\n")
	data, _ := o.Tree.Read("retired-ids")
	o.Tree.WriteString("retired-ids", string(data)+"tag cpu protected 2026-12-17\n")
	o.Edit("secrets/access.yaml", "  hf-token:\n", "  build-key:\n    generation: 1\n    machines:\n      - \"tag:cpu\"\n  hf-token:\n")
	o.Sign()
	st := state(t, o)
	_, _, err := st.Seal("build-key", []byte("v"), now)
	if !errors.Is(err, secrets.ErrNoRecipients) || !strings.Contains(err.Error(), "no machine has tag cpu yet and build-key is root-only, so nobody could read it: enroll a machine with that tag first") {
		t.Errorf("%v", err)
	}
}

// The summary names machines and people, and warns of a delegated tag.
func TestDescribe(t *testing.T) {
	o := org(t)
	// tag:dev is the example's delegated tag, with dev-1.
	o.Edit("secrets/access.yaml", "      - \"tag:gpu\"\n    reader_group: \"group:ml-research\"\n", "      - \"tag:dev\"\n      - \"tag:gpu\"\n    reader_group: \"group:ml-research\"\n")
	o.Sign()
	st := state(t, o)
	sec, _, err := st.Signed("hf-token")
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(st.Describe(st.Snapshot, sec).Lines(), "\n")
	for _, want := range []string{
		"Machines: dev-1, gpu-3 (tag:dev, tag:gpu)",
		"Readers: root, and the group ml-research: priya, sarah",
		"Laptop keys: priya, sarah",
		"Variable: HF_TOKEN, in the readers' login shells",
		"Warning: tag:dev is delegated: root on its machines follows the unsigned files, and can read hf-token",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
	before := st.Describe(st.Snapshot, sec)
	after := *before
	after.Machines = []string{"dev-1", "gpu-3", "gpu-4"}
	after.Members = []string{"sarah"}
	changes := strings.Join(secrets.Changes(before, &after), "\n")
	if !strings.Contains(changes, "Machines that gain it: gpu-4") || !strings.Contains(changes, "People who lose it: priya") {
		t.Errorf("changes:\n%s", changes)
	}
	// Whoever loses it is logged out where it was (C3, R14 event 2): the
	// summary says so, as PLAN.md 1.3 asks. Found by the end-to-end test.
	if !strings.Contains(changes, "Their sessions on dev-1, gpu-3 end when those machines apply this change.") {
		t.Errorf("changes:\n%s", changes)
	}
	after = *before
	after.Machines = []string{"gpu-3"}
	changes = strings.Join(secrets.Changes(before, &after), "\n")
	if !strings.Contains(changes, "Machines that lose it: dev-1") ||
		!strings.Contains(changes, "The readers' sessions on dev-1 end when that machine applies this change.") {
		t.Errorf("changes:\n%s", changes)
	}
	if changes := strings.Join(secrets.Changes(before, before), "\n"); strings.Contains(changes, "sessions") {
		t.Errorf("no change:\n%s", changes)
	}
}

// The laptop key is a file only its owner reads.
func TestLaptopKey(t *testing.T) {
	path := secrets.KeyFile(t.TempDir(), "org-abcdefghij")
	if _, err := secrets.LoadKey(path); !errors.Is(err, secrets.ErrNoKey) {
		t.Errorf("no key: %v", err)
	}
	id, made, err := secrets.MakeKey(path, now)
	if err != nil || !made {
		t.Fatalf("%v %v", made, err)
	}
	if f, err := os.Open(path); err != nil || localfile.CheckPrivate(f) != nil {
		t.Errorf("the key is not private: %v", err)
	} else {
		f.Close()
	}
	if dir, _ := os.Stat(filepath.Dir(path)); runtime.GOOS != "windows" && dir.Mode().Perm() != 0o700 {
		t.Errorf("directory mode %v", dir.Mode())
	}
	again, made, err := secrets.MakeKey(path, now)
	if err != nil || made || again.Recipient() != id.Recipient() {
		t.Errorf("made again: %v %v", made, err)
	}
	if runtime.GOOS == "windows" {
		return // a Windows access list is refused in internal/localfile's tests
	}
	os.Chmod(path, 0o644)
	if _, err := secrets.LoadKey(path); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Errorf("readable by others: %v", err)
	}
}

// privateDir skips a test where no directory in memory is to be had.
func privateDir(t *testing.T) string {
	t.Helper()
	dir := "/dev/shm"
	if _, err := os.Stat(dir); err != nil {
		t.Skip("no /dev/shm here")
	}
	return ""
}

// The private file is 0600 in a 0700 directory in memory, and it and
// whatever the editor left beside it are gone afterwards.
func TestEditPrivate(t *testing.T) {
	rt := privateDir(t)
	record := filepath.Join(t.TempDir(), "record")
	script := filepath.Join(t.TempDir(), "editor")
	os.WriteFile(script, []byte(`#!/bin/sh
printf '%s\n' "$2" > "$1"
stat -c '%a' "$2" >> "$1"
stat -c '%a' "$(dirname "$2")" >> "$1"
stat -f -c '%T' "$2" >> "$1"
cp "$2" "$2.swp"
printf 'new value' > "$2"
`), 0o755)
	value, err := secrets.Edit(context.Background(), secrets.Editor{Command: "sh " + script + " " + record, RuntimeDir: rt}, []byte("old value"))
	if err != nil {
		if errors.Is(err, secrets.ErrNoPrivateDir) {
			t.Skip(err)
		}
		t.Fatal(err)
	}
	if string(value) != "new value" {
		t.Errorf("value %q", value)
	}
	rec, _ := os.ReadFile(record)
	lines := strings.Split(strings.TrimSpace(string(rec)), "\n")
	if len(lines) != 4 || lines[1] != "600" || lines[2] != "700" || lines[3] != "tmpfs" {
		t.Errorf("the private file: %q", lines)
	}
	if _, err := os.Stat(filepath.Dir(lines[0])); !os.IsNotExist(err) {
		t.Errorf("the private directory is still there: %v", err)
	}
}

// An interrupt while the editor runs ends it, and the private file goes.
func TestEditInterrupted(t *testing.T) {
	rt := privateDir(t)
	record := filepath.Join(t.TempDir(), "record")
	script := filepath.Join(t.TempDir(), "editor")
	os.WriteFile(script, []byte(`#!/bin/sh
printf '%s' "$3" > "$1"
printf 'typed' > "$3"
kill -INT "$2"
sleep 20
`), 0o755)
	start := time.Now()
	_, err := secrets.Edit(context.Background(), secrets.Editor{Command: fmt.Sprintf("sh %s %s %d", script, record, os.Getpid()), RuntimeDir: rt}, nil)
	if errors.Is(err, secrets.ErrNoPrivateDir) {
		t.Skip(err)
	}
	if !errors.Is(err, secrets.ErrInterrupted) {
		t.Fatalf("%v", err)
	}
	if time.Since(start) > 10*time.Second {
		t.Errorf("the editor was not ended")
	}
	path, _ := os.ReadFile(record)
	if _, err := os.Stat(filepath.Dir(string(path))); !os.IsNotExist(err) {
		t.Errorf("the private directory %s is still there: %v", path, err)
	}
}

// PLAN, section 1.3: "gpu-4 is in machines/enrolled.yaml but not signed
// yet: run bunkhouse sign".
func TestUnsignedMachineRefused(t *testing.T) {
	o := org(t)
	id := buildtest.Identity(t, "gpu-4")
	data, _ := o.Tree.Read("machines/enrolled.yaml")
	o.Tree.WriteString("machines/enrolled.yaml", string(data)+fmt.Sprintf("  gpu-4:\n    host_key: %q\n    age_recipient: %s\n    tags: [tag:gpu]\n    enrolled_at: 2026-12-17T09:30:00Z\n", id.HostKey(), id.AgeRecipient()))
	st := state(t, o)
	_, _, err := st.Seal("hf-token", []byte("v"), now)
	if err == nil || !strings.Contains(err.Error(), "gpu-4 is in machines/enrolled.yaml but not signed yet, so hf-token would not reach it: run bunkhouse sign, or ask an admin") {
		t.Errorf("%v", err)
	}
	if _, _, err := st.Seal("models-deploy-key", []byte("v"), now); err != nil {
		t.Errorf("a secret on another tag: %v", err)
	}
}
