package state_test

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/state"
)

// A state.json written before the records of protected hosts were added,
// by an agent of format 1 that knew none of them.
const beforeProtected = `{
  "format": 1,
  "time_floor": 1797500100,
  "bindings": {"accounts": [{"name": "sarah", "id": 10042}], "groups": [{"name": "sarah", "id": 10042}]},
  "retired_bundle_keys": {"ids": ["build-2026-09"]},
  "kind": "delegated",
  "owed_teardowns": [{"name": "sarah", "uid": 10042, "reason": "removed", "since": 1797500100}],
  "in_place": {
    "table": {"accounts": [{"name": "sarah", "uid": 10042, "gid": 10042, "gecos": "Sarah", "home": "/home/sarah", "shell": "/bin/bash", "login": true}], "groups": [{"name": "sarah", "gid": 10042}]},
    "keys": {"sarah": {"uid": 10042, "deadline": 1798104900, "keys": ["ssh-ed25519 AAAA"], "status": "done"}},
    "sudo": {"sarah": {"uid": 10042, "deadline": 1797586500, "status": "done"}},
    "homes": {"sarah": 10042}
  },
  "last_completed_reconcile": 1797500200
}
`

// state.json stays format 1: a file written before the new records opens,
// and reads as having none of them.
func TestStateBeforeProtectedOpens(t *testing.T) {
	dir := newDir(t)
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(beforeProtected), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := state.Open(dir, owner)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	st := s.State()
	if st.Format != 1 || st.InPlace.LocalGroups != nil || st.InPlace.AdminSources != nil || st.Holds != nil || st.Revoked != nil ||
		len(st.Owed) != 1 || st.Owed[0].Event != 0 || st.InPlace.Homes["sarah"] != 10042 {
		t.Errorf("state %+v", st)
	}
}

// The new records go through state.json and come back the same, and a state
// without them writes none of their members.
func TestProtectedRecordsRoundTrip(t *testing.T) {
	dir := newDir(t)
	s := open(t, dir)
	if err := s.Update(func(st *state.State) error { return nil }); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, member := range []string{`"local_groups"`, `"admin_sources"`, `"event"`, `"holds"`, `"revoked_approvals"`, `"tickets"`} {
		if strings.Contains(string(b), member) {
			t.Errorf("an empty state writes %s", member)
		}
	}

	groups := map[string]state.LocalGroupRecord{
		"render": {GID: 109, Members: map[string]state.Status{"sarah": state.Done, "tim": state.Entered}},
		"video":  {GID: 44, Members: map[string]state.Status{"sarah": state.Withdrawing}},
	}
	sources := map[string]state.AdminSource{
		"sarah-admin": {UID: 25042, End: 1797514200},
		"tim-admin":   {UID: 25000, End: 0},
	}
	err = s.Update(func(st *state.State) error {
		st.InPlace.LocalGroups = groups
		st.InPlace.AdminSources = sources
		st.AddOwed(state.Teardown{Name: "sarah", UID: 10042, Reason: "the host became admin-only", Since: 1797500100, Event: 6})
		st.Holds = map[string]int64{"sarah-admin": 18}
		st.Revoked = []string{"apr-01jf3k9t7q2m8x4v6b0n5c1d2e"}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	again, err := state.Open(dir, owner)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	st := again.State()
	if !reflect.DeepEqual(st.InPlace.LocalGroups, groups) || !reflect.DeepEqual(st.InPlace.AdminSources, sources) ||
		len(st.Owed) != 1 || st.Owed[0].Event != 6 || st.Holds["sarah-admin"] != 18 || len(st.Revoked) != 1 {
		t.Errorf("read back %+v, %+v, %+v", st.InPlace.LocalGroups, st.InPlace.AdminSources, st.Owed)
	}
}

// The records of delivered secrets and installed admin dotfiles go through
// state.json and come back the same; a state written before them opens with
// none, and an empty state writes neither member.
func TestSecretAndDotfileRecordsRoundTrip(t *testing.T) {
	dir := newDir(t)
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(beforeProtected), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := state.Open(dir, owner)
	if err != nil {
		t.Fatal(err)
	}
	if st := s.State(); st.InPlace.Secrets != nil || st.InPlace.AdminDotfiles != nil {
		t.Errorf("an old state reads %+v", st.InPlace)
	}
	if err := s.Update(func(st *state.State) error { return nil }); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, member := range []string{`"secrets"`, `"admin_dotfiles"`} {
		if strings.Contains(string(b), member) {
			t.Errorf("a state without the records writes %s", member)
		}
	}

	secrets := map[string]state.SecretRecord{
		"hf-token": {Scope: "sha256:" + strings.Repeat("1", 64), GID: 40107, Readers: []string{"priya", "sarah"},
			File: "sha256:" + strings.Repeat("5", 64), Status: state.Done},
		"models-deploy-key": {Scope: "sha256:" + strings.Repeat("2", 64), Status: state.Entered},
	}
	dotfiles := map[string]map[string]state.InstalledFile{
		"tim-admin": {
			".bashrc":   {Hash: "sha256:" + strings.Repeat("3", 64), Mode: 420, Status: state.Done},
			"bin/hello": {Hash: "sha256:" + strings.Repeat("4", 64), Mode: 493, Status: state.Withdrawing},
		},
	}
	if err := s.Update(func(st *state.State) error {
		st.InPlace.Secrets, st.InPlace.AdminDotfiles = secrets, dotfiles
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	again, err := state.Open(dir, owner)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	st := again.State()
	if !reflect.DeepEqual(st.InPlace.Secrets, secrets) || !reflect.DeepEqual(st.InPlace.AdminDotfiles, dotfiles) {
		t.Errorf("read back %+v, %+v", st.InPlace.Secrets, st.InPlace.AdminDotfiles)
	}
}
