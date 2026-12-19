package state_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/verify"
)

// owner is the UID that the records of a test belong to.
var owner = uint32(os.Getuid())

// newDir makes an empty directory for records, mode 0700.
func newDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "agent")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func open(t *testing.T, dir string) *state.Store {
	t.Helper()
	s, err := state.Create(dir, owner)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestEmpty(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "agent")
	s := open(t, dir)
	st := s.State()
	if st.Format != state.Format || st.Checkpoint != nil || st.TimeFloor != 0 {
		t.Errorf("a new store holds %+v", st)
	}
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("directory %v %v", info, err)
	}
	if s.Dir() != dir {
		t.Errorf("Dir %s", s.Dir())
	}
	if _, err := s.Bundle(); err == nil {
		t.Error("a bundle with no checkpoint")
	}
}

func TestUpdateLasts(t *testing.T) {
	dir := newDir(t)
	s := open(t, dir)
	err := s.Update(func(st *state.State) error {
		st.TimeFloor = 1797500100
		st.Bindings.AddAccount("sarah", 10042)
		st.Bindings.AddAccount("priya", 10007)
		st.Bindings.AddAccount("sarah", 10042)
		st.Bindings.AddGroup("ml-research", 40107)
		st.Kind = verify.Delegated
		st.AddOwed(state.Teardown{Name: "tim", UID: 10001, Reason: "removed"})
		st.AddOwed(state.Teardown{Name: "tim", UID: 10001, Reason: "again"})
		st.InPlace.Keys = map[string]state.KeysFile{"sarah": {UID: 10042, Deadline: 5, Keys: []string{"k"}, Status: state.Done}}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	st := open(t, dir).State()
	if st.TimeFloor != 1797500100 || st.Kind != verify.Delegated {
		t.Errorf("reopened %+v", st)
	}
	if len(st.Bindings.Accounts) != 2 || st.Bindings.Accounts[0].Name != "priya" || len(st.Bindings.Groups) != 1 {
		t.Errorf("bindings %+v", st.Bindings)
	}
	if len(st.Owed) != 1 || st.Owed[0].Reason != "removed" || !st.Owes(10001) || st.Owes(10042) {
		t.Errorf("owed %+v", st.Owed)
	}
	st.DropOwed(10001)
	if len(st.Owed) != 0 {
		t.Errorf("owed after drop %+v", st.Owed)
	}
	if st.InPlace.Keys["sarah"].Status != state.Done {
		t.Errorf("in place %+v", st.InPlace)
	}
	info, err := os.Stat(filepath.Join(dir, "state.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("state.json %v %v", info, err)
	}
}

func TestUpdateFails(t *testing.T) {
	dir := newDir(t)
	s := open(t, dir)
	boom := errors.New("boom")
	if err := s.Update(func(st *state.State) error { st.TimeFloor = 9; return boom }); !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
	if s.State().TimeFloor != 0 {
		t.Error("a failed update changed the state")
	}
	if b, err := os.ReadFile(filepath.Join(dir, "state.json")); err != nil || strings.Contains(string(b), `"time_floor": 9`) {
		t.Errorf("a failed update wrote: %s %v", b, err)
	}
}

func TestCopies(t *testing.T) {
	s := open(t, newDir(t))
	if err := s.Update(func(st *state.State) error {
		st.InPlace.Homes = map[string]uint32{"sarah": 10042}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	st := s.State()
	st.InPlace.Homes["tim"] = 10001
	if len(s.State().InPlace.Homes) != 1 {
		t.Error("a change to a copy reached the store")
	}
}

func TestCommit(t *testing.T) {
	dir := newDir(t)
	s := open(t, dir)
	commit := func(bundle string, serial int64) {
		t.Helper()
		err := s.Commit([]byte(bundle), func(st *state.State) error {
			st.Checkpoint = &state.Checkpoint{Serial: serial, Snapshot: verify.Snapshot{PolicySerial: 18}}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	commit("first", 1)
	commit("second", 2)

	s.Close()
	s = open(t, dir)
	b, err := s.Bundle()
	if err != nil || string(b) != "second" {
		t.Fatalf("bundle %q %v", b, err)
	}
	if s.State().Checkpoint.Serial != 2 || s.State().Checkpoint.Snapshot.PolicySerial != 18 {
		t.Errorf("checkpoint %+v", s.State().Checkpoint)
	}
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if len(names) != 2 {
		t.Errorf("the directory holds %v", names)
	}

	// A bundle file that does not hash to its name is refused.
	name := s.State().Checkpoint.Bundle
	if err := os.WriteFile(filepath.Join(dir, name), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Bundle(); err == nil {
		t.Error("a changed bundle file was read")
	}

	// A commit must set a checkpoint, and a failing one changes nothing.
	if err := s.Commit([]byte("x"), func(st *state.State) error { st.Checkpoint = nil; return nil }); err == nil {
		t.Error("a commit without a checkpoint")
	}
	boom := errors.New("boom")
	if err := s.Commit([]byte("y"), func(*state.State) error { return boom }); !errors.Is(err, boom) {
		t.Errorf("got %v", err)
	}
	if s.State().Checkpoint.Bundle != name {
		t.Error("a failed commit changed the checkpoint")
	}
}

func TestOpenRefuses(t *testing.T) {
	for name, content := range map[string]string{
		"not JSON":       "{",
		"unknown member": `{"format":1,"surprise":true}`,
		"other format":   `{"format":2}`,
		"two values":     `{"format":1} {"format":1}`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := newDir(t)
			if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := state.Open(dir, owner); err == nil {
				t.Error("opened")
			}
		})
	}
	t.Run("unreadable", func(t *testing.T) {
		dir := newDir(t)
		if err := os.Mkdir(filepath.Join(dir, "state.json"), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := state.Open(dir, owner); err == nil {
			t.Error("opened")
		}
	})
	t.Run("not a directory", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := state.Open(filepath.Join(file, "agent"), owner); err == nil {
			t.Error("opened")
		}
	})
}

func TestWriteFails(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes into a read-only directory")
	}
	dir := newDir(t)
	s := open(t, dir)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	if err := s.Update(func(*state.State) error { return nil }); err == nil {
		t.Error("wrote into a read-only directory")
	}
	if err := s.Commit([]byte("b"), func(*state.State) error { return nil }); err == nil {
		t.Error("committed into a read-only directory")
	}
}

func TestTableLookups(t *testing.T) {
	var none *state.Table
	if _, ok := none.Account("a"); ok {
		t.Error("a nil table has an account")
	}
	if _, ok := none.Group("a"); ok {
		t.Error("a nil table has a group")
	}
	tbl := &state.Table{
		Accounts: []state.Account{{Name: "sarah", UID: 10042}},
		Groups:   []state.Group{{Name: "sarah", GID: 10042}},
	}
	if a, ok := tbl.Account("sarah"); !ok || a.UID != 10042 {
		t.Error("no sarah")
	}
	if _, ok := tbl.Account("tim"); ok {
		t.Error("a tim")
	}
	if g, ok := tbl.Group("sarah"); !ok || g.GID != 10042 {
		t.Error("no group sarah")
	}
	if _, ok := tbl.Group("tim"); ok {
		t.Error("a group tim")
	}
}

func TestFormatIsDocumented(t *testing.T) {
	b, err := os.ReadFile("state.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, member := range []string{`"checkpoint"`, `"time_floor"`, `"bindings"`, `"retired_bundle_keys"`, `"kind"`, `"enrolled_kind"`, `"owed_teardowns"`, `"in_place"`, `"last_completed_reconcile"`, `"last_completed_reconcile_payload"`} {
		if !strings.Contains(string(b), "//\t  "+member) {
			t.Errorf("the package comment does not show %s", member)
		}
	}
}
