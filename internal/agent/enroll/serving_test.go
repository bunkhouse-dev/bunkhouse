package enroll

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/identity"
	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/verify"
)

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// A host serves a bundle only once a reconcile of that bundle has
// completed. A reconcile that completed before the bundle was committed
// does not count, though its now may be later than the bundle's issued_at.
func TestServingWaitsForTheReconcileOfTheCheckpoint(t *testing.T) {
	id, err := identity.New(zeroReader{}, time.Unix(1797500000, 0))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "agent")
	owner := uint32(os.Getuid())
	s, err := state.Create(dir, owner)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	snap := verify.Snapshot{
		Hosts: []verify.Host{{Name: "dev-2", HostKey: id.HostKey(), Tags: []string{"dev"}}},
		Tags:  []verify.Tag{{Name: "dev", Kind: verify.Delegated}},
	}
	commit := func(payload string) {
		t.Helper()
		if err := s.Commit([]byte("{}"), func(st *state.State) error {
			st.Checkpoint = &state.Checkpoint{IssuedAt: 1797500100, PayloadHash: payload, Snapshot: snap}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	e := &Enroller{StateDir: dir, StateOwner: owner}

	// The host's last reconcile was of the bundle before, at 1797500200.
	commit("sha256:old")
	if err := s.Update(func(st *state.State) error {
		st.LastReconcile = 1797500200
		st.ReconciledPayload = "sha256:old"
		st.InPlace.Table = &state.Table{}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	commit("sha256:new")
	if ok, err := e.serving(id); err != nil || ok {
		t.Errorf("before the new bundle is reconciled: %v %v", ok, err)
	}
	if err := s.Update(func(st *state.State) error { st.ReconciledPayload = "sha256:new"; return nil }); err != nil {
		t.Fatal(err)
	}
	if ok, err := e.serving(id); err != nil || !ok {
		t.Errorf("after: %v %v", ok, err)
	}
}
