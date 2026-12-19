package daemon_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"bunkhouse.io/internal/agent/state"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/signing"
)

// A host upgraded from a version that kept only the names of the snapshot's
// secrets reads who reads each one from the bundle it already holds, with no
// new bundle: the daemon derives the snapshot again from the checkpoint.
func TestUpgradeRederivesSecrets(t *testing.T) {
	w := newWorld(t)
	org := w.org
	s1 := org.FirstSnapshot(issued - 86400)
	hf := signing.SnapshotSecret{Name: "hf-token", Generation: 1, Tags: []string{"dev"}, Readers: signing.ReadersGroup,
		Group: "ml-research", GID: 40107, EnvVar: "HF_TOKEN", Restart: signing.RestartManual}
	key := signing.SnapshotSecret{Name: "models-deploy-key", Generation: 2, Tags: []string{"dev"}, Readers: signing.ReadersRoot,
		Services: []string{"model-server.service"}, Restart: signing.RestartAuto}
	s2 := org.NextSnapshot(s1, func(s *signing.Snapshot) {
		verifytest.AddDelegatedHost(s, "dev-1", "dev")
		s.Secrets = []signing.SnapshotSecret{hf, key}
	})
	w.agent.Config.Anchor = signing.Anchor{OrgID: verifytest.OrgID, Version: 1, RecordHash: org.First().Hash, PolicySerial: 1, SnapshotHash: s1.Hash}.String()
	w.agent.Verifier = verify.Verifier{Snapshots: verify.Signed{}, Tickets: verify.SignedTickets{}}
	if err := os.WriteFile(w.bundle, org.Bundle(org.DelegatedPayload(t, 7, s2, s1)), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := w.tick(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	want := w.agent.Store.State().Checkpoint.Snapshot.Secrets
	if len(want) != 2 || want[0].Readers != "group" || want[0].GID != 40107 || want[1].Restart != "auto" {
		t.Fatalf("the checkpoint stores %+v", want)
	}

	// The state file as the earlier version wrote it: names only.
	if err := w.agent.Store.Update(func(st *state.State) error {
		for i, sec := range st.Checkpoint.Snapshot.Secrets {
			st.Checkpoint.Snapshot.Secrets[i] = verify.Secret{Name: sec.Name}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(w.dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var stored struct {
		Checkpoint struct {
			Snapshot struct{ Secrets []map[string]any }
		}
	}
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(stored.Checkpoint.Snapshot.Secrets, []map[string]any{{"name": "hf-token"}, {"name": "models-deploy-key"}}) {
		t.Fatalf("state.json does not hold names only:\n%s", data)
	}

	anchor := w.agent.Config.Anchor
	w.start()
	w.agent.Config.Anchor = anchor
	w.agent.Verifier = verify.Verifier{Snapshots: verify.Signed{}, Tickets: verify.SignedTickets{}}
	cp, err := w.agent.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cp.Snapshot.Secrets, want) {
		t.Errorf("re-derived %+v, want %+v", cp.Snapshot.Secrets, want)
	}
	if err := w.agent.Reconcile(); err != nil {
		t.Errorf("reconcile after the upgrade: %v\n%s", err, w.log.String())
	}

	// A bundle whose snapshot is not the one the checkpoint names is
	// refused, not read.
	if err := w.agent.Store.Update(func(st *state.State) error {
		st.Checkpoint.SnapshotHash = signing.HashOf([]byte("another")).String()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	w.start()
	if _, err := w.agent.Checkpoint(); err == nil {
		t.Error("re-derived from a snapshot that is not the checkpoint's")
	}
}
