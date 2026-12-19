package daemon_test

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/daemon"
	"bunkhouse.io/internal/agent/identity"
	"bunkhouse.io/internal/agent/system"
	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/signingtest"
	"bunkhouse.io/internal/sopsfile"
	"bunkhouse.io/internal/sopsfile/agex25519"
)

// C3's example under "Resealing a root-only secret", on dev hosts:
// models-deploy-key is root-only on tag dev and delivered on dev-1, whose
// age key this host holds. dev-2 is enrolled, and the snapshot that adds it
// reaches dev-1. The reseal on dev-1 gives a file for both, and nobody types
// the value again.
func TestReseal(t *testing.T) {
	w := newWorld(t)
	org := w.org
	id, err := identity.New(rand.Reader, time.Unix(issued, 0))
	if err != nil {
		t.Fatal(err)
	}
	w.fake.Files[identity.Path] = id.Encode()
	idPath := filepath.Join(t.TempDir(), "identity.json")
	if err := os.WriteFile(idPath, id.Encode(), 0o600); err != nil {
		t.Fatal(err)
	}

	key := signing.SnapshotSecret{Name: "models-deploy-key", Generation: 1, Tags: []string{"dev"}, Readers: signing.ReadersRoot, Restart: signing.RestartManual}
	hf := signing.SnapshotSecret{Name: "hf-token", Generation: 1, Tags: []string{"dev"}, Readers: signing.ReadersGroup,
		Group: "ml-research", GID: 40107, Restart: signing.RestartManual}
	s1 := org.FirstSnapshot(issued - 86400)
	s2 := org.NextSnapshot(s1, func(s *signing.Snapshot) {
		verifytest.AddDelegatedHost(s, "dev-1", "dev")
		verifytest.AddDelegatedHost(s, "dev-2", "dev")
		verifytest.AddDelegatedHost(s, "gpu-1", "gpu")
		for i := range s.Hosts {
			if s.Hosts[i].Name == "dev-1" {
				s.Hosts[i].AgeRecipient = id.AgeRecipient()
			}
		}
		s.Secrets = []signing.SnapshotSecret{hf, key}
	})
	seal := func(s signing.SnapshotSecret, value string, recipients ...string) []byte {
		t.Helper()
		scope, err := signing.SecretScope(verifytest.OrgID, s)
		if err != nil {
			t.Fatal(err)
		}
		b, err := sopsfile.Seal(sopsfile.Document{Scope: scope, Value: []byte(value)}, recipients, time.Unix(issued, 0))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	// The files as they were before dev-2 was enrolled: for dev-1 only.
	p := org.DelegatedPayload(t, 7, s2, s1)
	p.Secrets = []outer.Secret{
		{Name: "hf-token", SOPS: seal(hf, "hf_AbCd", id.AgeRecipient())},
		{Name: "models-deploy-key", SOPS: seal(key, "deploy-key", id.AgeRecipient())},
	}
	w.agent.Config.Anchor = signing.Anchor{OrgID: verifytest.OrgID, Version: 1, RecordHash: org.First().Hash, PolicySerial: 1, SnapshotHash: s1.Hash}.String()
	w.agent.Verifier = verify.Verifier{Snapshots: verify.Signed{}, Tickets: verify.SignedTickets{}}
	if err := os.WriteFile(w.bundle, org.Bundle(p), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := w.tick(); err != nil {
		t.Fatalf("%v\n%s", err, w.log.String())
	}
	if string(w.fake.Files[system.SecretsDir+"/models-deploy-key"]) != "deploy-key" {
		t.Fatalf("the secret is not delivered:\n%s", w.log.String())
	}

	owner := uint32(os.Getuid())
	wall := time.Unix(issued+7200, 0)
	out, err := daemon.Reseal(w.agent.Config, owner, idPath, "models-deploy-key", s2.Hash.String(), wall)
	if err != nil {
		t.Fatal(err)
	}
	f, err := sopsfile.Parse(out)
	if err != nil {
		t.Fatalf("the new file: %v", err)
	}
	want := []string{id.AgeRecipient(), signingtest.AgeRecipient("dev-2")}
	slices.Sort(want)
	if got := f.Recipients(); !slices.Equal(got, want) {
		t.Errorf("recipients %v, want %v", got, want)
	}
	if !f.LastModified.Equal(wall) {
		t.Errorf("lastmodified %v", f.LastModified)
	}
	age, err := agex25519.ParseIdentity(id.AgeIdentity)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := sopsfile.Open(f, age)
	if err != nil {
		t.Fatal(err)
	}
	scope, _ := signing.SecretScope(verifytest.OrgID, key)
	if string(doc.Value) != "deploy-key" || doc.CheckScope(scope) != nil {
		t.Errorf("the new file holds %q under %s", doc.Value, doc.Scope)
	}
	if b, _ := os.ReadFile(w.bundle); len(b) == 0 {
		t.Fatal("the bundle is gone")
	}

	refusals := []struct {
		name, secret, hash string
		rule               int
	}{
		{"another snapshot", "models-deploy-key", s1.Hash.String(), 1},
		{"a group secret", "hf-token", s2.Hash.String(), 2},
		{"no such secret", "nope", s2.Hash.String(), 2},
	}
	for _, r := range refusals {
		out, err := daemon.Reseal(w.agent.Config, owner, idPath, r.secret, r.hash, wall)
		var re *daemon.ResealError
		if !errors.As(err, &re) || re.Rule != r.rule || out != nil {
			t.Errorf("%s: %v, want a refusal by check %d", r.name, err, r.rule)
		}
	}

	// Checks 2 and 3 against variants of the checkpoint.
	other, err := agex25519.Generate()
	if err != nil {
		t.Fatal(err)
	}
	variants := []struct {
		name   string
		change func(s *signing.Snapshot, p *outer.Payload)
		rule   int
	}{
		{"a secret on another tag", func(s *signing.Snapshot, p *outer.Payload) {
			s.Secrets[1].Tags = []string{"gpu"}
		}, 2},
		{"a host the snapshot does not list", func(s *signing.Snapshot, p *outer.Payload) {
			s.Hosts = slices.DeleteFunc(s.Hosts, func(h signing.SnapshotHost) bool { return h.Name == "dev-1" })
		}, 2},
		{"no file", func(s *signing.Snapshot, p *outer.Payload) { p.Secrets = p.Secrets[:1] }, 3},
		{"a file for another host", func(s *signing.Snapshot, p *outer.Payload) {
			p.Secrets[1].SOPS = seal(key, "deploy-key", other.Recipient())
		}, 3},
		{"another secret's file", func(s *signing.Snapshot, p *outer.Payload) {
			p.Secrets[1].SOPS = p.Secrets[0].SOPS
		}, 3},
		{"a file outside the profile", func(s *signing.Snapshot, p *outer.Payload) {
			p.Secrets[1].SOPS = []byte("scope: x\nvalue: y\n")
		}, 3},
	}
	for _, v := range variants {
		snap := *s2.Snapshot
		snap.Hosts = slices.Clone(snap.Hosts)
		snap.Secrets = slices.Clone(snap.Secrets)
		payload := *p
		payload.Secrets = slices.Clone(p.Secrets)
		v.change(&snap, &payload)
		out, err := daemon.ResealFile(verifytest.OrgID, &snap, &payload, hostKey, age, "models-deploy-key", wall)
		var re *daemon.ResealError
		if !errors.As(err, &re) || re.Rule != v.rule || out != nil {
			t.Errorf("%s: %v, want a refusal by check %d", v.name, err, v.rule)
		}
	}
}
