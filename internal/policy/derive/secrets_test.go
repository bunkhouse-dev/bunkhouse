package derive_test

import (
	"bytes"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/build/buildtest"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/policy/derive"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/signing/sshsig/sshsigtest"
)

type softKey struct{ *sshsigtest.SoftKey }

func (k softKey) SignSSH(t testing.TB, namespace string, msg []byte) string {
	return k.Sign(t, msg, sshsigtest.Good(namespace))
}

// secretsOrg returns an organisation with C2's examples of secrets and
// dotfiles in its files (buildtest.AddSecretsExample).
func secretsOrg(t *testing.T) *buildtest.Org {
	t.Helper()
	o := buildtest.New(t, softKey{sshsigtest.NewSoftKeyFromSeed(t, sshsig.KeyTypeEd25519, "", "derive/tim")}, "derive")
	o.AddSecretsExample()
	return o
}

func loadTree(t *testing.T, o *buildtest.Org) *load.Policy {
	t.Helper()
	p, findings := load.Load(o.Tree)
	if load.Blocked(findings) {
		t.Fatalf("the tree does not load: %v", findings)
	}
	return p
}

// derived returns the snapshot of the organisation's files, derived on top
// of its newest signed snapshot.
func derived(t *testing.T, o *buildtest.Org, p *load.Policy) *signing.Snapshot {
	t.Helper()
	s, err := derive.SnapshotWith(p, o.Head().Hash, o.Snapshot(), derive.SinceRule{})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := s.Payload()
	if err != nil {
		t.Fatalf("the derived snapshot breaks its table: %v", err)
	}
	parsed, err := signing.ParseSnapshot(payload)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

// Steps 4 and 5 of C2's derivation give C2's example entries: the three live
// secrets of secrets/access.yaml and tim-admin's .bashrc.
func TestSnapshotSecretsAndAdminDotfiles(t *testing.T) {
	o := secretsOrg(t)
	o.Tree.WriteExec("people/admin-dotfiles/tim/bin/hello", []byte("#!/bin/sh\necho hi\n"))
	p := loadTree(t, o)
	s := derived(t, o, p)
	want := []signing.SnapshotSecret{
		{Name: "aws-research", Generation: 1, Tags: []string{"gpu"}, Readers: signing.ReadersGroup, Group: "ml-readers", GID: 40112,
			HomeLink: ".aws/credentials", Restart: signing.RestartManual},
		{Name: "hf-token", Generation: 1, Tags: []string{"gpu"}, Readers: signing.ReadersGroup, Group: "ml-research", GID: 40107,
			EnvVar: "HF_TOKEN", Restart: signing.RestartManual},
		{Name: "models-deploy-key", Generation: 1, Tags: []string{"inference"}, Readers: signing.ReadersRoot,
			Services: []string{"model-server.service"}, Restart: signing.RestartAuto},
	}
	if !reflect.DeepEqual(s.Secrets, want) {
		t.Errorf("secrets:\n%+v\nwant\n%+v", s.Secrets, want)
	}
	if len(s.AdminAccounts) != 1 {
		t.Fatalf("admin accounts %+v", s.AdminAccounts)
	}
	wantFiles := []signing.SignedDotfile{
		{Path: ".bashrc", Mode: 420, Hash: signing.HashOf([]byte(buildtest.AdminBashrc))},
		{Path: "bin/hello", Mode: 493, Hash: signing.HashOf([]byte("#!/bin/sh\necho hi\n"))},
	}
	if !reflect.DeepEqual(s.AdminAccounts[0].Dotfiles, wantFiles) {
		t.Errorf("tim-admin's dotfiles %+v, want %+v", s.AdminAccounts[0].Dotfiles, wantFiles)
	}
}

// A file of people/admin-dotfiles/ that load could not read is not signed
// away: the derivation stops.
func TestSnapshotIncompleteAdminDotfiles(t *testing.T) {
	o := secretsOrg(t)
	o.Tree.WriteString("people/admin-dotfiles/tim/.big", strings.Repeat("x", load.MaxAdminDotfile+1))
	p, _ := load.Load(o.Tree)
	if _, err := derive.SnapshotWith(p, o.Head().Hash, o.Snapshot(), derive.SinceRule{}); !errors.Is(err, derive.ErrIncomplete) {
		t.Errorf("SnapshotWith: %v", err)
	}
	o = secretsOrg(t)
	o.Tree.WriteString("secrets/access.yaml", "schema: 1\nsecrets: []\n")
	p, _ = load.Load(o.Tree)
	if _, err := derive.SnapshotWith(p, o.Head().Hash, o.Snapshot(), derive.SinceRule{}); err == nil {
		t.Error("derived secrets from an access.yaml that did not load")
	}
}

// The outer payload carries the file of each live secret, the team's and
// sarah's dotfiles and tim-admin's content once, and passes Parse and
// CheckAgainst.
func TestOuterSecretsAndDotfiles(t *testing.T) {
	o := secretsOrg(t)
	o.Sign()
	hf := o.WriteSecret("hf-token", []byte("hf_AbCd"))
	// A file under the name of a removed secret travels in no bundle.
	o.Tree.Write("secrets/old-token.sops.yaml", hf)
	// A second file with tim-admin's content travels once.
	o.Tree.WriteString("people/admin-dotfiles/tim/.bash_profile", buildtest.AdminBashrc)
	p := loadTree(t, o)
	s := derived(t, o, p)
	got, err := derive.Outer(p, s)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Secrets) != 1 || got.Secrets[0].Name != "hf-token" || !bytes.Equal(got.Secrets[0].SOPS, hf) {
		t.Errorf("secrets %+v", got.Secrets)
	}
	if len(got.Dotfiles) != 1 || got.Dotfiles[0].Path != ".bashrc" || string(got.Dotfiles[0].Content) != buildtest.TeamBashrc {
		t.Errorf("dotfiles.files %+v", got.Dotfiles)
	}
	if len(got.OwnDotfiles) != 1 || got.OwnDotfiles[0].Username != "sarah" || len(got.OwnDotfiles[0].Files) != 1 ||
		string(got.OwnDotfiles[0].Files[0].Content) != buildtest.SarahVimrc {
		t.Errorf("dotfiles.accounts %+v", got.OwnDotfiles)
	}
	if len(got.AdminDotfiles) != 1 || got.AdminDotfiles[0].Hash != signing.HashOf([]byte(buildtest.AdminBashrc)) {
		t.Errorf("admin_dotfiles %+v", got.AdminDotfiles)
	}
	if err := derive.CheckAgainst(got, s); err != nil {
		t.Error(err)
	}
	got.Serial, got.IssuedAt, got.SourceID, got.AdminsHead = 1, 1797500100, "a1381420c5e7", o.Head().Hash
	got.Privileged = signing.Envelope{Payload: []byte(`{}`)}
	b, err := outer.Build(got)
	if err != nil {
		t.Fatal(err)
	}
	again, err := outer.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(again.OwnDotfiles, got.OwnDotfiles) || !reflect.DeepEqual(again.Secrets, got.Secrets) {
		t.Errorf("the payload does not round-trip: %+v", again)
	}

	// A removed account's own files travel in no bundle.
	o.Edit("people/people.yaml", "    name: \"Sarah\"\n    status: \"active\"\n", "    name: \"Sarah\"\n    status: \"removed\"\n    removed_at: \"2026-12-17T10:00:00Z\"\n")
	got, err = derive.Outer(loadTree(t, o), s)
	if err != nil {
		t.Fatal(err)
	}
	if got.OwnDotfiles != nil {
		t.Errorf("a removed account's dotfiles travel: %+v", got.OwnDotfiles)
	}
}

// C1, "Expected recipients": hosts from the snapshot, laptops of the active
// members of the reader group, none for a root-only secret.
func TestExpectedRecipients(t *testing.T) {
	o := secretsOrg(t)
	p := loadTree(t, o)
	s := derived(t, o, p)
	recipient := func(name string) string { return buildtest.Identity(t, name).AgeRecipient() }
	sorted := func(list ...string) []string { return slices.Sorted(slices.Values(list)) }
	cases := []struct {
		secret          string
		hosts, laptops  []string
		removeSarah, ok bool
	}{
		{"hf-token", []string{recipient("gpu-3")}, sorted(recipient("priya-laptop"), recipient("sarah-laptop")), false, true},
		{"hf-token", []string{recipient("gpu-3")}, []string{recipient("priya-laptop")}, true, true},
		{"aws-research", []string{recipient("gpu-3")}, []string{recipient("sarah-laptop")}, false, true},
		{"models-deploy-key", []string{recipient("inf-1")}, nil, false, true},
		{"old-token", nil, nil, false, false},
	}
	for _, c := range cases {
		q := p
		if c.removeSarah {
			o2 := secretsOrg(t)
			o2.Edit("people/people.yaml", "    name: \"Sarah\"\n    status: \"active\"\n", "    name: \"Sarah\"\n    status: \"removed\"\n    removed_at: \"2026-12-17T10:00:00Z\"\n")
			q = loadTree(t, o2)
		}
		hosts, laptops, err := derive.ExpectedRecipients(s, q, c.secret)
		if (err == nil) != c.ok {
			t.Errorf("%s: error %v", c.secret, err)
			continue
		}
		if !slices.Equal(hosts, c.hosts) || !slices.Equal(laptops, c.laptops) {
			t.Errorf("%s (sarah removed: %v): hosts %q laptops %q, want %q and %q", c.secret, c.removeSarah, hosts, laptops, c.hosts, c.laptops)
		}
	}

	// A host in machines/enrolled.yaml that the snapshot does not list is no
	// recipient.
	extra := buildtest.Identity(t, "gpu-4")
	o.Tree.WriteString("machines/enrolled.yaml", string(must(o.Tree.Read("machines/enrolled.yaml")))+
		"  gpu-4:\n    host_key: \""+extra.HostKey()+"\"\n    age_recipient: "+extra.AgeRecipient()+"\n    tags: [tag:gpu]\n    enrolled_at: 2026-12-17T09:30:00Z\n")
	hosts, _, err := derive.ExpectedRecipients(s, loadTree(t, o), "hf-token")
	if err != nil || !slices.Equal(hosts, []string{recipient("gpu-3")}) {
		t.Errorf("hosts %q, %v", hosts, err)
	}
}
