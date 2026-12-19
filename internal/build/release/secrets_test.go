package release_test

import (
	"errors"
	"strings"
	"testing"

	"bunkhouse.io/internal/build/buildtest"
	"bunkhouse.io/internal/build/release"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/policy/derive"
	"bunkhouse.io/internal/signing"
)

// secretsOrg is the organisation of buildtest.AddSecretsExample, signed,
// with the files of its three live secrets: C1's secrets (one removed),
// team dotfiles, own dotfiles and signed admin dotfiles.
func secretsOrg(t *testing.T) *buildtest.Org {
	t.Helper()
	o := org(t)
	o.AddSecretsExample()
	o.Sign()
	for _, name := range []string{"aws-research", "hf-token", "models-deploy-key"} {
		o.WriteSecret(name, []byte("value of "+name))
	}
	return o
}

// Review cli H10, for secrets and dotfiles: the release check passes a
// tree with secrets and every kind of dotfiles, with no follow-up, and the
// comparisons with the base find nothing.
func TestSecretsPass(t *testing.T) {
	o := secretsOrg(t)
	v, err := check(t, hist(t, o.State()), o.Anchor())
	if err != nil {
		t.Fatal(err)
	}
	if len(v.FollowUps) != 0 || len(v.Snapshot.Secrets) != 3 || len(v.Snapshot.AdminAccounts[0].Dotfiles) != 1 {
		t.Errorf("follow-ups %v, snapshot %+v", v.FollowUps, v.Snapshot)
	}
	findings, found, err := v.Compare("s0")
	if err != nil || !found || len(findings) != 0 {
		t.Errorf("against itself: %v %v %v", findings, found, err)
	}
}

// C1's trees that must fail, of secrets and admin dotfiles, at the release
// check and against the base.
func TestSecretsFail(t *testing.T) {
	// "an admin dotfile that changed with no new snapshot"
	o := secretsOrg(t)
	o.Tree.WriteString("people/admin-dotfiles/tim/.bashrc", buildtest.AdminBashrc+"alias rm='rm -rf'\n")
	if _, err := check(t, hist(t, o.State()), o.Anchor()); !errors.Is(err, release.ErrSnapshot) || !strings.Contains(err.Error(), "run bunkhouse sign") {
		t.Errorf("an admin dotfile changed and not signed: %v", err)
	}

	// "an admin dotfile for someone with no admin account"
	o = secretsOrg(t)
	o.Tree.WriteString("people/admin-dotfiles/sarah/.bashrc", "x\n")
	if _, err := check(t, hist(t, o.State()), o.Anchor()); !errors.Is(err, release.ErrFindings) || !strings.Contains(err.Error(), "people/admin-dotfiles/sarah/: blocking 12: ") {
		t.Errorf("an admin dotfile with no admin account: %v", err)
	}

	// "a secret whose generation went down"
	o = secretsOrg(t)
	o.Edit("secrets/access.yaml", "  old-token:\n    generation: 2\n", "  old-token:\n    generation: 3\n")
	o.Sign()
	base, anchor := o.State(), o.Anchor()
	o.Edit("secrets/access.yaml", "  old-token:\n    generation: 3\n", "  old-token:\n    generation: 2\n")
	o.Sign()
	expect(t, compare(t, base, o.State(), anchor), "secrets/access.yaml:23 blocking 11")

	// A secret entry that was present at the base is deleted.
	o = secretsOrg(t)
	base, anchor = o.State(), o.Anchor()
	o.Edit("secrets/access.yaml", "  old-token:\n    generation: 2\n    machines:\n      - \"tag:gpu\"\n    status: \"removed\"\n", "")
	o.Sign()
	expect(t, compare(t, base, o.State(), anchor), "secrets/access.yaml:0 blocking 4")
}

// Follow-up 1 at the release check: a host signed into tag:gpu after the
// file was written is listed by name, with the command that fixes it.
func TestSecretsFollowUp(t *testing.T) {
	o := secretsOrg(t)
	gpu4 := buildtest.Identity(t, "gpu-4")
	enrolled, _ := o.Tree.Read("machines/enrolled.yaml")
	o.Tree.WriteString("machines/enrolled.yaml", string(enrolled)+"  gpu-4:\n    host_key: \""+gpu4.HostKey()+"\"\n    age_recipient: "+gpu4.AgeRecipient()+"\n    tags: [tag:gpu]\n    enrolled_at: 2026-12-17T09:30:00Z\n")
	appendTo(o, "retired-ids", "host_key "+gpu4.HostKey()+" gpu-4 2026-12-17\nage_recipient "+gpu4.AgeRecipient()+" gpu-4 2026-12-17\n")
	o.Sign()
	v, err := check(t, hist(t, o.State()), o.Anchor())
	if err != nil {
		t.Fatal(err)
	}
	expect(t, v.FollowUps, "secrets/aws-research.sops.yaml:0 follow-up 1", "secrets/hf-token.sops.yaml:0 follow-up 1")
	for _, f := range v.FollowUps {
		if !strings.Contains(f.Message, "add the host gpu-4") || !strings.Contains(f.Message, "bunkhouse secret sync") {
			t.Errorf("%s", f)
		}
	}
}

// BundleSize measures bundle.json as it is written: never less, and within
// a few bytes.
func TestBundleSize(t *testing.T) {
	o := secretsOrg(t)
	o.Approve("tim-admin", "tag:inference", buildtest.Now, 2*3600e9, "debug OOM on inf-1")
	o.Sign()
	v, err := check(t, hist(t, o.State()), o.Anchor())
	if err != nil {
		t.Fatal(err)
	}
	p, err := derive.Outer(v.Policy, v.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	p.Serial, p.IssuedAt, p.SourceID, p.AdminsHead, p.Privileged = 12, buildtest.Now.Unix(), "a1381420c5e7", v.Head().Hash, v.Privileged
	for _, tf := range v.Policy.Tickets {
		p.Approvals = append(p.Approvals, tf.Envelope)
	}
	size, err := release.BundleSize(p, v.Chain)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := outer.Build(p)
	if err != nil {
		t.Fatal(err)
	}
	file, err := signing.OuterEnvelope{AdminsChain: v.Chain, Payload: payload,
		Signatures: []signing.BundleSignature{{KeyID: buildtest.BundleKeyID, Signature: make([]byte, 64)}}}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if size.Bytes < len(file) || size.Bytes > len(file)+64 {
		t.Errorf("measured %d bytes, and bundle.json is %d", size.Bytes, len(file))
	}
	total := 0
	for _, part := range size.Parts {
		total += part.Bytes
	}
	// Each part is rounded up to whole base64 quanta.
	if total < size.Bytes-64 || total > size.Bytes+4*len(size.Parts) {
		t.Errorf("the parts add up to %d of %d: %+v", total, size.Bytes, size.Parts)
	}
	if err := size.Check(); err != nil {
		t.Error(err)
	}

	big := release.Size{Bytes: 70 << 20, Parts: []release.Part{{"secrets/a.sops.yaml", 60 << 20}, {"dotfiles/", 9 << 20}, {"approvals/", 300 << 10}}}
	err = big.Check()
	if !errors.Is(err, release.ErrTooLarge) || !strings.Contains(err.Error(), "it would be 70.0 MiB. The largest parts: secrets/a.sops.yaml 60.0 MiB, dotfiles/ 9.0 MiB, approvals/ 300 KiB.") {
		t.Errorf("%v", err)
	}
}
