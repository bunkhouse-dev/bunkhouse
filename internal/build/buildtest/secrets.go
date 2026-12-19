package buildtest

import (
	"crypto/sha256"
	"fmt"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/identity"
	"bunkhouse.io/internal/policy/derive"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/sopsfile"
)

// AccessExample is C1's example of secrets/access.yaml, byte for byte: the
// three secrets of C2's example under "Privileged snapshot" and one removed
// secret.
const AccessExample = `schema: 1
secrets:
  aws-research:
    generation: 1
    machines:
      - "tag:gpu"
    reader_group: "group:ml-readers"
    home_link: ".aws/credentials"
  hf-token:
    generation: 1
    machines:
      - "tag:gpu"
    reader_group: "group:ml-research"
    env_var: "HF_TOKEN"
  models-deploy-key:
    generation: 1
    machines:
      - "tag:inference"
    services:
      - "model-server.service"
    restart: "auto"
  old-token:
    generation: 2
    machines:
      - "tag:gpu"
    status: "removed"
`

// The files AddSecretsExample writes into the dotfiles trees.
const (
	TeamBashrc  = "# Managed by Bunkhouse\n[ -f /etc/bashrc ] && . /etc/bashrc\n"
	SarahVimrc  = "set number\nsyntax on\n"
	AdminBashrc = "# tim-admin\nset -o vi\n"
)

// adminKeyLine is tim's admin key: the example's own key for tim, which New
// replaces in admins.yaml with the test's.
const adminKeyLine = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd tim"

// Identity returns a host or laptop identity drawn from name: the same keys
// on every run. Its AgeRecipient is the recipient that AddSecretsExample
// writes for name, and its age identity decrypts what is sealed to it.
func Identity(t testing.TB, name string) *identity.Identity {
	t.Helper()
	id, err := identity.New(&seeded{seed: "bunkhouse test identity, not a secret: " + name}, time.Unix(Now.Unix(), 0))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// seeded is a reader of bytes drawn from a seed by SHA-256 in counter mode.
type seeded struct {
	seed string
	n    int
	buf  []byte
}

func (s *seeded) Read(p []byte) (int, error) {
	for i := range p {
		if len(s.buf) == 0 {
			sum := sha256.Sum256(fmt.Appendf(nil, "%s %d", s.seed, s.n))
			s.n++
			s.buf = sum[:]
		}
		p[i], s.buf = s.buf[0], s.buf[1:]
	}
	return len(p), nil
}

// AddSecretsExample adds to the organisation what C2's examples of secrets
// and dotfiles need, and signs the part that can be signed today:
//
//   - people priya (10001) and sarah (10002), each with a laptop age key in
//     people/keys/<username>.age (Identity("priya-laptop") and
//     Identity("sarah-laptop"));
//   - the groups ml-research (40107: priya, sarah) and ml-readers (40112:
//     sarah);
//   - the protected tags gpu, where ml-research may log in, and inference,
//     which is admin-only;
//   - the hosts gpu-3 (tag:gpu) and inf-1 (tag:inference), whose keys are
//     Identity("gpu-3") and Identity("inf-1");
//   - the admin account tim-admin;
//
// with their lines in retired-ids, and signs. Then it writes, unsigned,
// secrets/access.yaml (AccessExample), the team's .bashrc in dotfiles/,
// sarah's own .vimrc in people/dotfiles/sarah/ and tim-admin's .bashrc in
// people/admin-dotfiles/tim/. A test calls Sign to sign them. No secret
// file is written: a test writes its own with WriteSecret, after Sign.
func (o *Org) AddSecretsExample() {
	o.t.Helper()
	const day = "2026-12-17"
	appendText := func(path, text string) {
		data, _ := o.Tree.Read(path)
		o.Tree.WriteString(path, string(data)+text)
	}
	appendText("people/people.yaml", `  priya:
    uid: 10001
    subid_start: 1879113728
    name: "Priya"
    status: "active"
  sarah:
    uid: 10002
    subid_start: 1879179264
    name: "Sarah"
    status: "active"
`)
	appendText("groups.yaml", `  ml-research:
    gid: 40107
    members: [user:priya, user:sarah]
  ml-readers:
    gid: 40112
    members: [user:sarah]
`)
	o.Tree.WriteString("machines/gpu.yaml", "schema: 1\nlogin: [group:ml-research]\n")
	o.Tree.WriteString("machines/inference.yaml", "schema: 1\nadmin_only: true\n")
	retired := fmt.Sprintf("uid 10001 priya %[1]s\nsubid 1879113728 priya %[1]s\nuid 10002 sarah %[1]s\nsubid 1879179264 sarah %[1]s\n"+
		"gid 40107 ml-research %[1]s\ngid 40112 ml-readers %[1]s\ntag gpu protected %[1]s\ntag inference protected %[1]s\n", day)
	for _, h := range []struct{ name, tag string }{{"gpu-3", "gpu"}, {"inf-1", "inference"}} {
		id := Identity(o.t, h.name)
		appendText("machines/enrolled.yaml", fmt.Sprintf("  %s:\n    host_key: %q\n    age_recipient: %s\n    tags: [tag:%s]\n    enrolled_at: %sT09:30:00Z\n",
			h.name, id.HostKey(), id.AgeRecipient(), h.tag, day))
		retired += fmt.Sprintf("host_key %s %s %s\nage_recipient %s %s %s\n", id.HostKey(), h.name, day, id.AgeRecipient(), h.name, day)
	}
	appendText("retired-ids", retired)
	for _, user := range []string{"priya", "sarah"} {
		o.Tree.WriteString("people/keys/"+user+".age", Identity(o.t, user+"-laptop").AgeRecipient()+"\n")
	}
	o.AddAdminKeys("tim", adminKeyLine)
	o.Sign()

	o.Tree.WriteString("secrets/access.yaml", AccessExample)
	o.Tree.WriteString("dotfiles/.bashrc", TeamBashrc)
	o.Tree.WriteString("people/dotfiles/sarah/.vimrc", SarahVimrc)
	o.Tree.WriteString("people/admin-dotfiles/tim/.bashrc", AdminBashrc)
}

// WriteSecret writes secrets/<name>.sops.yaml as bunkhouse secret set does:
// value sealed under the scope of the secret's entry in the newest signed
// snapshot, for the expected recipients that snapshot and the tree give
// (C1, "How bunkhouse secret writes"). The secret must be signed: call Sign
// first. It returns the file's bytes.
func (o *Org) WriteSecret(name string, value []byte) []byte {
	o.t.Helper()
	s := o.Snapshot()
	var entry *signing.SnapshotSecret
	for i := range s.Secrets {
		if s.Secrets[i].Name == name {
			entry = &s.Secrets[i]
		}
	}
	if entry == nil {
		o.t.Fatalf("buildtest: the newest snapshot has no secret %s: sign it first", name)
	}
	scope, err := signing.SecretScope(s.OrgID, *entry)
	if err != nil {
		o.t.Fatal(err)
	}
	hosts, laptops, err := derive.ExpectedRecipients(s, o.Policy(), name)
	if err != nil {
		o.t.Fatal(err)
	}
	b, err := sopsfile.Seal(sopsfile.Document{Scope: scope, Value: value}, append(hosts, laptops...), time.Unix(o.Clock, 0))
	if err != nil {
		o.t.Fatal(err)
	}
	o.Tree.Write("secrets/"+name+".sops.yaml", b)
	return b
}
