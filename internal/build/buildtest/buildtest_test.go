package buildtest_test

import (
	"slices"
	"testing"
	"time"

	"bunkhouse.io/internal/build/buildtest"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/signingtest"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/signing/sshsig/sshsigtest"
)

type softKey struct{ *sshsigtest.SoftKey }

func (k softKey) SignSSH(t testing.TB, namespace string, msg []byte) string {
	return k.Sign(t, msg, sshsigtest.Good(namespace))
}

// AddAdminKeys then Sign gives a snapshot with the admin account; Approve
// writes a ticket that passes rules 1 and 2 under the head; Revoke then Sign
// carries the revocation in the snapshot.
func TestAdminKeysApproveRevoke(t *testing.T) {
	o := buildtest.New(t, softKey{sshsigtest.NewSoftKeyFromSeed(t, sshsig.KeyTypeEd25519, "", "buildtest/tim")}, "buildtest")
	key := signingtest.LoginKey("tim-admin").String()
	o.AddAdminKeys("tim", key+" laptop")
	o.Sign()
	s, err := signing.ParseSnapshot(o.Snapshots[len(o.Snapshots)-1].Payload)
	if err != nil {
		t.Fatal(err)
	}
	if s.PolicySerial != 2 || len(s.AdminAccounts) != 1 || s.AdminAccounts[0].Name != "tim-admin" ||
		s.AdminAccounts[0].UID != 25000 || s.AdminAccounts[0].Since != 2 || s.AdminAccounts[0].Keys[0].String() != key {
		t.Fatalf("snapshot %d, admin accounts %+v", s.PolicySerial, s.AdminAccounts)
	}
	// Nothing changed, so nothing is signed: since is copied from the base.
	o.Sign()
	if len(o.Snapshots) != 2 {
		t.Errorf("an unchanged tree signed snapshot %d", len(o.Snapshots))
	}

	start := buildtest.Now.Add(-time.Hour)
	id := o.Approve("tim-admin", "tag:dev", start, 2*time.Hour, "test the helper")
	host := o.Approve("tim-admin", "dev-1", start, time.Hour, "a host target")
	if id == host || signing.ValidApprovalID(id) != nil || len(o.Tickets) != 2 {
		t.Fatalf("ids %s, %s", id, host)
	}
	p := o.Policy()
	if len(p.Tickets) != 2 {
		t.Fatalf("tickets %+v", p.Tickets)
	}
	head := &signing.SignedRecord{AdminsRecord: o.Head()}
	for _, tf := range p.Tickets {
		if tf.Ticket == nil || tf.ID != tf.Ticket.ApprovalID {
			t.Fatalf("ticket file %+v", tf)
		}
		if err := signing.VerifyTicket(tf.Ticket, tf.Envelope, head, head.OrgID); err != nil {
			t.Error(err)
		}
		if tf.Ticket.UID != 25000 || tf.Ticket.MinPolicySerial != 2 || tf.Ticket.IssuedAt != start.Unix() {
			t.Errorf("ticket %+v", tf.Ticket)
		}
	}
	byID := func(id string) *signing.Ticket {
		i := slices.IndexFunc(p.Tickets, func(tf load.TicketFile) bool { return tf.ID == id })
		return p.Tickets[i].Ticket
	}
	if byID(id).Target.Tag != "dev" || !byID(host).Target.HostKey.Equal(s.Hosts[0].HostKey) {
		t.Error("the targets")
	}

	o.Revoke(host)
	o.Revoke(id)
	o.Revoke(id)
	o.Sign()
	s, err = signing.ParseSnapshot(o.Snapshots[len(o.Snapshots)-1].Payload)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{id, host}
	slices.Sort(want)
	if s.PolicySerial != 3 || !slices.Equal(s.RevokedApprovals, want) || s.AdminAccounts[0].Since != 2 {
		t.Errorf("snapshot %d: revoked %v, since %d", s.PolicySerial, s.RevokedApprovals, s.AdminAccounts[0].Since)
	}
	if data, _ := o.Tree.Read(signed.TicketDir + "revoked"); string(data) != want[0]+"\n"+want[1]+"\n" {
		t.Errorf("approvals/revoked is %q", data)
	}
}

// AddSecretsExample signs the people, groups, tags, hosts and admin account,
// and leaves the secrets and dotfiles unsigned, loading with no blocking
// finding.
func TestAddSecretsExample(t *testing.T) {
	o := buildtest.New(t, softKey{sshsigtest.NewSoftKeyFromSeed(t, sshsig.KeyTypeEd25519, "", "buildtest/tim")}, "buildtest")
	o.AddSecretsExample()
	s := o.Snapshot()
	if len(s.Hosts) != 3 || len(s.Tags) != 3 || len(s.AdminAccounts) != 1 || len(s.Secrets) != 0 {
		t.Fatalf("snapshot %+v", s)
	}
	if s.Hosts[1].Name != "gpu-3" || s.Hosts[1].AgeRecipient != buildtest.Identity(t, "gpu-3").AgeRecipient() {
		t.Errorf("gpu-3: %+v", s.Hosts[1])
	}
	p, findings := load.Load(o.Tree)
	if load.Blocked(findings) {
		t.Errorf("findings: %v", findings)
	}
	if p.SecretAccess == nil || len(p.SecretAccess.Secrets) != 4 || len(p.Dotfiles) != 1 || len(p.OwnDotfiles["sarah"]) != 1 || len(p.AdminDotfiles["tim"]) != 1 {
		t.Errorf("the unsigned files: %+v %+v %+v %+v", p.SecretAccess, p.Dotfiles, p.OwnDotfiles, p.AdminDotfiles)
	}
}
