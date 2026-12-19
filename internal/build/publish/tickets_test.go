package publish

import (
	"errors"
	"slices"
	"testing"
	"time"

	"bunkhouse.io/internal/build/buildtest"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/signingtest"
	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/signing/sshsig/sshsigtest"
)

type softKey struct{ *sshsigtest.SoftKey }

func (k softKey) SignSSH(t testing.TB, namespace string, msg []byte) string {
	return k.Sign(t, msg, sshsigtest.Good(namespace))
}

// The builder carries a ticket only when it passes under the head, has not
// expired by the bundle's issued_at and is not revoked, sorted by
// approval_id (C2, "What the builder guarantees").
func TestLiveTickets(t *testing.T) {
	o := buildtest.New(t, softKey{sshsigtest.NewSoftKeyFromSeed(t, sshsig.KeyTypeEd25519, "", "tickets/tim")}, "tickets")
	o.AddAdminKeys("tim", signingtest.LoginKey("tim-admin").String()+" laptop")
	o.Sign()
	now := buildtest.Now
	underOld := o.Approve("tim-admin", "tag:dev", now.Add(-time.Hour), 4*time.Hour, "under the previous record")
	o.Edit("admins.yaml", "privileged: 24h", "privileged: 12h")
	o.Sign()
	live := o.Approve("tim-admin", "tag:dev", now.Add(-time.Hour), 4*time.Hour, "live")
	later := o.Approve("tim-admin", "dev-1", now.Add(time.Hour), time.Hour, "not started, and carried")
	expired := o.Approve("tim-admin", "tag:dev", now.Add(-2*time.Hour), time.Hour, "expired at issued_at")
	revoked := o.Approve("tim-admin", "tag:dev", now.Add(-time.Hour), 4*time.Hour, "revoked")
	o.Revoke(revoked)
	o.Sign()

	p := o.Policy()
	// A ticket with its signatures taken away falls short of the quorum.
	i := slices.IndexFunc(p.Tickets, func(tf load.TicketFile) bool { return tf.ID == live })
	unsigned := p.Tickets[i]
	unsigned.Envelope.Signatures = nil
	p.Tickets = append(p.Tickets, unsigned)

	head := &signing.SignedRecord{AdminsRecord: o.Head()}
	got, err := liveTickets(p, head, o.Snapshot(), head.OrgID, now.Unix())
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, e := range got {
		tk, err := signing.WellFormedTicket(e)
		if err != nil {
			t.Fatal(err)
		}
		if err := signing.VerifyTicket(tk, e, head, head.OrgID); err != nil {
			t.Errorf("a carried ticket does not pass under the head: %v", err)
		}
		ids = append(ids, tk.ApprovalID)
	}
	want := []string{live, later}
	slices.Sort(want)
	if !slices.Equal(ids, want) {
		t.Errorf("carried %v, want %v (left out: %s under the previous record, %s expired, %s revoked)", ids, want, underOld, expired, revoked)
	}

	// More live tickets than a bundle carries stop the build.
	many := *p
	many.Tickets = nil
	for range 257 {
		many.Tickets = append(many.Tickets, p.Tickets[i])
	}
	if _, err := liveTickets(&many, head, o.Snapshot(), head.OrgID, now.Unix()); !errors.Is(err, ErrTooManyTickets) {
		t.Errorf("257 live tickets: %v", err)
	}
}
