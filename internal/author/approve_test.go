package author

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/sshsig"
)

// bunkhouse approve writes a ticket that passes rules 1 and 2 under the
// head, in the same change that adds the admin account and signs it (C1,
// "people/admin-keys/": "One proposed change adds people/admin-keys/sarah.pub,
// an admin runs bunkhouse sign, and the same admin runs bunkhouse approve").
// A team of one approves their own admin account with every quorum at 1.
func TestReviewSigningH2(t *testing.T) {
	o := newProtectedOrg(t, "", false)
	r := o.w.must(o.run("tim", "sign"))
	wantIn(t, "sign", r.stdout, "+ admin account tim-admin (uid 25000) is created", "; since 2")

	id, r := o.newTicket("tim", "tim", "--tag", "inference", "--for", "4h", "--reason", "debug OOM on inf-1")
	wantIn(t, "approve", r.stdout,
		"tim-admin (uid 25000) is active, with root, on every machine with the protected tag inference, now inf-1",
		"from 2026-12-17T10:00:00Z to 2026-12-17T14:00:00Z (4h)",
		"reason: debug OOM on inf-1",
		"approval 1: distinct admins who must sign a ticket",
		"Still outstanding for removed people:\n  none",
		"Ticket "+id+": 1 of the 1 admins it needs (quorum.approval) have signed.",
		"Wrote approvals/"+id+".json in",
	)
	tk, e := o.ticket(id)
	head := o.head()
	if err := signing.VerifyTicket(tk, e, head, head.OrgID); err != nil {
		t.Fatalf("the ticket does not pass rules 1 and 2 under the head: %v", err)
	}
	if head.Version != 1 || tk.AdminsHead != head.Hash || tk.MinPolicySerial != 2 || tk.UID != 25000 || tk.Account != "tim-admin" ||
		tk.Target.Tag != "inference" || tk.IssuedAt != o.w.now.Unix() || tk.ExpiresAt != o.w.now.Add(4*time.Hour).Unix() {
		t.Errorf("the ticket is %+v", tk)
	}
	// A host target names the host's key; --for 7d is the longest.
	hostID, _ := o.newTicket("tim", "tim-admin", "--host", "inf-1", "--for", "7d", "--reason", "a week", "--start", "2026-12-18T00:00:00Z")
	hk, _ := o.ticket(hostID)
	if i := slices.IndexFunc(o.snapshot().Hosts, func(h signing.SnapshotHost) bool { return h.Name == "inf-1" }); i < 0 || !hk.Target.HostKey.Equal(o.snapshot().Hosts[i].HostKey) {
		t.Errorf("the host ticket names %v", hk.Target)
	}
	if hk.ExpiresAt-hk.IssuedAt != signing.MaxTicketDuration {
		t.Errorf("--for 7d gives %d seconds", hk.ExpiresAt-hk.IssuedAt)
	}
	// The change passes the blocking checks with both tickets in it.
	releaseCheck(t, o.dir, o.first, o.w.now.Unix(), findIn(readDir(t, o.base).snapshot.Payload))
}

// What approve refuses (PLAN reading 3, the stricter one).
func TestApproveRefuses(t *testing.T) {
	o := newProtectedOrg(t, "", false)
	// Before the change is signed, its files give another snapshot than
	// the signed one, and approve does not sign under it.
	r := o.run("tim", "approve", "tim", "--tag", "inference", "--for", "1h", "--reason", "x")
	if r.code == 0 || !strings.Contains(r.stderr, "authored with bunkhouse sign first") {
		t.Errorf("approve on an unsigned change: %+v", r)
	}
	o.w.must(o.run("tim", "sign"))

	eve := o.w.key("eve", sshsig.KeyTypeEd25519)
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"an unknown account", []string{"priya", "--tag", "inference", "--for", "1h", "--reason", "x"}, "priya-admin is not an admin account of snapshot 2"},
		{"an unknown tag", []string{"tim", "--tag", "gpu", "--for", "1h", "--reason", "x"}, "the tag gpu is not a tag of snapshot 2"},
		{"a delegated tag", []string{"tim", "--tag", "dev", "--for", "1h", "--reason", "x"}, "the tag dev is delegated"},
		{"an unknown host", []string{"tim", "--host", "inf-9", "--for", "1h", "--reason", "x"}, "--host inf-9: no machine of that name"},
		{"a delegated host", []string{"tim", "--host", "dev-1", "--for", "1h", "--reason", "x"}, "the host dev-1 carries no protected tag"},
		{"7 days and a second", []string{"tim", "--tag", "inference", "--for", "168h0m1s", "--reason", "x"}, "a ticket runs at most 7 days"},
		{"a start in the past", []string{"tim", "--tag", "inference", "--for", "1h", "--reason", "x", "--start", "2026-12-17T09:59:59Z"}, "is in the past"},
		{"a reason that is too long", []string{"tim", "--tag", "inference", "--for", "1h", "--reason", strings.Repeat("x", 201)}, "reason is not 1 to 200"},
		{"a key of no admin", []string{"tim", "--tag", "inference", "--for", "1h", "--reason", "x", "--key", eve}, "is not a signing key of any admin"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := o.run("tim", "approve", c.args...)
			if r.code == 0 || !strings.Contains(r.stderr, c.want) {
				t.Errorf("approve %q: exit %d, stderr:\n%s\nwant %q", c.args, r.code, r.stderr, c.want)
			}
		})
	}
	if ids := o.tickets(); len(ids) != 0 {
		t.Errorf("refused approvals wrote %v", ids)
	}

	// Usage mistakes.
	for _, args := range [][]string{
		{"tim", "--for", "1h", "--reason", "x"},
		{"tim", "--tag", "inference", "--host", "inf-1", "--for", "1h", "--reason", "x"},
		{"tim", "--tag", "inference", "--reason", "x"},
		{"tim", "--tag", "inference", "--for", "1h"},
		{"--cosign", "apr-nope"},
		{"--cosign", "apr-01jf3k9t7q2m8x4v6b0n5c1d2e", "--tag", "inference"},
		{"--cosign", "apr-01jf3k9t7q2m8x4v6b0n5c1d2e", "--revoke", "apr-01jf3k9t7q2m8x4v6b0n5c1d2e"},
	} {
		if r := o.run("tim", "approve", args...); r.code != 2 {
			t.Errorf("approve %q: exit %d, want 2; stderr %s", args, r.code, r.stderr)
		}
	}

	// An id that is taken is refused: the random source gives the same
	// bytes twice.
	d := o.w.deps("tim")
	d.random = zeroes{}
	run := func() result {
		return o.w.run("tim", "", func(deps) cli.Command { return approveCommand(d) },
			"approve", "--base", o.base, "--dir", o.dir, "--key", o.tim, "--yes", "--anchor", o.first.String(), "tim", "--tag", "inference", "--for", "1h", "--reason", "x")
	}
	o.w.must(run())
	if r := run(); r.code == 0 || !strings.Contains(r.stderr, "is taken already") {
		t.Errorf("a taken id: %+v", r)
	}
}

// With quorum.approval 2, the first approval does not reach the quorum and
// a second admin's --cosign makes it count, changing no byte of the
// payload. C1: "the co-signing of tickets [is] not fixed here"; PLAN
// reading 2.
func TestApproveCosign(t *testing.T) {
	o := newProtectedOrg(t, "1,1,2", true)
	o.w.must(o.run("tim", "sign"))
	id, r := o.newTicket("tim", "tim", "--tag", "inference", "--for", "2h", "--reason", "needs two")
	wantIn(t, "approve", r.stdout, "1 of the 2 admins it needs", "It waits for a co-signer among: priya.", "bunkhouse approve --cosign "+id)
	tk, before := o.ticket(id)
	head := o.head()
	if err := signing.VerifyTicket(tk, before, head, head.OrgID); !errors.Is(err, signing.ErrQuorum) {
		t.Fatalf("one signature of two: %v", err)
	}

	// The build leaves it out until it reaches the quorum.
	if ids := o.build(); len(ids) != 0 {
		t.Errorf("the build carries %v before the co-signature", ids)
	}

	// tim cannot co-sign his own ticket again.
	r = o.w.must(o.run("tim", "approve", "--cosign", id))
	wantIn(t, "a second touch by tim", r.stdout, "You have signed ticket "+id+" already, as tim.", "1 of the 2")

	r = o.w.must(o.run("priya", "approve", "--cosign", id))
	wantIn(t, "co-signing", r.stdout, "What you are about to co-sign", "Signed so far by: tim.", "You sign ticket "+id+" as priya.", "2 of the 2 admins it needs")
	_, after := o.ticket(id)
	if string(after.Payload) != string(before.Payload) || len(after.Signatures) != 2 || !sameEnvelope(signing.Envelope{Payload: after.Payload, Signatures: after.Signatures[1:]}, before) {
		t.Errorf("co-signing changed the ticket: %d signatures", len(after.Signatures))
	}
	if err := signing.VerifyTicket(tk, after, head, head.OrgID); err != nil {
		t.Errorf("two signatures of two: %v", err)
	}
	if ids := o.build(); !slices.Equal(ids, []string{id}) {
		t.Errorf("the build carries %v once the ticket is co-signed, want %s", ids, id)
	}

	// A ticket file that is accepted is never edited.
	o.accept()
	if r := o.run("priya", "approve", "--cosign", id); r.code == 0 || !strings.Contains(r.stderr, "never edited") {
		t.Errorf("co-signing an accepted ticket: %+v", r)
	}
	// A ticket that was edited by hand does not verify.
	id2, _ := o.newTicket("tim", "tim", "--tag", "inference", "--for", "1h", "--reason", "edited")
	path := filepath.Join(o.dir, "approvals", id2+".json")
	o.write("approvals/"+id2+".json", strings.Replace(mustRead(t, path), `"reason": "edited"`, `"reason": "edite!"`, 1))
	if r := o.run("priya", "approve", "--cosign", id2); r.code == 0 || !strings.Contains(r.stderr, "do not verify") {
		t.Errorf("co-signing an edited ticket: %+v", r)
	}
}

// approve --revoke writes the line and signs; the snapshot carries it. A
// new admins record empties approvals/revoked, and sign lists the live
// tickets that it ends.
func TestApproveRevokeThenSign(t *testing.T) {
	o := newProtectedOrg(t, "", false)
	o.w.must(o.run("tim", "sign"))
	revoked, _ := o.newTicket("tim", "tim", "--tag", "inference", "--for", "4h", "--reason", "to revoke")
	kept, _ := o.newTicket("tim", "tim", "--host", "inf-1", "--for", "4h", "--reason", "to keep")
	o.accept()

	r := o.w.must(o.run("tim", "approve", "--revoke", revoked))
	wantIn(t, "revoke", r.stdout, "Wrote "+revoked+" as a line of approvals/revoked", "+ revoked ticket "+revoked, "Snapshot 3, replacing 2",
		"Live tickets this change affects:\n  "+revoked+" (tim-admin (uid 25000) on tag inference", "is revoked by this change",
		"Wrote admins.chain.json, approvals/revoked, privileged.sig.json in", "revoke "+revoked+"; signed snapshot 3")
	if got := mustRead(t, filepath.Join(o.dir, "approvals/revoked")); got != revoked+"\n" {
		t.Errorf("approvals/revoked is %q", got)
	}
	if s := o.snapshot(); s.PolicySerial != 3 || !slices.Equal(s.RevokedApprovals, []string{revoked}) {
		t.Errorf("snapshot %d revokes %v", s.PolicySerial, s.RevokedApprovals)
	}
	o.accept()

	// A refused signing puts the file back.
	other := "apr-01jf3k9t7q2m8x4v6b0n5c1d2e"
	eve := o.w.key("eve", sshsig.KeyTypeEd25519)
	if r := o.run("tim", "approve", "--revoke", other, "--key", eve); r.code == 0 {
		t.Errorf("revoke signed with a key of no admin: %+v", r)
	}
	if got := mustRead(t, filepath.Join(o.dir, "approvals/revoked")); got != revoked+"\n" {
		t.Errorf("after a refused signing, approvals/revoked is %q", got)
	}

	// A new admins record: the file is emptied, and the live ticket ends.
	editFile(t, o.dir, "admins.yaml", "privileged: 24h", "privileged: 12h")
	r = o.w.must(o.run("tim", "sign"))
	wantIn(t, "sign", r.stdout, "approvals/revoked is emptied", "- revoked ticket "+revoked,
		kept+" (tim-admin (uid 25000) on host inf-1", "ends: it is signed under admins record version 1, and this change signs version 2")
	if strings.Contains(r.stdout, revoked+" (tim-admin") {
		t.Errorf("sign lists the revoked ticket as live:\n%s", r.stdout)
	}
	if got := mustRead(t, filepath.Join(o.dir, "approvals/revoked")); got != "" {
		t.Errorf("approvals/revoked is %q, want it empty", got)
	}
	if s := o.snapshot(); len(s.RevokedApprovals) != 0 {
		t.Errorf("the snapshot under the new record revokes %v", s.RevokedApprovals)
	}
	releaseCheck(t, o.dir, o.first, o.w.now.Unix(), o.remembered)
}

// sign lists the live tickets that a change to an account's keys or to a
// tag's hosts affects (C2, "A ticket follows the account and the tag").
func TestSignListsAffectedTickets(t *testing.T) {
	o := newProtectedOrg(t, "", false)
	o.w.must(o.run("tim", "sign"))
	id, _ := o.newTicket("tim", "tim", "--tag", "inference", "--for", "4h", "--reason", "follows")
	o.accept()

	o.appendTo("people/admin-keys/tim.pub", accountKey(t, "tim-admin-2")+" tim@desktop\n")
	o.appendTo("machines/enrolled.yaml", infHost(t, "inf-2"))
	r := o.w.must(o.run("tim", "sign"))
	wantIn(t, "sign", r.stdout, id+" (tim-admin (uid 25000) on tag inference",
		"the keys of tim-admin change, and the ticket covers the new ones",
		"the hosts of tag inference change from inf-1 to inf-1, inf-2",
		"revoke it in the same change: bunkhouse approve --revoke <approval_id>")
	o.accept()

	// The key file is deleted: the account leaves the snapshot.
	if err := os.Remove(filepath.Join(o.dir, "people/admin-keys/tim.pub")); err != nil {
		t.Fatal(err)
	}
	r = o.w.must(o.run("tim", "sign"))
	wantIn(t, "sign", r.stdout, "- admin account tim-admin is revoked", "tim-admin leaves the snapshot (its key file is deleted)")
}

// approve writes no ticket past C1's limit of 256 that have not expired.
func TestApproveTicketLimit(t *testing.T) {
	p := &load.Policy{}
	for range 255 {
		p.Tickets = append(p.Tickets, load.TicketFile{Ticket: &signing.Ticket{ExpiresAt: 101}})
	}
	p.Tickets = append(p.Tickets, load.TicketFile{Ticket: &signing.Ticket{ExpiresAt: 100}}, load.TicketFile{})
	if err := roomForTicket(p, 100); err != nil {
		t.Errorf("255 live tickets and one expired: %v", err)
	}
	p.Tickets[255].Ticket.ExpiresAt = 101
	if err := roomForTicket(p, 100); err == nil || !strings.Contains(err.Error(), "holds 256 tickets") {
		t.Errorf("256 live tickets: %v", err)
	}
}
