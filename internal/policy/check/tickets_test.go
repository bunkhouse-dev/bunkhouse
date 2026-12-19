package check_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/policy/check"
	"bunkhouse.io/internal/policy/load"
	"bunkhouse.io/internal/policy/signed"
	"bunkhouse.io/internal/policy/source/memsource"
	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/signingtest"
	"bunkhouse.io/internal/signing/sshsig"
)

// approvalID returns a distinct approval id for each n.
func approvalID(n int) string { return fmt.Sprintf("apr-%026d", n) }

// writeTicket writes approvals/<id>.json: a ticket for account that expires
// at expires, signed by a test admin. Nothing in package check verifies the
// signature; the file only has to be a well-formed ticket.
func writeTicket(t testing.TB, m *memsource.Mem, id, account string, expires time.Time) string {
	t.Helper()
	tk := &signing.Ticket{
		OrgID:           "org-7f3k2m9xq4",
		Epoch:           1,
		AdminsHead:      signing.HashOf([]byte("a head")),
		ApprovalID:      id,
		Account:         account,
		UID:             25000,
		Target:          signing.TicketTarget{Tag: "dev"},
		MinPolicySerial: 1,
		IssuedAt:        expires.Add(-time.Hour).Unix(),
		ExpiresAt:       expires.Unix(),
		Reason:          "a test",
	}
	e := signingtest.SignTicket(t, tk, signingtest.NewAdmin(t, "tim", sshsig.KeyTypeEd25519))
	file, err := signed.WriteTicket(e)
	if err != nil {
		t.Fatal(err)
	}
	path := signed.TicketDir + id + ".json"
	m.Write(path, file)
	return path
}

// The rules of "people/admin-keys/" that tie its files to people: a person,
// not a service account, and a key in one file only (check 5).
func TestAdminKeyFiles(t *testing.T) {
	const (
		tomFile   = "people/admin-keys/tim.pub"
		sarahFile = "people/admin-keys/sarah.pub"
	)
	runRules(t, []rule{
		{"a person's file", func(t *testing.T, m *memsource.Mem) {
			m.WriteString(tomFile, sshKey(1)+" yubikey\n")
		}, nil},
		{"a file for no person", func(t *testing.T, m *memsource.Mem) {
			m.WriteString(sarahFile, sshKey(1)+"\n")
		}, []string{sarahFile + ":0 blocking 5"}},
		{"a file for no person that does not load", func(t *testing.T, m *memsource.Mem) {
			m.WriteString(sarahFile, "")
		}, []string{sarahFile + ":0 blocking 5", sarahFile + ":0 blocking 15"}},
		{"a key in two files", func(t *testing.T, m *memsource.Mem) {
			addPerson(m, "sarah", 10001, 1879048192+65536)
			m.WriteString(tomFile, sshKey(1)+"\n"+sshKey(2)+"\n")
			m.WriteString(sarahFile, sshKey(3)+"\n"+sshKey(2)+" sarah's\n")
		}, []string{tomFile + ":2 blocking 5"}},
		// "The same key may also be in the person's people/keys/ file or in
		// admins.yaml."
		// C1, Fixtures: "a username whose admin name is refused".
		// incus-admin is a refused local group.
		{"a username whose admin name is refused", func(t *testing.T, m *memsource.Mem) {
			addPerson(m, "incus", 10001, 1879048192+65536)
			m.WriteString("people/admin-keys/incus.pub", sshKey(1)+"\n")
		}, []string{"people/people.yaml:8 blocking 2"}},
		// The example's key of tim is in both.
		{"the same key as in people/keys/ and admins.yaml", func(t *testing.T, m *memsource.Mem) {
			m.WriteString(tomFile, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMcRw4aZu1PA9M4Pb6rbL7yPDPx5jaUIb3AyB7XjpGAd\n")
		}, nil},
	})
}

// Check 15's row on tickets: at most 256 that have not expired by the
// checking machine's clock. An expired ticket does not count.
func TestTicketLimit(t *testing.T) {
	m := example(t)
	for i := range 256 {
		writeTicket(t, m, approvalID(i), "tim-admin", now.Add(time.Hour))
	}
	writeTicket(t, m, approvalID(256), "tim-admin", now)
	p, _ := load.Load(m)
	if got := check.TicketLimit(p, now); len(got) != 0 {
		t.Errorf("256 live and one expired: %v", got)
	}
	writeTicket(t, m, approvalID(257), "tim-admin", now.Add(time.Second))
	p, _ = load.Load(m)
	expect(t, check.TicketLimit(p, now), "approvals/:0 blocking 15")
	// The count only goes down as time passes.
	if got := check.TicketLimit(p, now.Add(time.Second)); len(got) != 0 {
		t.Errorf("a second later: %v", got)
	}
}

// Follow-up 2 lists "each unexpired ticket" of a removed person: every
// ticket in approvals/ that names their admin account, has not expired and
// is not revoked.
func TestOutstandingTickets(t *testing.T) {
	const people = "people/people.yaml"
	m := example(t)
	addPerson(m, "sarah", 10001, 1879048192+65536)
	edit(t, m, people, "name: \"sarah\"\n    status: \"active\"", "name: \"sarah\"\n    status: \"removed\"\n    removed_at: \"2026-12-17T09:30:00Z\"")
	live := approvalID(1)
	writeTicket(t, m, live, "sarah-admin", now.Add(time.Hour))
	writeTicket(t, m, approvalID(2), "sarah-admin", now)
	writeTicket(t, m, approvalID(3), "tim-admin", now.Add(time.Hour))
	outstanding := func() []load.Finding {
		t.Helper()
		p, _ := load.Load(m)
		return check.Outstanding(p, now)
	}
	got := outstanding()
	expect(t, got, people+":8 follow-up 2")
	if len(got) == 1 && (!strings.Contains(got[0].Message, "the ticket "+live+" in approvals/"+live+".json, which expires at 2026-12-17T13:00:00Z") ||
		strings.Contains(got[0].Message, approvalID(2)) || strings.Contains(got[0].Message, approvalID(3))) {
		t.Errorf("message: %s", got[0].Message)
	}
	// Revoked, it is no longer outstanding.
	m.WriteString(signed.TicketDir+"revoked", live+"\n")
	expect(t, outstanding())
}

// Check 14 against the base, the parts that need no chain: a ticket file is
// never edited, and a new one does not take an approval_id that the base
// revoked. A file that goes is left to the release check, which has the
// chain.
func TestTicketsAgainstBase(t *testing.T) {
	id := approvalID(1)
	file := signed.TicketDir + id + ".json"
	cases := []struct {
		name         string
		base, change func(t *testing.T, m *memsource.Mem)
		want         []string
	}{
		{"unchanged", func(t *testing.T, m *memsource.Mem) {
			writeTicket(t, m, id, "tim-admin", now.Add(time.Hour))
		}, func(t *testing.T, m *memsource.Mem) {
			writeTicket(t, m, id, "tim-admin", now.Add(time.Hour))
		}, nil},
		{"a ticket file that was edited", func(t *testing.T, m *memsource.Mem) {
			writeTicket(t, m, id, "tim-admin", now.Add(time.Hour))
		}, func(t *testing.T, m *memsource.Mem) {
			writeTicket(t, m, id, "tim-admin", now.Add(2*time.Hour))
		}, []string{file + ":0 blocking 14"}},
		{"a new ticket whose id the base revoked", func(t *testing.T, m *memsource.Mem) {
			m.WriteString(signed.TicketDir+"revoked", id+"\n")
		}, func(t *testing.T, m *memsource.Mem) {
			m.WriteString(signed.TicketDir+"revoked", id+"\n")
			writeTicket(t, m, id, "tim-admin", now.Add(time.Hour))
		}, []string{file + ":0 blocking 14"}},
		{"a new ticket whose id is revoked only now", nil, func(t *testing.T, m *memsource.Mem) {
			m.WriteString(signed.TicketDir+"revoked", id+"\n")
			writeTicket(t, m, id, "tim-admin", now.Add(time.Hour))
		}, nil},
		{"a ticket file that went", func(t *testing.T, m *memsource.Mem) {
			writeTicket(t, m, id, "tim-admin", now.Add(time.Hour))
		}, nil, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			base, change := example(t), example(t)
			if c.base != nil {
				c.base(t, base)
			}
			if c.change != nil {
				c.change(t, change)
			}
			expect(t, againstBase(base, change), c.want...)
		})
	}
}
