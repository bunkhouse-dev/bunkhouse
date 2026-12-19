package signing_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing"
	"bunkhouse.io/internal/signing/signingtest"
)

// The vector of the ticket: the worked example under "Canonical bytes" in
// C2, 370 bytes with SHA-256 exampleTicketSum (example.json, with no newline
// at the end), and its envelope signed by priya and tim with the keys of the
// test chain (example.envelope.json). C2, Test vectors: the vectors include
// "a ticket signed with the test keys". The example's admins_head is made up
// (C2 says so), so the envelope passes VerifyAdminSigned under the test
// chain's head and fails rule 1 of VerifyTicket.
const (
	ticketDir        = "testdata/ticket"
	exampleTicketSum = "fc38b8cfc7ec47761728f83128ffbe0be8f03531b390237547f35744ccc0e1f1"
)

func readTicketFile(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(ticketDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// exampleTicket returns the example ticket of C2, as it parses.
func exampleTicket(t testing.TB) *signing.Ticket {
	t.Helper()
	ticket, err := signing.ParseTicket(readTicketFile(t, "example.json"))
	if err != nil {
		t.Fatal(err)
	}
	return ticket
}

// The envelope file, made from the example and the seeds.
func ticketEnvelopeFile(t *testing.T) []byte {
	t.Helper()
	e := signingtest.SignTicket(t, exampleTicket(t), priya(t), tim(t))
	v, err := e.Value(signing.MaxTicket)
	if err != nil {
		t.Fatal(err)
	}
	return bytesOf(t, v)
}

// example.envelope.json is what the seeds make, byte for byte.
func TestVectorTicketIsCurrent(t *testing.T) {
	want := ticketEnvelopeFile(t)
	path := filepath.Join(ticketDir, "example.envelope.json")
	if *updateVectors {
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(ticketEnvelopeFile(t), want) {
		t.Error("the envelope differs between two runs")
	}
	if got := readTicketFile(t, "example.envelope.json"); !bytes.Equal(got, want) {
		t.Errorf("%s is not what the seeds make; run go test ./internal/signing -run TestVector -update", path)
	}
}

// C2, Canonical bytes: the example's payload is these 370 bytes, and "Their
// SHA-256 is fc38b8cf...". ParseTicket then Payload gives them back.
func TestTicketExample(t *testing.T) {
	payload := readTicketFile(t, "example.json")
	if len(payload) != 370 {
		t.Errorf("example.json has %d bytes", len(payload))
	}
	if sum := sha256.Sum256(payload); hex.EncodeToString(sum[:]) != exampleTicketSum {
		t.Errorf("the SHA-256 is %x", sum)
	}
	ticket, err := signing.ParseTicket(payload)
	if err != nil {
		t.Fatal(err)
	}
	head, _ := signing.ParseHash("sha256:5d0c0f3e8a41152c8789140a1960f46a8d13bbc8b2c66881b19cea9b17687fd8")
	want := &signing.Ticket{
		OrgID:           "org-7f3k2m9xq4",
		Epoch:           1,
		AdminsHead:      head,
		ApprovalID:      "apr-01jf3k9t7q2m8x4v6b0n5c1d2e",
		Account:         "sarah-admin",
		UID:             25042,
		Target:          signing.TicketTarget{Tag: "inference"},
		MinPolicySerial: 18,
		IssuedAt:        1797499800,
		ExpiresAt:       1797514200,
		Reason:          "debug OOM on inf-1",
	}
	if !reflect.DeepEqual(ticket, want) {
		t.Errorf("the example parses to %+v", ticket)
	}
	again, err := ticket.Payload()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again, payload) {
		t.Errorf("Payload gives\n%s", again)
	}

	// The envelope, read from its file, holds the example and passes as
	// an admin-signed object under the head of the test chain.
	obj, err := signing.Decode(readTicketFile(t, "example.envelope.json"), signing.Rules{MaxBytes: signing.MaxBundleFile, Canonical: true})
	if err != nil {
		t.Fatal(err)
	}
	e, err := signing.ParseEnvelope(obj, signing.MaxTicket)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(e.Payload, payload) {
		t.Error("the envelope holds another payload")
	}
	if _, err := signing.WellFormedTicket(e); err != nil {
		t.Errorf("the envelope is not a well-formed ticket: %v", err)
	}
	h := testChain(t).records[2]
	tally, err := signing.VerifyAdminSigned(e.Payload, signing.TicketDomain, e.Signatures, signing.Judge{
		Admins: h.Admins, Quorum: h.Quorum.Approval, Domain: signing.TicketDomain,
	})
	if err != nil || strings.Join(tally.Signers, " ") != "priya tim" {
		t.Errorf("the envelope: %v, signed by %v", err, tally.Signers)
	}
}

// A host target is written "ed25519:" and the key's base64, and reads back.
func TestTicketHostTarget(t *testing.T) {
	ticket := exampleTicket(t)
	ticket.Target = signing.TicketTarget{HostKey: signingtest.HostKey("inf-1")}
	payload, err := ticket.Payload()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(payload, []byte(`"target":{"host_key":"ed25519:`)) {
		t.Errorf("the payload is %s", payload)
	}
	back, err := signing.ParseTicket(payload)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back, ticket) {
		t.Errorf("it reads back as %+v", back)
	}
}

// ParseTicket refuses the example broken one way, for each row of the table
// under "Approval ticket" in C2 and for the value rules and limits that hold
// for every payload.
func TestParseTicketRefuses(t *testing.T) {
	example := string(readTicketFile(t, "example.json"))
	hostKey := `"ed25519:` + signing.EncodeBase64(signingtest.HostKey("inf-1")) + `"`
	edit := func(old, new string) []byte {
		if !strings.Contains(example, old) {
			t.Fatalf("the example has no %s", old)
		}
		return []byte(strings.Replace(example, old, new, 1))
	}
	long := strings.Repeat("x", signing.MaxTicket+1-len(example)+len("debug OOM on inf-1"))
	for _, c := range []struct {
		name    string
		payload []byte
		want    error
	}{
		// "target: an object with exactly one member: tag ... or host_key".
		{"two members in target", edit(`{"tag":"inference"}`, `{"host_key":`+hostKey+`,"tag":"inference"}`), signing.ErrTicketTarget},
		{"an empty target", edit(`{"tag":"inference"}`, `{}`), signing.ErrTicketTarget},
		{"another member in target", edit(`{"tag":"inference"}`, `{"host":"inf-1"}`), signing.ErrTicketTarget},
		{"a tag that is not a tag name", edit(`"inference"`, `"Inference"`), signing.ErrTicketTarget},
		{"a host key of the wrong form", edit(`{"tag":"inference"}`, `{"host_key":"inf-1"}`), signing.ErrTicketTarget},
		{"a target that is a string", edit(`{"tag":"inference"}`, `"inference"`), signing.ErrValueKind},
		// Value rules: "No floats. No nulls".
		{"a float", edit(`"epoch":1,`, `"epoch":1.0,`), signing.ErrPayload},
		{"a null", edit(`"debug OOM on inf-1"`, `null`), signing.ErrPayload},
		// "expires_at is later than issued_at by at most 604800 (7 days)."
		{"7 days and 1 second", edit(`"expires_at":1797514200`, `"expires_at":1798104601`), signing.ErrTicketTimes},
		{"expires_at equal to issued_at", edit(`"expires_at":1797514200`, `"expires_at":1797499800`), signing.ErrTicketTimes},
		{"expires_at before issued_at", edit(`"expires_at":1797514200`, `"expires_at":1797499799`), signing.ErrTicketTimes},
		// "uid: integer in 25000-39999".
		{"uid 24999", edit(`"uid":25042`, `"uid":24999`), signing.ErrTicketAccount},
		{"uid 40000", edit(`"uid":25042`, `"uid":40000`), signing.ErrTicketAccount},
		// "account: admin account name", and C2, Identity, on the
		// reserved prefixes.
		{"account systemd-admin", edit(`"sarah-admin"`, `"systemd-admin"`), signing.ErrTicketAccount},
		{"account bunkhouse-x-admin", edit(`"sarah-admin"`, `"bunkhouse-x-admin"`), signing.ErrTicketAccount},
		{"account without -admin", edit(`"sarah-admin"`, `"sarah"`), signing.ErrTicketAccount},
		// Limits: "One ticket payload: 4 KiB".
		{"4 KiB and 1 byte", edit(`"debug OOM on inf-1"`, `"`+long+`"`), signing.ErrPayload},
		// The other rows.
		{"another domain", edit(`"bunkhouse-approval-v1"`, `"bunkhouse-privileged-policy-v1"`), signing.ErrDomain},
		{"an org id of capitals", edit(`"org-7f3k2m9xq4"`, `"org-7F3K2M9XQ4"`), signing.ErrOrgID},
		{"epoch 0", edit(`"epoch":1,`, `"epoch":0,`), signing.ErrEpoch},
		{"admins_head of capitals", edit(`sha256:5d0c`, `sha256:5D0C`), signing.ErrTicketHead},
		{"an approval id with an l", edit(`apr-01jf`, `apr-01lf`), signing.ErrApprovalID},
		{"min_policy_serial 0", edit(`"min_policy_serial":18`, `"min_policy_serial":0`), signing.ErrMinPolicySerial},
		{"an empty reason", edit(`"debug OOM on inf-1"`, `""`), signing.ErrReason},
		{"a reason of 201 characters", edit(`"debug OOM on inf-1"`, `"`+strings.Repeat("r", 201)+`"`), signing.ErrReason},
		{"a reason with a tab", edit(`"debug OOM on inf-1"`, `"debug\tOOM"`), signing.ErrPayload},
		{"an unknown member", edit(`"uid":25042}`, `"uid":25042,"extra":1}`), signing.ErrMembers},
		{"a missing member", edit(`"reason":"debug OOM on inf-1",`, ``), signing.ErrMembers},
		{"a member twice", edit(`"uid":25042}`, `"uid":25042,"uid":25043}`), signing.ErrPayload},
		{"uid as a string", edit(`"uid":25042`, `"uid":"25042"`), signing.ErrValueKind},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.name == "4 KiB and 1 byte" && len(c.payload) != signing.MaxTicket+1 {
				t.Fatalf("the payload has %d bytes", len(c.payload))
			}
			_, err := signing.ParseTicket(c.payload)
			if !errors.Is(err, c.want) {
				t.Errorf("got %v, want %v", err, c.want)
			}
		})
	}

	// A reason of 200 characters and a ticket of exactly 7 days pass.
	for _, ok := range [][]byte{
		edit(`"debug OOM on inf-1"`, `"`+strings.Repeat("r", 200)+`"`),
		edit(`"expires_at":1797514200`, `"expires_at":1798104600`),
	} {
		if _, err := signing.ParseTicket(ok); err != nil {
			t.Errorf("refused: %v", err)
		}
	}
}

// Payload refuses a ticket that ParseTicket would refuse, so that no tool
// signs one.
func TestTicketPayloadRefuses(t *testing.T) {
	for name, change := range map[string]func(*signing.Ticket){
		"both targets":   func(x *signing.Ticket) { x.Target.HostKey = signingtest.HostKey("inf-1") },
		"no target":      func(x *signing.Ticket) { x.Target.Tag = "" },
		"8 days":         func(x *signing.Ticket) { x.ExpiresAt = x.IssuedAt + 8*86400 },
		"no reason":      func(x *signing.Ticket) { x.Reason = "" },
		"a bad id":       func(x *signing.Ticket) { x.ApprovalID = "apr-1" },
		"a newline":      func(x *signing.Ticket) { x.Reason = "a\nb" },
		"a low uid":      func(x *signing.Ticket) { x.UID = 10042 },
		"no org":         func(x *signing.Ticket) { x.OrgID = "" },
		"policy serial":  func(x *signing.Ticket) { x.MinPolicySerial = 0 },
		"systemd-admin":  func(x *signing.Ticket) { x.Account = "systemd-admin" },
		"a short host":   func(x *signing.Ticket) { x.Target = signing.TicketTarget{HostKey: make([]byte, 31)} },
		"a zero host":    func(x *signing.Ticket) { x.Target = signing.TicketTarget{HostKey: make([]byte, 32)} },
		"negative times": func(x *signing.Ticket) { x.IssuedAt, x.ExpiresAt = -10, -5 },
	} {
		ticket := exampleTicket(t)
		change(ticket)
		if _, err := ticket.Payload(); err == nil {
			t.Errorf("%s: Payload wrote it", name)
		}
	}
}

func TestValidApprovalID(t *testing.T) {
	for _, ok := range []string{"apr-01jf3k9t7q2m8x4v6b0n5c1d2e", "apr-zzzzzzzzzzzzzzzzzzzzzzzzzz"} {
		if err := signing.ValidApprovalID(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "apr-", "apr-01jf3k9t7q2m8x4v6b0n5c1d2", "apr-01jf3k9t7q2m8x4v6b0n5c1d2ee",
		"apr-01jf3k9t7q2m8x4v6b0n5c1d2i", "apr-01jf3k9t7q2m8x4v6b0n5c1d2E", "APR-01jf3k9t7q2m8x4v6b0n5c1d2e", "apx-01jf3k9t7q2m8x4v6b0n5c1d2e"} {
		if err := signing.ValidApprovalID(bad); !errors.Is(err, signing.ErrApprovalID) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// C2: "A ticket is well-formed when its envelope is well-formed and within
// the limits, and its payload obeys this table."
func TestWellFormedTicket(t *testing.T) {
	e := signingtest.SignTicket(t, exampleTicket(t), priya(t), tim(t))
	if _, err := signing.WellFormedTicket(e); err != nil {
		t.Fatal(err)
	}
	big := e
	big.Payload = append(bytes.Repeat([]byte(" "), signing.MaxTicket), e.Payload...)
	if _, err := signing.WellFormedTicket(big); !errors.Is(err, signing.ErrTicketEnvelope) {
		t.Errorf("a payload over 4 KiB: %v", err)
	}
	swapped := e
	swapped.Signatures = []signing.AdminSignature{e.Signatures[1], e.Signatures[0]}
	if _, err := signing.WellFormedTicket(swapped); !errors.Is(err, signing.ErrTicketEnvelope) {
		t.Errorf("signatures out of order: %v", err)
	}
	bad := e
	bad.Payload = bytes.Replace(e.Payload, []byte(`"uid":25042`), []byte(`"uid":24999`), 1)
	if _, err := signing.WellFormedTicket(bad); !errors.Is(err, signing.ErrTicketAccount) {
		t.Errorf("a payload that breaks the table: %v", err)
	}
	// A blob that is cut short only does not count; the ticket is still
	// well-formed (C2, Admin signatures).
	short := e
	short.Signatures = append([]signing.AdminSignature(nil), e.Signatures...)
	short.Signatures[0].SSHSig = short.Signatures[0].SSHSig[:10]
	if _, err := signing.WellFormedTicket(short); err != nil {
		t.Errorf("a short blob: %v", err)
	}
}

// ticketUnder returns the example ticket named after head.
func ticketUnder(t testing.TB, head *signing.AdminsRecord) *signing.Ticket {
	ticket := exampleTicket(t)
	ticket.AdminsHead = head.Hash
	ticket.OrgID = head.OrgID
	ticket.Epoch = head.Epoch
	return ticket
}

// signedHead returns the record of version v of b, with its signatures.
func signedHead(t testing.TB, b built, v int) *signing.SignedRecord {
	t.Helper()
	r, err := signing.ParseSignedRecord(b.envelopes[v-1])
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// Rules 1 and 2 of "Approval ticket" in C2, with the cases of "Every signed
// object names its record".
func TestVerifyTicket(t *testing.T) {
	chain := testChain(t)
	head := signedHead(t, chain, 3)
	good := ticketUnder(t, head.AdminsRecord)

	t.Run("passes under the head", func(t *testing.T) {
		for _, signers := range [][]person{{tim(t)}, {priya(t)}, {priya(t), tim(t)}} {
			e := signingtest.SignTicket(t, good, signers...)
			if err := signing.VerifyTicket(good, e, head, orgID); err != nil {
				t.Errorf("signed by %d: %v", len(signers), err)
			}
		}
	})

	dropped := func(t *testing.T, ticket *signing.Ticket, h *signing.SignedRecord, pinned string, signers ...person) error {
		t.Helper()
		err := signing.VerifyTicket(ticket, signingtest.SignTicket(t, ticket, signers...), h, pinned)
		if !errors.Is(err, signing.ErrTicketDropped) {
			t.Errorf("got %v, want the ticket dropped", err)
		}
		return err
	}

	// Rule 1: "org_id equals the pinned one".
	t.Run("another org", func(t *testing.T) {
		other := *good
		other.OrgID = "org-aaaaaaaaaa"
		dropped(t, &other, head, orgID, tim(t))
		dropped(t, good, head, "org-aaaaaaaaaa", tim(t))
	})
	// Rule 1: "epoch equals the head's". C2: "A ticket signed ... in an
	// earlier epoch, fails rule 1."
	t.Run("another epoch", func(t *testing.T) {
		other := *good
		other.Epoch = 2
		dropped(t, &other, head, orgID, tim(t))
	})
	// Rule 1: "admins_head equals the hash of the head". C2: "A ticket
	// signed under an earlier admins record ... fails rule 1."
	t.Run("the previous record", func(t *testing.T) {
		other := *good
		other.AdminsHead = chain.records[1].Hash
		dropped(t, &other, head, orgID, priya(t), tim(t))
	})
	// Rule 2: "It passes as an admin-signed object under the head, with
	// quorum.approval."
	t.Run("short of quorum.approval", func(t *testing.T) {
		b := build(t, chainSpec{edit: func(v int, r *signing.AdminsRecord) {
			if v == 3 {
				r.Quorum.Approval = 2
			}
		}})
		h := signedHead(t, b, 3)
		ticket := ticketUnder(t, h.AdminsRecord)
		if err := dropped(t, ticket, h, orgID, tim(t)); !errors.Is(err, signing.ErrQuorum) {
			t.Errorf("got %v, want ErrQuorum", err)
		}
		e := signingtest.SignTicket(t, ticket, priya(t), tim(t))
		if err := signing.VerifyTicket(ticket, e, h, orgID); err != nil {
			t.Errorf("priya and tim: %v", err)
		}
	})
	// A signature by a key of an admin the head no longer lists does not
	// count.
	t.Run("a removed admin", func(t *testing.T) {
		b := build(t, chainSpec{edit: func(v int, r *signing.AdminsRecord) {
			if v == 3 {
				r.Admins = []signing.Admin{tim(t).Entry()}
				r.Quorum.Admins = 1
			}
		}})
		h := signedHead(t, b, 3)
		ticket := ticketUnder(t, h.AdminsRecord)
		if err := dropped(t, ticket, h, orgID, priya(t)); !errors.Is(err, signing.ErrQuorum) {
			t.Errorf("got %v, want ErrQuorum", err)
		}
	})
	// A signature in the namespace of another kind of object does not
	// count.
	t.Run("signed as a snapshot", func(t *testing.T) {
		payload, err := good.Payload()
		if err != nil {
			t.Fatal(err)
		}
		e := signing.Envelope{Payload: payload, Signatures: signedBy(t, payload, signing.SnapshotDomain, tim(t))}
		if err := signing.VerifyTicket(good, e, head, orgID); !errors.Is(err, signing.ErrTicketDropped) {
			t.Errorf("got %v", err)
		}
	})
	t.Run("no head", func(t *testing.T) {
		if err := signing.VerifyTicket(good, signingtest.SignTicket(t, good, tim(t)), nil, orgID); !errors.Is(err, signing.ErrTicketDropped) {
			t.Errorf("got %v", err)
		}
	})
}
