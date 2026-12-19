package verify_test

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/verify"
	"bunkhouse.io/internal/agent/verify/verifytest"
	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/signing"
)

const (
	created = 1797499800 // the head's created_at
	issued  = 1797500100 // the example's issued_at
	wall    = 1797500200
)

var hostKey = verifytest.HostKey("dev-1")

// setup is an organisation, the example payload, a snapshot that agrees with
// it, and a host enrolled at the first record with no checkpoint yet.
type setup struct {
	org      *verifytest.Org
	payload  *outer.Payload
	snaps    *verifytest.Snapshots
	verifier verify.Verifier
	state    verify.State
}

func newSetup(t *testing.T) *setup {
	t.Helper()
	s := &setup{org: verifytest.NewOrg(t, created), payload: verifytest.C2Example(t)}
	s.payload.IssuedAt = issued
	s.snaps = &verifytest.Snapshots{Snapshot: verifytest.C2ExampleSnapshot(hostKey)}
	s.verifier = verify.Verifier{Snapshots: s.snaps, Tickets: verifytest.Tickets{}}
	s.state = verify.State{Pin: s.org.Pin(), Held: verify.Held{PolicySerial: 17, Run: signing.Run{{PolicySerial: 16}, {PolicySerial: 17}}}}
	return s
}

func (s *setup) verify(file []byte) (*verify.Candidate, error) {
	return s.verifier.Verify(file, s.state, wall, wall)
}

// rejected fails unless err is a rejection at step with reason.
func rejected(t *testing.T, err error, step int, reason verify.Reason) {
	t.Helper()
	var r *verify.Rejection
	if !errors.As(err, &r) {
		t.Fatalf("got %v, want a rejection at step %d", err, step)
	}
	if r.Step != step || r.Reason != reason {
		t.Fatalf("got a rejection at step %d (%s), want step %d (%s): %v", r.Step, r.Reason, step, reason, err)
	}
}

func TestPasses(t *testing.T) {
	s := newSetup(t)
	file := s.org.Bundle(s.payload)
	c, err := s.verify(file)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(c.Bundle, file) {
		t.Error("the candidate's bundle is not the file")
	}
	if c.Head.Hash != s.org.Head().Hash || c.KeyID != s.org.KeyID {
		t.Errorf("head %s key %s", c.Head.Hash, c.KeyID)
	}
	if c.Payload.Serial != s.payload.Serial || len(c.Payload.Accounts) != 4 {
		t.Errorf("payload %+v", c.Payload)
	}
	if c.Snapshot != s.snaps.Snapshot {
		t.Error("the candidate's snapshot is not the verifier's")
	}
	if len(c.Tickets) != 1 {
		t.Errorf("tickets kept %v", c.Tickets)
	}
	in := s.snaps.Inputs[0]
	if in.OrgID != verifytest.OrgID || in.Epoch != 1 || in.Head.Hash != s.org.Head().Hash ||
		in.Held.Hash != s.state.Held.Hash || in.Held.PolicySerial != s.state.Held.PolicySerial || !slices.Equal(in.Held.Run, s.state.Held.Run) {
		t.Errorf("snapshot input %+v", in)
	}
}

func TestAlreadyHeld(t *testing.T) {
	s := newSetup(t)
	file := s.org.Bundle(s.payload)
	c, err := s.verify(file)
	if err != nil {
		t.Fatal(err)
	}
	s.state.HasCheckpoint = true
	s.state.PayloadHash = c.PayloadHash
	s.state.Serial = c.Payload.Serial
	s.state.Epoch = 1
	// Step 2 comes before the chain: a held bundle is held whatever the
	// pin says.
	s.state.Pin = signing.Pin{}
	if _, err := s.verify(file); !errors.Is(err, verify.ErrAlreadyHeld) {
		t.Fatalf("got %v, want ErrAlreadyHeld", err)
	}
}

func TestStep1Bounds(t *testing.T) {
	s := newSetup(t)
	_, err := s.verify([]byte(`{"admins_chain":[]}`))
	rejected(t, err, 1, verify.Rejected)
	_, err = s.verify(make([]byte, signing.MaxBundleFile+1))
	rejected(t, err, 1, verify.Rejected)
}

func TestStep3Chain(t *testing.T) {
	t.Run("pin not in chain", func(t *testing.T) {
		s := newSetup(t)
		s.state.Pin.Hash = signing.HashOf([]byte("another record"))
		_, err := s.verify(s.org.Bundle(s.payload))
		rejected(t, err, 3, verify.Rejected)
	})
	t.Run("head dated ahead", func(t *testing.T) {
		s := newSetup(t)
		_, err := s.verifier.Verify(s.org.Bundle(s.payload), s.state, created-signing.MaxAhead-1, wall)
		rejected(t, err, 3, verify.DatedAhead)
	})
	t.Run("a retired key listed again", func(t *testing.T) {
		s := newSetup(t)
		var retired signing.RetiredKeys
		retired.AddID(s.org.KeyID)
		s.state.Retired = retired
		_, err := s.verify(s.org.Bundle(s.payload))
		rejected(t, err, 3, verify.Rejected)
	})
	t.Run("a rotation retires the old key", func(t *testing.T) {
		s := newSetup(t)
		s.org.Rotate(created+60, "build-2", signing.TTL{}, 0)
		c, err := s.verify(s.org.Bundle(s.payload))
		if err != nil {
			t.Fatal(err)
		}
		if ids := c.Retired.IDs(); len(ids) != 1 || ids[0] != "build-1" {
			t.Errorf("retired %v", ids)
		}
		if c.Head.Version != 2 {
			t.Errorf("head version %d", c.Head.Version)
		}
	})
}

func TestStep4Signature(t *testing.T) {
	s := newSetup(t)
	file := s.org.Bundle(s.payload)
	// The key expires at created + 90 days: now at that instant is too late.
	expiry := s.org.Head().BundleKeys[0].NotAfter
	_, err := s.verifier.Verify(file, s.state, wall, expiry)
	rejected(t, err, 4, verify.Rejected)

	// Another organisation's key does not sign for this one.
	other := verifytest.NewOrg(t, created)
	other.Rotate(created+1, "build-x", signing.TTL{}, 0)
	env, err := signing.ParseOuterEnvelope(other.Bundle(s.payload))
	if err != nil {
		t.Fatal(err)
	}
	mine, err := signing.ParseOuterEnvelope(file)
	if err != nil {
		t.Fatal(err)
	}
	mine.Signatures = env.Signatures
	forged, err := mine.Encode()
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.verify(forged)
	rejected(t, err, 4, verify.Rejected)
}

func TestStep5Header(t *testing.T) {
	s := newSetup(t)
	good := s.org.Payload(s.payload)
	cases := map[string][]byte{
		"admins_head": bytes.Replace(good, []byte(s.org.Head().Hash.String()), []byte(signing.HashOf(nil).String()), 1),
		"org_id":      bytes.Replace(good, []byte(verifytest.OrgID), []byte("org-aaaaaaaaaa"), 1),
		"not a table": bytes.Replace(good, []byte(`"source_id"`), []byte(`"source_ix"`), 1),
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := s.verify(s.org.Sign(payload))
			rejected(t, err, 5, verify.Rejected)
		})
	}
}

func TestStep6And7EpochSerialTime(t *testing.T) {
	s := newSetup(t)
	s.state.HasCheckpoint = true
	s.state.Epoch = 1
	s.state.Serial = s.payload.Serial

	_, err := s.verify(s.org.Bundle(s.payload))
	rejected(t, err, 7, verify.Rejected)

	s.payload.Serial++
	if _, err := s.verify(s.org.Bundle(s.payload)); err != nil {
		t.Fatalf("a higher serial: %v", err)
	}

	s.state.Epoch = 2
	_, err = s.verify(s.org.Bundle(s.payload))
	rejected(t, err, 6, verify.Rejected)

	// A higher epoch starts the serial again.
	s.state.Epoch = 1
	s.state.Serial = 1 << 40
	s.org.Rotate(created+60, "build-2", signing.TTL{}, 2)
	s.payload.Serial = 1
	if _, err := s.verify(s.org.Bundle(s.payload)); err != nil {
		t.Fatalf("a higher epoch: %v", err)
	}

	s.payload.IssuedAt = wall + verify.MaxAhead + 1
	s.state.Serial = 0
	_, err = s.verify(s.org.Bundle(s.payload))
	rejected(t, err, 7, verify.DatedAhead)

	// Old is fine: a bundle is not rejected for being old.
	s.payload.IssuedAt = 1
	if _, err := s.verify(s.org.Bundle(s.payload)); err != nil {
		t.Fatalf("an old bundle: %v", err)
	}
}

func TestStep8Snapshot(t *testing.T) {
	for _, tt := range []struct {
		err    error
		reason verify.Reason
	}{
		{errors.New("signatures fall short"), verify.Rejected},
		{fmt.Errorf("held 17: %w", verify.ErrBehindLineage), verify.BehindLineage},
		{fmt.Errorf("held 17: %w", verify.ErrPolicyFork), verify.PolicyFork},
		{fmt.Errorf("held 17: %w", verify.ErrOlder), verify.Older},
	} {
		t.Run(tt.reason.String(), func(t *testing.T) {
			s := newSetup(t)
			s.snaps.Err = tt.err
			_, err := s.verify(s.org.Bundle(s.payload))
			rejected(t, err, 8, tt.reason)
		})
	}
	t.Run("no snapshot", func(t *testing.T) {
		s := newSetup(t)
		s.snaps.Snapshot = nil
		_, err := s.verify(s.org.Bundle(s.payload))
		rejected(t, err, 8, verify.Rejected)
	})
}

func TestStep9Tickets(t *testing.T) {
	s := newSetup(t)
	s.verifier.Tickets = verifytest.Tickets{Err: errors.New("not a ticket")}
	_, err := s.verify(s.org.Bundle(s.payload))
	rejected(t, err, 9, verify.Rejected)

	if r, err := (verify.NoTickets{}).VerifyTickets(verify.TicketInput{}); err != nil || r.Kept != nil {
		t.Errorf("no tickets: %v %v", r, err)
	}
	s.verifier.Tickets = verify.NoTickets{}
	_, err = s.verify(s.org.Bundle(s.payload))
	rejected(t, err, 9, verify.Rejected)
	if !errors.Is(err, verify.ErrTicketsUnsupported) {
		t.Errorf("got %v", err)
	}
}

func TestStep10AgainstSnapshot(t *testing.T) {
	cases := []struct {
		name   string
		change func(p *outer.Payload, s *verify.Snapshot)
	}{
		{"a tag the snapshot lacks", func(p *outer.Payload, s *verify.Snapshot) { s.Tags = s.Tags[1:] }},
		{"a delegated tag without sudo", func(p *outer.Payload, s *verify.Snapshot) { s.Tags[1].Kind = verify.Delegated }},
		{"a protected tag with sudo", func(p *outer.Payload, s *verify.Snapshot) { s.Tags[0].Kind = verify.Protected }},
		{"a third kind", func(p *outer.Payload, s *verify.Snapshot) { s.Tags[2].Kind = "other" }},
		{"logins on an admin-only tag", func(p *outer.Payload, s *verify.Snapshot) { s.Tags[1].AdminOnly = true }},
		{"user limits on an admin-only tag", func(p *outer.Payload, s *verify.Snapshot) {
			p.Tags[1].Login, p.Tags[1].LocalGroups = nil, nil
			p.Tags[1].UserLimits = &outer.UserLimits{TasksMax: 4096}
			s.Tags[1].AdminOnly, s.Tags[1].AllowedLocalGroups = true, nil
		}},
		{"a local group not allowed", func(p *outer.Payload, s *verify.Snapshot) { s.Tags[1].AllowedLocalGroups = nil }},
		{"a secret the snapshot lacks", func(p *outer.Payload, s *verify.Snapshot) { s.Secrets = s.Secrets[1:] }},
		{"an admin dotfile nobody lists", func(p *outer.Payload, s *verify.Snapshot) { s.AdminAccounts = nil }},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			s := newSetup(t)
			tt.change(s.payload, s.snaps.Snapshot)
			_, err := s.verify(s.org.Bundle(s.payload))
			rejected(t, err, 10, verify.Rejected)
		})
	}
}

func TestLineage(t *testing.T) {
	s := newSetup(t)
	snap17 := []byte(`{"domain":"bunkhouse-privileged-policy-v1","policy_serial":17}`)
	s.payload.Lineage = []signing.LineageEntry{{Snapshot: snap17, LastCarried: 1797413700}}
	if _, err := s.verify(s.org.Bundle(s.payload)); err != nil {
		t.Fatal(err)
	}
	got := s.snaps.Inputs[0].Lineage
	if len(got) != 1 || !bytes.Equal(got[0].Snapshot, snap17) || got[0].LastCarried != 1797413700 {
		t.Errorf("lineage %+v", got)
	}

	// Over its limit, lineage breaks the outer table: step 5.
	payload := s.org.Payload(s.payload)
	entry := `{"last_carried":1,"snapshot":"AA=="}`
	payload = bytes.Replace(payload, []byte(`"lineage":[`), []byte(`"lineage":[`+strings.Repeat(entry+`,`, signing.MaxLineage)), 1)
	_, err := s.verify(s.org.Sign(payload))
	rejected(t, err, 5, verify.Rejected)
}

func TestReasonAndRejection(t *testing.T) {
	for r, want := range map[verify.Reason]string{
		verify.Rejected: "rejected", verify.DatedAhead: "dated ahead",
		verify.BehindLineage: "behind the lineage", verify.PolicyFork: "policy fork", 9: "Reason(9)",
	} {
		if r.String() != want {
			t.Errorf("%d is %q", r, r.String())
		}
	}
	inner := errors.New("inner")
	r := &verify.Rejection{Step: 4, Reason: verify.Rejected, Err: inner}
	if !errors.Is(r, inner) || !strings.Contains(r.Error(), "step 4") {
		t.Errorf("%v", r)
	}
}

func TestSnapshotLookups(t *testing.T) {
	s := verifytest.C2ExampleSnapshot(hostKey)
	if h, ok := s.HostByKey(hostKey); !ok || h.Name != "dev-1" {
		t.Errorf("host %v %v", h, ok)
	}
	if _, ok := s.HostByKey(verifytest.HostKey("other")); ok {
		t.Error("found a host that is not listed")
	}
	if tag, ok := s.Tag("gpu"); !ok || tag.Kind != verify.Protected {
		t.Errorf("tag %v %v", tag, ok)
	}
	if _, ok := s.Tag("nope"); ok {
		t.Error("found a tag that is not listed")
	}
}
