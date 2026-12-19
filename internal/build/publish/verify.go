package publish

import (
	"bytes"
	"errors"
	"fmt"
	"math"

	"bunkhouse.io/internal/bundle/outer"
	"bunkhouse.io/internal/policy/derive"
	"bunkhouse.io/internal/signing"
)

// ErrNotPrefix is a published bundle whose admins chain is not a prefix of
// the policy directory's.
var ErrNotPrefix = errors.New("publish: the published admins_chain is not a prefix of admins.chain.json")

// Published is a published bundle that verified.
type Published struct {
	Envelope signing.OuterEnvelope
	Payload  *outer.Payload
	Snapshot *signing.Snapshot

	// Head is the last record of the bundle's own admins_chain.
	Head *signing.SignedRecord
}

// lineage returns what NextLineage needs of the published bundle.
func (p *Published) lineage() *signing.Published {
	return &signing.Published{Lineage: p.Payload.Lineage, Snapshot: p.Payload.Privileged.Payload, IssuedAt: p.Payload.IssuedAt}
}

// Verify checks a published bundle as a host would, with the differences
// of step 2 of "Publishing" in C2. chain and records are the policy
// directory's chain, verified by the release check, and orgID the anchor's.
//
//   - "Its admins_chain must be a prefix of the policy directory's chain,
//     record for record": each record's payload and signature entries equal
//     those of the record in the same place. That chain was verified from
//     version 1, so the bundle's chain is too. "It need not contain the
//     anchor's record".
//   - "The outer signature may be by any bundle key in its own head, expired
//     or not."
//   - "There are no clock checks."
//   - "the anchor's policy_serial and snapshot hash do not apply to it": the
//     snapshot is checked as at step 8 with itself as the held one, so its
//     table, its admins_head, its quorum under the bundle's head and the
//     links of lineage are checked, and not what it is built on.
//
// The rest is as a host does it: the outer payload's table (outer.Parse),
// the header (step 5), and the outer rules that refer to the snapshot
// (step 10, derive.CheckAgainst), and step 9's test of each ticket: "A
// bundle with an element of approvals that is not a well-formed ticket is
// rejected" (signing.WellFormedTicket). Rules 1 and 2 drop a ticket and
// leave the bundle alone, so they are not made here.
func Verify(file []byte, chain []signing.Envelope, records []*signing.SignedRecord, orgID string) (*Published, error) {
	env, err := signing.ParseOuterEnvelope(file)
	if err != nil {
		return nil, err
	}
	if len(env.AdminsChain) > len(chain) {
		return nil, fmt.Errorf("%w: it has %d records, and the policy directory %d", ErrNotPrefix, len(env.AdminsChain), len(chain))
	}
	for i, e := range env.AdminsChain {
		if !sameEnvelope(e, chain[i]) {
			return nil, fmt.Errorf("%w: admins_chain[%d] differs", ErrNotPrefix, i)
		}
	}
	head := records[len(env.AdminsChain)-1]
	if _, err := signing.VerifyBundle(env.Payload, env.Signatures, head.BundleKeys, math.MinInt64); err != nil {
		return nil, err
	}
	p, err := outer.Parse(env.Payload)
	if err != nil {
		return nil, err
	}
	if err := p.CheckHeader(orgID, head.Epoch, head.Hash); err != nil {
		return nil, err
	}
	s, err := signing.ParseSnapshot(p.Privileged.Payload)
	if err != nil {
		return nil, fmt.Errorf("privileged: %w", err)
	}
	check := signing.SnapshotCheck{Head: head.AdminsRecord, OrgID: p.OrgID, Epoch: p.Epoch, Held: s.Ref()}
	if _, err := check.Verify(p.Privileged, p.Lineage); err != nil {
		return nil, err
	}
	for i, e := range p.Approvals {
		if _, err := signing.WellFormedTicket(e); err != nil {
			return nil, fmt.Errorf("approvals[%d]: %w", i, err)
		}
	}
	if err := derive.CheckAgainst(p, s); err != nil {
		return nil, err
	}
	return &Published{Envelope: env, Payload: p, Snapshot: s, Head: head}, nil
}

// sameEnvelope reports whether two envelopes have the same payload and the
// same signature entries.
func sameEnvelope(a, b signing.Envelope) bool {
	if !bytes.Equal(a.Payload, b.Payload) || len(a.Signatures) != len(b.Signatures) {
		return false
	}
	for i := range a.Signatures {
		x, y := a.Signatures[i], b.Signatures[i]
		if x.Admin != y.Admin || x.Key != y.Key || !bytes.Equal(x.SSHSig, y.SSHSig) {
			return false
		}
	}
	return true
}
