// Package verify decides whether a candidate bundle may become the host's
// checkpoint: steps 1 to 10 of "How a host verifies a bundle" in C2
// (docs/contracts/C2-signed-envelopes.md). Steps 11 and 12, resolve and
// commit, belong to the agent that calls it, and nothing here touches the
// host.
//
// Verifier.Verify runs the steps in the contract's order and stops at the
// first that fails. The steps that need only the admins chain, the bundle key
// and the outer payload are carried out here in full: bounds, already held,
// the chain walk, the bundle signature, the header, epoch, serial and time,
// and the outer payload's own rules, including those that refer to the
// snapshot.
//
// Two steps are behind interfaces, so that tests can stand in for them:
//
//   - step 8, the snapshot and its lineage: SnapshotVerifier, which returns
//     the parts of the snapshot that a host uses as a Snapshot. Signed is the
//     real one, signing.SnapshotCheck;
//   - step 9, the ticket table of each element of approvals:
//     TicketVerifier, which returns what the host keeps of each ticket that
//     passes rules 1 and 2 as a Ticket. SignedTickets is the real one.
//
// Package verifytest has doubles for tests, and an organization that signs
// real snapshots.
package verify
