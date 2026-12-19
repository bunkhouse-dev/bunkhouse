// Package signing is canonical JSON, signatures, admins records, snapshots
// and approval tickets. The sign and approve commands are in internal/author.
//
// It is shared: the CLI signs and verifies with it and the host agent verifies
// with it, so that there is one implementation of both. Whatever this package
// imports is linked into bunkhoused, which runs as root on every host. Add
// dependencies here with that in mind.
//
// # What is here
//
// The bottom layer, which follows "Common rules" in C2
// (docs/contracts/C2-signed-envelopes.md). The tests name the sentence of C2
// that each case enforces.
//
//   - Value, Rules and Decode: the values a payload may hold, and the decoder
//     that enforces the value rules.
//   - Canonical: the canonical bytes of a value, which are what is signed and
//     what a scope is the hash of.
//   - Hash, DecodeBase64 and ParseEd25519Key: the encodings.
//   - Envelope and OuterEnvelope: the shape of a signed object and of
//     bundle.json, with the limits that are checked before anything is
//     decoded.
//   - SignBundle and VerifyBundle: the signature of a bundle key.
//
// None of it knows what a payload says. Above it, in this package:
//
//   - VerifyAdminSigned: the admin signatures and their quorum.
//   - AdminsRecord, HostWalk, ToolWalk and Anchor: the admins chain and where
//     trust starts.
//   - Snapshot: the privileged snapshot, parsed (ParseSnapshot) and written
//     (Snapshot.Payload).
//   - SnapshotCheck and ReadRun: step 8, the snapshot of a bundle checked as
//     a host checks it, through lineage back to the snapshot it holds.
//   - NextLineage: the builder's half of lineage.
//   - Ticket: the approval ticket, parsed (ParseTicket, WellFormedTicket),
//     written (Ticket.Payload) and checked under the head (VerifyTicket).
//   - TrustFrom, BuiltOn, EffectiveAnchor and ReplaceMemory: the tools'
//     check of a snapshot against their anchor.
//
// The outer payload (internal/bundle/outer) and the other steps by which a
// host accepts a bundle are elsewhere.
//
// # Why payloads are not read with encoding/json
//
// Decode is a small parser written for the value rules. encoding/json reads
// more than C2 allows and says nothing when it does: of two members with one
// name it keeps the last, it reads floats and exponents, it replaces bytes
// that are not UTF-8, and it matches member names to struct fields without
// regard to case. Each of those would let two programs read one signed payload
// in two ways. The grammar that is left once C2 has taken out floats, signs
// and most nulls is small enough to read in one file, its depth is bounded, and
// the parser links nothing into the agent that reflects on types.
package signing
