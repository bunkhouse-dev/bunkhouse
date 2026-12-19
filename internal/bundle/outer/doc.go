// Package outer is the outer bundle's payload: the typed form of what a bundle
// key signs, the parser a host runs on it, and the encoder the builder writes
// it with. It follows "Outer bundle" in C2
// (docs/contracts/C2-signed-envelopes.md).
//
// Both the bunkhouse command and the host agent import it, so it imports the
// standard library and internal/signing and nothing else.
//
// # What is here
//
//   - Payload and the types inside it.
//   - Parse: payload bytes, whose bundle signature the caller has already
//     checked, to a Payload. It enforces every rule of the table under "Outer
//     bundle" that the payload can be checked against on its own, the value
//     rules, the sort orders, the ID ranges, and R2 of C3.
//   - Build: a Payload to canonical payload bytes. Build refuses a Payload
//     that Parse would refuse, and Parse of Build gives back the Payload.
//   - Payload.CheckHeader: step 5 of "How a host verifies a bundle", the part
//     that compares the header with the pinned org id and the head.
//
// # What is not here
//
// The rules that need the snapshot or the host's state belong to the code
// that has them, at steps 8 to 11:
//
//   - every tag name is in the snapshot's tags; sudo and addons are present
//     exactly on the tags the snapshot calls delegated; login is empty on an
//     admin-only tag; a protected tag's local groups are in its
//     allowed_local_groups;
//   - every secret name is in the snapshot's secrets, and whether a secret's
//     file can be delivered;
//   - every admin_dotfiles hash is listed by an admin account of the snapshot;
//   - the ticket table, beyond the approval_id that orders the tickets, and
//     the ticket rules a host honours a ticket by;
//   - the snapshot table, and what each lineage entry says and whether the
//     entries link to privileged (signing.SnapshotCheck);
//   - the host's bindings and local accounts (R9), and resolution (C3).
package outer
