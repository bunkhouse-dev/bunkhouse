// Package core is the deciding half of the host agent. Resolve works out,
// from the checkpoint, now and the host's own facts, what this host should
// serve: C3, R15, "One way to resolve a host"
// (docs/contracts/C3-host-behaviour.md). Teardowns compares two resolutions
// and returns the teardown events (R14) between them.
//
// Every security decision is made here, and nothing here reads or writes the
// host, so all of it is tested without root. Carrying a Plan out is the job
// of the apply package, and gathering the facts is too.
//
// Resolve serves both kinds of host. On a protected host it decides which
// admin accounts are active and until when (C3, "Active or locked" and "The
// window"), honours tickets by rules 3 to 8 of C2, "Approval ticket", and
// keeps an admin-only host free of normal accounts (R6). On both kinds it
// decides the local group memberships (R3 on protected hosts, R7 on
// delegated ones). NextHolds and NextRevoked work out the records a commit
// stores. This version delivers no secret, dotfile or sub-ID.
package core
