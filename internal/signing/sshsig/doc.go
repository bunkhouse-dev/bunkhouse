// Package sshsig verifies admin signatures: OpenSSH signatures (SSHSIG) that an
// admin makes with `ssh-keygen -Y sign`, with a security key or with a plain
// Ed25519 or ECDSA key.
//
// It implements the profile in docs/contracts/C2-signed-envelopes.md, under
// "Admin signatures", and refuses everything outside it. Bunkhouse never asks
// `ssh-keygen -Y verify` instead, because that accepts a signature made
// without a touch. testdata/README.md shows it doing so.
//
// ParsePublicKey reads a signing key as an admins record holds it, and Verify
// checks one signature against one key. Neither panics on any input. Counting
// signatures towards a quorum is the caller's work, and there is no signing
// code here: admins sign with ssh-keygen.
//
// The package is linked into the host agent, which runs as root. It uses
// golang.org/x/crypto/ssh for three things only: parsing a key of the four
// allowed types, the SSH wire encoding, and the check of the signature itself.
// Every rule of the profile is checked by the code in this package before the
// library is asked, so no rule rests on what the library happens to accept.
// No type of the library is part of this package's API.
package sshsig
