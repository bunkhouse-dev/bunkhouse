// Command bunkhouse-authorized-keys is the sshd AuthorizedKeysCommand for
// Bunkhouse accounts. sshd runs it at least twice per login, as
// `bunkhouse-authorized-keys %u %U`.
//
// It is a small program of its own, and not a subcommand of bunkhouse or
// bunkhoused, so that its start-up time cannot grow with the rest of the code.
// It may link only the standard library, internal/authkeys and the packages
// below it, and internal/version; the test in internal/fence fails if it
// links anything else.
//
// It prints the account's keys and exits 0, or prints nothing on either
// stream and exits 1. All of its behaviour is in internal/authkeys.
package main

import (
	"os"

	"bunkhouse.io/internal/authkeys"
)

func main() {
	os.Exit(authkeys.Main(os.Args[1:], os.Stdout))
}
