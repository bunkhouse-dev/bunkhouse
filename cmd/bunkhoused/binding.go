package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"bunkhouse.io/internal/agent/daemon"
	"bunkhouse.io/internal/agent/enroll"
	"bunkhouse.io/internal/agent/state"
)

const clearBindingUsage = `usage: bunkhoused clear-binding [-config FILE] account NAME | group NAME | subid UID

Removes from the agent's records the binding of one account name to its UID,
of one group name to its GID, or of one UID to its sub-ID block (C3, R9). Do
it only when a binding is wrong, such as one a bundle signed with a stolen
bundle key planted: once it is gone, the next bundle binds the name or the
UID again. Stop the agent first, as only one program writes its records:

  systemctl stop bunkhoused.service
  bunkhoused clear-binding account sarah
  systemctl start bunkhoused.service

Options:
`

// clearBindingCommand is bunkhoused clear-binding: the operator's step that
// C3 leaves to C5, "An operator clears one".
func clearBindingCommand(args []string, stdout, stderr io.Writer, root func() bool) int {
	fs := flag.NewFlagSet("bunkhoused clear-binding", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", daemon.DefaultConfigPath, "the agent's configuration `file`")
	fs.Usage = func() {
		fmt.Fprint(stderr, clearBindingUsage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 2 {
		fs.Usage()
		return 2
	}
	if !root() {
		return 1
	}
	cfg, err := daemon.LoadConfig(*configPath, configOwner)
	if err != nil {
		fmt.Fprintf(stderr, "bunkhoused clear-binding: %v\n", err)
		return 1
	}
	s, err := state.Open(cfg.StateDir, configOwner)
	if errors.Is(err, state.ErrBusy) {
		fmt.Fprintf(stderr, "bunkhoused clear-binding: the agent is running: systemctl stop %s first\n", enroll.UnitName)
		return 1
	}
	if err != nil {
		fmt.Fprintf(stderr, "bunkhoused clear-binding: %v\n", err)
		return 1
	}
	defer s.Close()
	var removed []string
	if err := s.Update(func(st *state.State) error {
		var err error
		removed, err = st.Bindings.Clear(fs.Arg(0), fs.Arg(1))
		return err
	}); err != nil {
		fmt.Fprintf(stderr, "bunkhoused clear-binding: %v\n", err)
		return 1
	}
	if len(removed) == 0 {
		fmt.Fprintf(stdout, "No %s binding of %s is recorded; nothing changed.\n", fs.Arg(0), fs.Arg(1))
		return 0
	}
	fmt.Fprintf(stdout, "Cleared the %s binding %s. The next bundle the agent commits binds it again.\n", fs.Arg(0), strings.Join(removed, ", "))
	return 0
}
