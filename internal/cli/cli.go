// Package cli is the small command dispatcher behind the bunkhouse command.
//
// A command is a name, a one-line summary and either a Run function or a list
// of subcommands. Each workstream's package returns the commands it owns from a
// Commands function, and cmd/bunkhouse joins those lists into a Program. Adding
// or changing a command therefore never touches another workstream's files.
//
// The dispatcher does only what it can do without knowing the commands: pick
// one by name, answer -h and --help with the list of commands, answer
// --version, and reject a name it does not know. Everything typed after a leaf
// command's name goes to its Run untouched, -h included. A command defines its
// own flags, normally with a flag.FlagSet made with flag.ContinueOnError whose
// output is set to Env.Stderr.
//
// Commands read and write only through Env and report their result as an exit
// code. That lets tests run them in-process; see the clitest package.
//
// Use the standard library only here. internal/signing returns its commands
// with this package's types and the host agent links internal/signing, so
// whatever this package imports ends up in the agent.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Exit codes. Run returns one of these.
const (
	ExitOK      = 0 // success
	ExitFailure = 1 // the command ran and failed
	ExitUsage   = 2 // the command line was wrong
)

// Env is a command's view of the process it runs in. Commands use it in place
// of os.Stdin, os.Stdout and os.Stderr.
type Env struct {
	// Prog is the command as typed, up to and including its own name: for
	// example "bunkhouse secret get". The dispatcher sets it. Start messages
	// with it.
	Prog string

	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// Command is one entry in a list of commands. It is either a leaf, with Run
// set, or a group such as "bunkhouse secret", with Subcommands set.
type Command struct {
	// Name is the word typed on the command line.
	Name string

	// Summary is the one line shown next to the name in help.
	Summary string

	// Run carries out a leaf command and returns the process exit code. args
	// is everything typed after the command's name. ctx is cancelled when the
	// program is interrupted.
	Run func(ctx context.Context, env *Env, args []string) int

	// Subcommands makes this command a group.
	Subcommands []Command
}

// Stub returns a leaf command that is declared but not written yet. Running it
// prints "<prog>: not implemented yet" to standard error and returns
// ExitFailure.
func Stub(name, summary string) Command {
	return Command{Name: name, Summary: summary, Run: notImplemented}
}

func notImplemented(_ context.Context, env *Env, _ []string) int {
	fmt.Fprintf(env.Stderr, "%s: not implemented yet\n", env.Prog)
	return ExitFailure
}

// Program is a whole command-line program.
type Program struct {
	Name     string // as typed, e.g. "bunkhouse"
	Summary  string // one line, shown in help
	Version  string // printed by --version
	Commands []Command
}

// Run dispatches args, the command line without the program name, and returns
// the process exit code. It reads the three streams from env and ignores
// env.Prog.
//
// With nothing to dispatch on, it prints help to standard error and returns
// ExitUsage. Help that was asked for goes to standard output with ExitOK.
// --version is answered only as the first argument.
func (p *Program) Run(ctx context.Context, env *Env, args []string) int {
	here := *env
	here.Prog = p.Name
	summary, commands, top := p.Summary, p.Commands, true

	for {
		if len(args) == 0 {
			writeHelp(here.Stderr, here.Prog, summary, commands, top)
			return ExitUsage
		}
		arg := args[0]
		switch {
		case arg == "-h" || arg == "--help":
			writeHelp(here.Stdout, here.Prog, summary, commands, top)
			return ExitOK
		case arg == "--version" && top:
			fmt.Fprintf(here.Stdout, "%s %s\n", p.Name, p.Version)
			return ExitOK
		case strings.HasPrefix(arg, "-"):
			return usageError(&here, "unknown option", arg)
		}

		cmd := find(commands, arg)
		if cmd == nil {
			return usageError(&here, "unknown command", arg)
		}
		here.Prog += " " + cmd.Name
		args = args[1:]

		if len(cmd.Subcommands) == 0 {
			if cmd.Run == nil {
				// Validate reports this mistake. Do not crash on it here.
				return notImplemented(ctx, &here, args)
			}
			return cmd.Run(ctx, &here, args)
		}
		summary, commands, top = cmd.Summary, cmd.Subcommands, false
	}
}

func find(commands []Command, name string) *Command {
	for i := range commands {
		if commands[i].Name == name {
			return &commands[i]
		}
	}
	return nil
}

func usageError(env *Env, problem, arg string) int {
	fmt.Fprintf(env.Stderr, "%s: %s %q\n", env.Prog, problem, arg)
	fmt.Fprintf(env.Stderr, "Run '%s --help' for the list of commands.\n", env.Prog)
	return ExitUsage
}

func writeHelp(w io.Writer, prog, summary string, commands []Command, top bool) {
	var b strings.Builder
	fmt.Fprintf(&b, "usage: %s <command> [arguments]\n", prog)
	if summary != "" {
		fmt.Fprintf(&b, "\n%s\n", summary)
	}

	width := 0
	for _, c := range commands {
		width = max(width, len(c.Name))
	}
	b.WriteString("\nCommands:\n")
	for _, c := range commands {
		fmt.Fprintf(&b, "  %-*s  %s\n", width, c.Name, c.Summary)
	}

	b.WriteString("\nOptions:\n")
	b.WriteString("  -h, --help  Show this help.\n")
	if top {
		b.WriteString("  --version   Show the version.\n")
	}
	io.WriteString(w, b.String())
}

// Validate reports mistakes in the command tree that Run would otherwise work
// around: a missing or malformed name or summary, two commands with one name in
// the same list, and a command that is neither a leaf nor a group, or is both.
// It returns nil if there are none. It is meant for tests.
func (p *Program) Validate() error {
	var errs []error
	if p.Name == "" {
		errs = append(errs, errors.New("the program has no name"))
	}
	return errors.Join(append(errs, validate(p.Name, p.Commands)...)...)
}

func validate(prog string, commands []Command) []error {
	var errs []error
	seen := make(map[string]bool)
	for _, c := range commands {
		full := prog + " " + c.Name
		switch {
		case c.Name == "":
			errs = append(errs, fmt.Errorf("%s: a command has no name", prog))
		case strings.HasPrefix(c.Name, "-") || strings.ContainsAny(c.Name, " \t\n"):
			errs = append(errs, fmt.Errorf("%s: %q cannot be a command name", prog, c.Name))
		case seen[c.Name]:
			errs = append(errs, fmt.Errorf("%s: defined more than once", full))
		}
		seen[c.Name] = true

		if c.Summary == "" || strings.Contains(c.Summary, "\n") {
			errs = append(errs, fmt.Errorf("%s: the summary must be one line and not empty", full))
		}

		switch {
		case c.Run != nil && len(c.Subcommands) > 0:
			errs = append(errs, fmt.Errorf("%s: has both Run and Subcommands", full))
		case c.Run == nil && len(c.Subcommands) == 0:
			errs = append(errs, fmt.Errorf("%s: has neither Run nor Subcommands", full))
		}
		errs = append(errs, validate(full, c.Subcommands)...)
	}
	return errs
}
