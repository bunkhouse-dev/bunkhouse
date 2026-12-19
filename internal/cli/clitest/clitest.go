// Package clitest runs bunkhouse commands in-process, for tests.
//
// A workstream tests its commands through the list its own package returns:
//
//	got := clitest.Run(t, policy.Commands(), "check", "--strict")
//
// Only test files import this package.
package clitest

import (
	"bytes"
	"strings"
	"testing"

	"bunkhouse.io/internal/cli"
)

// Result is what one run did.
type Result struct {
	Code   int // the exit code
	Stdout string
	Stderr string
}

// Run runs "bunkhouse <args>" against commands, with empty standard input, and
// returns what it did. The context it passes ends when the test does.
func Run(t testing.TB, commands []cli.Command, args ...string) Result {
	t.Helper()
	return RunProgram(t, &cli.Program{Name: "bunkhouse", Commands: commands}, args...)
}

// RunProgram is Run for a whole Program, where the name, summary or version
// matter to the test.
func RunProgram(t testing.TB, p *cli.Program, args ...string) Result {
	t.Helper()
	var stdout, stderr bytes.Buffer
	env := &cli.Env{Stdin: strings.NewReader(""), Stdout: &stdout, Stderr: &stderr}
	code := p.Run(t.Context(), env, args)
	return Result{Code: code, Stdout: stdout.String(), Stderr: stderr.String()}
}

// CheckStub fails the test unless "bunkhouse <args>" is still a stub: it exits
// 1, says "bunkhouse <args>: not implemented yet" on standard error and prints
// nothing on standard output.
func CheckStub(t testing.TB, commands []cli.Command, args ...string) {
	t.Helper()
	got := Run(t, commands, args...)
	want := Result{
		Code:   cli.ExitFailure,
		Stderr: "bunkhouse " + strings.Join(args, " ") + ": not implemented yet\n",
	}
	if got != want {
		t.Errorf("bunkhouse %s:\n got %+v\nwant %+v", strings.Join(args, " "), got, want)
	}
}

// Listed returns the command names in help output, in the order shown.
func Listed(help string) []string {
	_, rest, found := strings.Cut(help, "\nCommands:\n")
	if !found {
		return nil
	}
	var names []string
	for line := range strings.SplitSeq(rest, "\n") {
		fields := strings.Fields(line)
		if !strings.HasPrefix(line, "  ") || len(fields) == 0 {
			break
		}
		names = append(names, fields[0])
	}
	return names
}
