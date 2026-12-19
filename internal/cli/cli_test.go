package cli_test

import (
	"context"
	"fmt"
	"io"
	"strings"
	"testing"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/cli/clitest"
)

// echo is a leaf command that reports how it was called and exits with code.
func echo(name string, code int) cli.Command {
	return cli.Command{
		Name:    name,
		Summary: "Report the call.",
		Run: func(_ context.Context, env *cli.Env, args []string) int {
			fmt.Fprintf(env.Stdout, "prog=%q args=%q\n", env.Prog, args)
			return code
		},
	}
}

func testProgram() *cli.Program {
	return &cli.Program{
		Name:    "tool",
		Summary: "A tool for tests.",
		Version: "1.2.3",
		Commands: []cli.Command{
			echo("echo", 0),
			echo("seven", 7),
			cli.Stub("later", "Not written yet."),
			{
				Name:    "group",
				Summary: "Commands in a group.",
				Subcommands: []cli.Command{
					echo("echo", 0),
					cli.Stub("long-name-later", "Not written yet either."),
				},
			},
		},
	}
}

const topHelp = `usage: tool <command> [arguments]

A tool for tests.

Commands:
  echo   Report the call.
  seven  Report the call.
  later  Not written yet.
  group  Commands in a group.

Options:
  -h, --help  Show this help.
  --version   Show the version.
`

const groupHelp = `usage: tool group <command> [arguments]

Commands in a group.

Commands:
  echo             Report the call.
  long-name-later  Not written yet either.

Options:
  -h, --help  Show this help.
`

func TestRun(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want clitest.Result
	}{
		// Help.
		{"help", []string{"--help"}, clitest.Result{Code: 0, Stdout: topHelp}},
		{"short help", []string{"-h"}, clitest.Result{Code: 0, Stdout: topHelp}},
		{"help ignores what follows", []string{"--help", "nonsense"}, clitest.Result{Code: 0, Stdout: topHelp}},
		{"no arguments", nil, clitest.Result{Code: 2, Stderr: topHelp}},
		{"group help", []string{"group", "--help"}, clitest.Result{Code: 0, Stdout: groupHelp}},
		{"group short help", []string{"group", "-h"}, clitest.Result{Code: 0, Stdout: groupHelp}},
		{"group without a subcommand", []string{"group"}, clitest.Result{Code: 2, Stderr: groupHelp}},

		// Version.
		{"version", []string{"--version"}, clitest.Result{Code: 0, Stdout: "tool 1.2.3\n"}},
		{
			"version is a top-level option only",
			[]string{"group", "--version"},
			clitest.Result{Code: 2, Stderr: "tool group: unknown option \"--version\"\nRun 'tool group --help' for the list of commands.\n"},
		},

		// Unknown commands and options.
		{
			"unknown command",
			[]string{"nonsense"},
			clitest.Result{Code: 2, Stderr: "tool: unknown command \"nonsense\"\nRun 'tool --help' for the list of commands.\n"},
		},
		{
			"unknown command in a group",
			[]string{"group", "nonsense", "echo"},
			clitest.Result{Code: 2, Stderr: "tool group: unknown command \"nonsense\"\nRun 'tool group --help' for the list of commands.\n"},
		},
		{
			"unknown option",
			[]string{"--verbose", "echo"},
			clitest.Result{Code: 2, Stderr: "tool: unknown option \"--verbose\"\nRun 'tool --help' for the list of commands.\n"},
		},
		{
			"a command name is matched whole",
			[]string{"ech"},
			clitest.Result{Code: 2, Stderr: "tool: unknown command \"ech\"\nRun 'tool --help' for the list of commands.\n"},
		},
		{
			"an empty argument is not a command",
			[]string{""},
			clitest.Result{Code: 2, Stderr: "tool: unknown command \"\"\nRun 'tool --help' for the list of commands.\n"},
		},

		// Leaf commands.
		{"leaf", []string{"echo"}, clitest.Result{Code: 0, Stdout: "prog=\"tool echo\" args=[]\n"}},
		{
			"leaf gets its arguments untouched",
			[]string{"echo", "-h", "--version", "x", "--", "group"},
			clitest.Result{Code: 0, Stdout: "prog=\"tool echo\" args=[\"-h\" \"--version\" \"x\" \"--\" \"group\"]\n"},
		},
		{"leaf exit code is returned", []string{"seven"}, clitest.Result{Code: 7, Stdout: "prog=\"tool seven\" args=[]\n"}},
		{
			"leaf in a group",
			[]string{"group", "echo", "a b"},
			clitest.Result{Code: 0, Stdout: "prog=\"tool group echo\" args=[\"a b\"]\n"},
		},

		// Stubs: exit 1, the message on standard error, nothing on standard output.
		{"stub", []string{"later"}, clitest.Result{Code: 1, Stderr: "tool later: not implemented yet\n"}},
		{"stub with arguments", []string{"later", "--help"}, clitest.Result{Code: 1, Stderr: "tool later: not implemented yet\n"}},
		{
			"stub in a group",
			[]string{"group", "long-name-later"},
			clitest.Result{Code: 1, Stderr: "tool group long-name-later: not implemented yet\n"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := clitest.RunProgram(t, testProgram(), tt.args...)
			if got != tt.want {
				t.Errorf("tool %q:\n got %+v\nwant %+v", tt.args, got, tt.want)
			}
		})
	}
}

func TestRunPassesTheContextAndStdin(t *testing.T) {
	type key struct{}
	var gotValue any
	var gotInput string
	p := &cli.Program{
		Name: "tool",
		Commands: []cli.Command{{
			Name:    "read",
			Summary: "Read standard input.",
			Run: func(ctx context.Context, env *cli.Env, _ []string) int {
				gotValue = ctx.Value(key{})
				input, _ := io.ReadAll(env.Stdin)
				gotInput = string(input)
				return 0
			},
		}},
	}
	ctx := context.WithValue(t.Context(), key{}, "value")
	env := &cli.Env{Prog: "ignored", Stdin: strings.NewReader("input"), Stdout: &strings.Builder{}, Stderr: &strings.Builder{}}

	if code := p.Run(ctx, env, []string{"read"}); code != 0 {
		t.Fatalf("exit code %d, want 0", code)
	}
	if gotValue != "value" {
		t.Errorf("the command got context value %v, want %q", gotValue, "value")
	}
	if gotInput != "input" {
		t.Errorf("the command read %q from standard input, want %q", gotInput, "input")
	}
	if env.Prog != "ignored" {
		t.Errorf("Run changed the caller's Env: Prog is %q", env.Prog)
	}
}

func TestStub(t *testing.T) {
	stub := cli.Stub("later", "Not written yet.")
	if stub.Name != "later" || stub.Summary != "Not written yet." || stub.Run == nil || stub.Subcommands != nil {
		t.Errorf("Stub returned %+v", stub)
	}
	clitest.CheckStub(t, []cli.Command{stub}, "later")
}

func TestValidate(t *testing.T) {
	run := func(context.Context, *cli.Env, []string) int { return 0 }
	leaf := func(name string) cli.Command {
		return cli.Command{Name: name, Summary: "A leaf.", Run: run}
	}

	tests := []struct {
		name     string
		program  cli.Program
		wantErrs []string // each must appear in the error; none means no error
	}{
		{"the test program", *testProgram(), nil},
		{"no commands", cli.Program{Name: "tool"}, nil},
		{"no program name", cli.Program{Commands: []cli.Command{leaf("a")}}, []string{"the program has no name"}},
		{
			"empty command name",
			cli.Program{Name: "tool", Commands: []cli.Command{leaf("")}},
			[]string{"tool: a command has no name"},
		},
		{
			"name that looks like an option",
			cli.Program{Name: "tool", Commands: []cli.Command{leaf("--force")}},
			[]string{`tool: "--force" cannot be a command name`},
		},
		{
			"name with a space",
			cli.Program{Name: "tool", Commands: []cli.Command{leaf("two words")}},
			[]string{`tool: "two words" cannot be a command name`},
		},
		{
			"two commands with one name",
			cli.Program{Name: "tool", Commands: []cli.Command{leaf("a"), leaf("b"), leaf("a")}},
			[]string{"tool a: defined more than once"},
		},
		{
			"the same name in different groups is fine",
			cli.Program{Name: "tool", Commands: []cli.Command{
				leaf("sync"),
				{Name: "secret", Summary: "A group.", Subcommands: []cli.Command{leaf("sync")}},
			}},
			nil,
		},
		{
			"no summary",
			cli.Program{Name: "tool", Commands: []cli.Command{{Name: "a", Run: run}}},
			[]string{"tool a: the summary must be one line and not empty"},
		},
		{
			"summary of two lines",
			cli.Program{Name: "tool", Commands: []cli.Command{{Name: "a", Summary: "One.\nTwo.", Run: run}}},
			[]string{"tool a: the summary must be one line and not empty"},
		},
		{
			"neither leaf nor group",
			cli.Program{Name: "tool", Commands: []cli.Command{{Name: "a", Summary: "Nothing."}}},
			[]string{"tool a: has neither Run nor Subcommands"},
		},
		{
			"both leaf and group",
			cli.Program{Name: "tool", Commands: []cli.Command{
				{Name: "a", Summary: "Both.", Run: run, Subcommands: []cli.Command{leaf("b")}},
			}},
			[]string{"tool a: has both Run and Subcommands"},
		},
		{
			"mistakes inside a group, all reported",
			cli.Program{Name: "tool", Commands: []cli.Command{
				{Name: "g", Summary: "A group.", Subcommands: []cli.Command{
					leaf("a"), leaf("a"), {Name: "b", Summary: "Nothing."},
				}},
			}},
			[]string{"tool g a: defined more than once", "tool g b: has neither Run nor Subcommands"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.program.Validate()
			if len(tt.wantErrs) == 0 {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("Validate() = nil, want an error with %q", tt.wantErrs)
			}
			for _, want := range tt.wantErrs {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("Validate() = %q, want it to include %q", err, want)
				}
			}
			if got := strings.Count(err.Error(), "\n") + 1; got != len(tt.wantErrs) {
				t.Errorf("Validate() reported %d problems, want %d:\n%v", got, len(tt.wantErrs), err)
			}
		})
	}
}

// A command that is neither a leaf nor a group is a mistake that Validate
// reports. Run must still not crash on it.
func TestRunSurvivesACommandWithNoRun(t *testing.T) {
	commands := []cli.Command{{Name: "empty", Summary: "Nothing."}}
	got := clitest.Run(t, commands, "empty")
	want := clitest.Result{Code: 1, Stderr: "bunkhouse empty: not implemented yet\n"}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestListed(t *testing.T) {
	tests := []struct {
		name string
		help string
		want string // names joined with a space
	}{
		{"top-level help", topHelp, "echo seven later group"},
		{"group help", groupHelp, "echo long-name-later"},
		{"not help", "tool: unknown command \"x\"\n", ""},
		{"empty", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := strings.Join(clitest.Listed(tt.help), " "); got != tt.want {
				t.Errorf("Listed() = %q, want %q", got, tt.want)
			}
		})
	}
}
