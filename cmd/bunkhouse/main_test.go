package main

import (
	"slices"
	"strings"
	"testing"

	"bunkhouse.io/internal/cli/clitest"
	"bunkhouse.io/internal/version"
)

// The commands of v1.0, in the order help lists them. Each command's own tests
// are in its owner's package. This list changes only in a dedicated PR.
var v1Commands = []string{
	"init",
	"check",
	"sign",
	"person",
	"group",
	"service-account",
	"tag",
	"folder",
	"machine",
	"nfs",
	"bundle-key",
	"approve",
	"request",
	"access",
	"ssh-config",
	"build",
	"sync",
	"secret",
	"dotfiles",
	"migrate",
	"tailscale",
	"ansible",
	"status",
}

func TestCommandTreeIsValid(t *testing.T) {
	if err := program().Validate(); err != nil {
		t.Errorf("the command tree has mistakes:\n%v", err)
	}
}

func TestHelpListsEveryCommand(t *testing.T) {
	for _, flag := range []string{"--help", "-h"} {
		t.Run(flag, func(t *testing.T) {
			got := clitest.RunProgram(t, program(), flag)
			if got.Code != 0 || got.Stderr != "" {
				t.Fatalf("bunkhouse %s: exit code %d, standard error %q", flag, got.Code, got.Stderr)
			}
			if listed := clitest.Listed(got.Stdout); !slices.Equal(listed, v1Commands) {
				t.Errorf("help lists %q, want %q", listed, v1Commands)
			}
			if want := "usage: bunkhouse <command> [arguments]\n"; !strings.HasPrefix(got.Stdout, want) {
				t.Errorf("help starts %q, want %q", got.Stdout, want)
			}
		})
	}
}

func TestProgram(t *testing.T) {
	const hint = "Run 'bunkhouse --help' for the list of commands.\n"
	tests := []struct {
		name string
		args []string
		want clitest.Result
	}{
		{"version", []string{"--version"}, clitest.Result{Code: 0, Stdout: "bunkhouse " + version.Version + "\n"}},
		{"unknown command", []string{"frobnicate"}, clitest.Result{Code: 2, Stderr: "bunkhouse: unknown command \"frobnicate\"\n" + hint}},
		{"unknown option", []string{"--frobnicate"}, clitest.Result{Code: 2, Stderr: "bunkhouse: unknown option \"--frobnicate\"\n" + hint}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := clitest.RunProgram(t, program(), tt.args...); got != tt.want {
				t.Errorf("bunkhouse %q:\n got %+v\nwant %+v", tt.args, got, tt.want)
			}
		})
	}
}

func TestNoArgumentsIsAUsageError(t *testing.T) {
	got := clitest.RunProgram(t, program())
	if got.Code != 2 || got.Stdout != "" {
		t.Fatalf("bunkhouse: exit code %d, standard output %q; want 2 and nothing", got.Code, got.Stdout)
	}
	if listed := clitest.Listed(got.Stderr); !slices.Equal(listed, v1Commands) {
		t.Errorf("standard error lists %q, want %q", listed, v1Commands)
	}
}
