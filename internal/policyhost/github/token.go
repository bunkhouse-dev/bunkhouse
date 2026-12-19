package github

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"strings"
)

// The places FindToken takes the token from, as it names them.
const (
	FromGH  = "gh auth token"
	FromEnv = "GITHUB_TOKEN"
)

// FindToken returns the token init works with, and where it came from:
// `gh auth token` when gh is installed and logged in, else the GITHUB_TOKEN
// environment variable. lookPath and getenv are exec.LookPath and
// os.Getenv, or stand-ins for tests; run runs a program and returns its
// standard output.
func FindToken(ctx context.Context, lookPath func(string) (string, error), run func(ctx context.Context, program string, args ...string) (string, error), getenv func(string) string) (token, source string, err error) {
	if path, err := lookPath("gh"); err == nil {
		out, err := run(ctx, path, "auth", "token")
		if t := strings.TrimSpace(out); err == nil && t != "" && !strings.ContainsAny(t, " \n") {
			return t, FromGH, nil
		}
	}
	if t := strings.TrimSpace(getenv("GITHUB_TOKEN")); t != "" {
		return t, FromEnv, nil
	}
	return "", "", errors.New("no GitHub token: log in with `gh auth login`, or set GITHUB_TOKEN to a token that can create repositories and administer them (classic scopes repo and workflow)")
}

// RunProgram runs a program and returns its standard output. Its standard
// error is not shown, since gh may print the token's host there.
func RunProgram(ctx context.Context, program string, args ...string) (string, error) {
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Stdout = &out
	err := cmd.Run()
	return out.String(), err
}
