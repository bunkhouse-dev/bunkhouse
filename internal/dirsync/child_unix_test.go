//go:build !windows

// The sync job runs on Linux, in CI: these run its username function under a memory limit, which needs Linux or macOS.

package dirsync_test

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/dirsync"
	"bunkhouse.io/internal/policy/usernames"
)

func childNamer() dirsync.ProcessNamer {
	return dirsync.ProcessNamer{Path: os.Args[0], Args: []string{dirsync.ChildFlag}}
}

func TestChild(t *testing.T) {
	s, err := childNamer().Start(context.Background(), usernames.Starter)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for attempt, want := range []string{"aokafor", "anokafor", "anaokafor", "aokafor2"} {
		got, err := s.Name("ana.okafor@example.com", "Ana", "Okafor", attempt)
		if err != nil || got != want {
			t.Errorf("attempt %d: %q, %v; want %q", attempt, got, err, want)
		}
	}
}

// The child's environment is empty: the function cannot see the job's
// variables, credentials among them, even through the interpreter's own
// process.
func TestChildEnvironment(t *testing.T) {
	t.Setenv("BUNKHOUSE_GOOGLE_CREDENTIALS", "secret")
	s, err := childNamer().Start(context.Background(), []byte(`package usernames

func Username(email, givenName, familyName string, attempt int) string { return "x" }
`))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.Name("", "", "", 0); err != nil {
		t.Fatal(err)
	}
	p := s.(interface{ Env() []string })
	if env := p.Env(); len(env) != 0 {
		t.Errorf("the child's environment: %q", env)
	}
}

func TestChildFailures(t *testing.T) {
	for _, c := range []struct {
		name, src, want string
	}{
		{"does not compile", "package usernames\n", "does not compile"},
		{"panics", "package usernames\n\nfunc Username(email, givenName, familyName string, attempt int) string { panic(email) }\n", "panic"},
		{"loops", "package usernames\n\nfunc Username(email, givenName, familyName string, attempt int) string {\n\tn := 0\n\tfor {\n\t\tn++\n\t}\n}\n", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			start := time.Now()
			s, err := childNamer().Start(context.Background(), []byte(c.src))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			_, err = s.Name("x@example.com", "A", "B", 0)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("Name: %v; want an error with %q", err, c.want)
			}
			t.Log(err)
			if d := time.Since(start); d > dirsync.ChildTime+3*time.Second {
				t.Errorf("took %s", d)
			}
		})
	}
}
