package checkcmd

import (
	"testing"
	"time"

	"bunkhouse.io/internal/author/anchors"
	"bunkhouse.io/internal/policy/load"
)

// SetClock, SetEnv and SetStore replace the command's clock, environment
// and anchor store for one test.
func SetClock(t *testing.T, now time.Time) {
	old := clock
	clock = func() time.Time { return now }
	t.Cleanup(func() { clock = old })
}

func SetEnv(t *testing.T, env map[string]string) {
	old := getenv
	getenv = func(k string) string { return env[k] }
	t.Cleanup(func() { getenv = old })
}

func SetStore(t *testing.T, s anchors.Store) {
	old := store
	store = func() (anchors.Store, error) { return s, nil }
	t.Cleanup(func() { store = old })
}

// Annotation writes a blocking finding of check 1 at file, line and column
// as an annotation.
func Annotation(file string, line, col int, message string) string {
	return annotation(load.Finding{Severity: load.Blocking, Check: 1, Pos: load.Pos{File: file, Line: line, Column: col}, Message: message})
}
