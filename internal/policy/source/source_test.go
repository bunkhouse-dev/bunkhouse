package source_test

import (
	"testing"

	"bunkhouse.io/internal/policy/source"
)

func TestKindString(t *testing.T) {
	for k, want := range map[source.Kind]string{
		source.File:    "a regular file",
		source.Dir:     "a directory",
		source.Symlink: "a symlink",
		source.Other:   "a special file",
		0:              "an entry of unknown kind",
	} {
		if got := k.String(); got != want {
			t.Errorf("Kind(%d).String() = %q, want %q", k, got, want)
		}
	}
}
