package sshsig_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fixture returns a file from testdata without the newline that ends it.
func fixture(t testing.TB, name string) string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(string(content), "\n")
}
