package sshsigtest

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The rule of OnlyTestsImport on a small module: a test file may import the
// package; so may a test-support package, which is then held to the rule
// itself; a program may import neither, directly or through another
// test-support package.
func TestNonTestImporters(t *testing.T) {
	const module = "example.test/m"
	const target = module + "/keys/keystest"
	root := t.TempDir()
	write := func(name, imports string) string {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		src := "package " + filepath.Base(filepath.Dir(p)) + "\n\nimport (\n" + imports + ")\n"
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module "+module+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	write("keys/keystest/keystest.go", "\t\"testing\"\n")
	write("keys/keys_test.go", "\t\""+target+"\"\n")
	write("agent/agenttest/agenttest.go", "\t\""+target+"\"\n")
	write("agent/agenttest/deeper/deepertest/deepertest.go", "\t\""+module+"/agent/agenttest\"\n")
	write("agent/agent_test.go", "\t\""+module+"/agent/agenttest\"\n")
	direct := write("cmd/tool/main.go", "\t\"fmt\"\n\t\""+target+"\"\n")
	indirect := write("agent/daemon/daemon.go", "\t\""+module+"/agent/agenttest/deeper/deepertest\"\n")
	write("agent/fake/fake.go", "\t\"os\"\n")
	// Another module, and a hidden directory, are not looked at.
	write("tools/tool.go", "\t\""+target+"\"\n")
	if err := os.WriteFile(filepath.Join(root, "tools", "go.mod"), []byte("module example.test/tools\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	write(".hidden/x.go", "\t\""+target+"\"\n")

	bad, looked, err := nonTestImporters(root, module, target)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(bad)
	want := []string{indirect, direct}
	slices.Sort(want)
	if !slices.Equal(bad, want) {
		t.Errorf("got %v, want %v", bad, want)
	}
	// keystest, agenttest, deepertest, main, daemon and fake.
	if looked != 6 {
		t.Errorf("looked at %d files, want 6", looked)
	}
}
