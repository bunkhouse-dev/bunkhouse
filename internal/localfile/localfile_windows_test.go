//go:build windows

package localfile_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"bunkhouse.io/internal/localfile"
)

// A file that Everyone may read is refused, with the icacls command that
// fixes it; after that command it passes.
func TestCheckPrivateRefusesAReadableFile(t *testing.T) {
	dir := t.TempDir()
	if err := localfile.PrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, "key")
	f, err := localfile.CreatePrivate(name)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	// Everyone (S-1-1-0) may read.
	sd, err := windows.SecurityDescriptorFromString("D:(A;;FR;;;S-1-1-0)(A;;FA;;;S-1-5-18)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(name, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	check := func() error {
		f, err := os.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		return localfile.CheckPrivate(f)
	}
	err = check()
	if err == nil || !strings.Contains(err.Error(), "Everyone") || !strings.Contains(err.Error(), "icacls") {
		t.Fatalf("CheckPrivate on a file that Everyone reads: %v", err)
	}
	// The command it gives makes the file private.
	_, command, _ := strings.Cut(err.Error(), "Run: ")
	args := splitCommand(t, command)
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", command, err, out)
	}
	if err := check(); err != nil {
		t.Errorf("after %s: %v", command, err)
	}
}

// splitCommand splits the command line of the message, where only the
// path is quoted.
func splitCommand(t *testing.T, line string) []string {
	t.Helper()
	var args []string
	for line != "" {
		line = strings.TrimLeft(line, " ")
		if strings.HasPrefix(line, `"`) {
			end := strings.Index(line[1:], `"`)
			if end < 0 {
				t.Fatalf("unbalanced quote in %s", line)
			}
			args = append(args, line[1:end+1])
			line = line[end+2:]
			continue
		}
		word, rest, _ := strings.Cut(line, " ")
		args = append(args, word)
		line = rest
	}
	return args
}
