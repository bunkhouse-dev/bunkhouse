//go:build linux || darwin

package setup

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"bunkhouse.io/internal/cli"
	"bunkhouse.io/internal/secrets"
)

// secretOnPTY runs bunkhouse secret ARGS with standard input a new
// pseudo-terminal, and types typed once the prompt for the value is out.
// It returns what the command wrote and what the terminal showed.
func (sw *secretWorld) secretOnPTY(typed string, args ...string) (r result, echo string) {
	sw.t.Helper()
	master, tty := openPTY(sw.t)
	before := termios(sw.t, tty)
	var stdout bytes.Buffer
	stderr := &syncBuffer{}
	d := sw.deps(false)
	d.terminal = func(env *cli.Env) bool { return terminalFD(env.Stdin) >= 0 }
	done := make(chan int, 1)
	go func() { done <- sw.secretIn(&cli.Env{Stdin: tty, Stdout: &stdout, Stderr: stderr}, d, args...) }()
	if typed != "" {
		waitFor(sw.t, stderr, valuePrompt)
		master.WriteString(typed)
	}
	select {
	case r.code = <-done:
	case <-time.After(60 * time.Second):
		sw.t.Fatal("the command did not return")
	}
	r.stdout, r.stderr = stdout.String(), stderr.String()
	if !sameSettings(before, termios(sw.t, tty)) {
		sw.t.Errorf("the terminal's settings were not put back")
	}
	return r, echoed(sw.t, master, tty)
}

// Where the editor has no private directory in memory, as on macOS, the
// value is typed at a prompt that does not show it. inMemory is false on
// macOS; here privateDir is made false on Linux, which takes the same path.
func TestSecretValueHiddenPrompt(t *testing.T) {
	sw := newSecretWorld(t)
	inMemory := sw.sd.privateDir
	sw.sd.privateDir = func(string) bool { return false }

	const typed = "hf_typed_7Qx"
	r, echo := sw.secretOnPTY(typed+"\n", "add", "hf-token", "--tags", "gpu", "--group", "ml-research", "--env", "HF_TOKEN", "--yes")
	sw.must(r)
	contains(t, r, "Type or paste the value of hf-token on one line. A value of more than one line, such as a PEM key or a JSON credential, goes in a file: give it with --from-file.\n"+valuePrompt+"\n")
	if v, ok := sw.opens("hf-token", sw.laptop("tim")); !ok || v != typed {
		t.Errorf("tim opens %q %v", v, ok)
	}
	// The value is in the encrypted file and nowhere else: not on the
	// screen, in what the command wrote, or in a file of the working copy.
	if strings.Contains(echo+r.stdout+r.stderr, typed) {
		t.Errorf("the value was shown:\necho %q\n%s", echo, r)
	}
	filepath.WalkDir(sw.root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return nil
		}
		if data, _ := os.ReadFile(path); bytes.Contains(data, []byte(typed)) {
			t.Errorf("%s holds the value", path)
		}
		return nil
	})

	// set: an empty line is refused, and the value stays.
	r, _ = sw.secretOnPTY("\n", "set", "hf-token")
	if r.code == 0 || !strings.Contains(r.stderr, "the value of hf-token is empty: a secret's value is at least one byte") {
		t.Errorf("an empty line: %s", r)
	}
	if v, _ := sw.opens("hf-token", sw.laptop("tim")); v != typed {
		t.Errorf("after an empty line %q", v)
	}
	// An arrow key's escape sequence, or Ctrl-Z, in the line writes nothing.
	for _, keys := range []string{"hf_\x1b[Darrow\n", "hf_suspend\x1a\n"} {
		r, _ = sw.secretOnPTY(keys, "set", "hf-token")
		if r.code == 0 || !strings.Contains(r.stderr, "the value has a control character (an arrow key?), so nothing was written: type it again, or give it with --from-file") {
			t.Errorf("%q: %s", keys, r)
		}
		if v, _ := sw.opens("hf-token", sw.laptop("tim")); v != typed {
			t.Errorf("after %q: %q", keys, v)
		}
	}
	// An interrupt writes nothing.
	r, _ = sw.secretOnPTY("hf_half\x03", "set", "hf-token")
	if r.code == 0 || !strings.Contains(r.stderr, "interrupted: nothing was written") {
		t.Errorf("an interrupt: %s", r)
	}
	r, _ = sw.secretOnPTY("hf_second\n", "set", "hf-token")
	sw.must(r)
	sw.clean("set")
	if v, _ := sw.opens("hf-token", sw.laptop("tim")); v != "hf_second" {
		t.Errorf("set: %q", v)
	}

	// edit refuses, before it decrypts, and names --from-file.
	r, _ = sw.secretOnPTY("", "edit", "hf-token")
	if r.code == 0 || !strings.Contains(r.stderr, "give the new value from a file with bunkhouse secret set hf-token --from-file FILE") {
		t.Errorf("edit: %s", r)
	}

	// With a private directory in memory, the terminal gets the editor,
	// as before.
	sw.sd.privateDir = inMemory
	if !secrets.HasPrivateDir(sw.env["XDG_RUNTIME_DIR"]) {
		t.Skip("no directory in memory here for the editor")
	}
	script := sw.writeFile("editor.sh", "#!/bin/sh\nprintf 'hf_edited' > \"$1\"\n")
	sw.env["EDITOR"] = "sh " + script
	r, _ = sw.secretOnPTY("", "set", "hf-token")
	sw.must(r)
	if strings.Contains(r.stderr, valuePrompt) {
		t.Errorf("the prompt, with a directory in memory:\n%s", r)
	}
	if v, _ := sw.opens("hf-token", sw.laptop("tim")); v != "hf_edited" {
		t.Errorf("the editor's value %q", v)
	}
}
