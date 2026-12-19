package setup

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing/sshsig"
	"bunkhouse.io/internal/termfmt"
)

func newTestPrompter(input string) (*prompter, *bytes.Buffer) {
	var errOut bytes.Buffer
	return &prompter{in: bufio.NewReader(strings.NewReader(input)), out: &bytes.Buffer{}, errOut: &errOut}, &errOut
}

func TestPrompter(t *testing.T) {
	p, errOut := newTestPrompter("x\n7d\n\n")
	got, err := p.ask("TTL", "Why.", "24h", checkDuration)
	if err != nil || got != "7d" || !strings.Contains(errOut.String(), `"x" is not a duration`) {
		t.Errorf("ask: %q %v\n%s", got, err, errOut)
	}
	if got, _ := p.ask("TTL", "", "24h", checkDuration); got != "24h" {
		t.Errorf("an empty line is the default, got %q", got)
	}
	if _, err := p.ask("TTL", "", "24h", nil); !errors.Is(err, errNoInput) {
		t.Errorf("the end of input: %v", err)
	}

	p, _ = newTestPrompter("maybe\nYes\n\n")
	if ok, _ := p.Confirm("Go?", false); !ok {
		t.Error("Yes is yes")
	}
	if ok, _ := p.Confirm("Go?", true); !ok {
		t.Error("an empty line is the default")
	}

	p, _ = newTestPrompter("0\n3\n2\n")
	if i, _ := p.choose("Which?", "", []string{"a", "b"}, 1); i != 1 {
		t.Errorf("choose: %d", i)
	}

	// The last line may come without a newline.
	p, _ = newTestPrompter("last")
	if s, err := p.ask("Name", "", "", nil); s != "last" || err != nil {
		t.Errorf("the last line: %q %v", s, err)
	}

	// With terminal formatting active, reasons wrap with a hanging indent
	// and prompts carry ANSI styles.
	var out, errBuf bytes.Buffer
	styled := &prompter{
		in:       bufio.NewReader(strings.NewReader("1\n")),
		out:      &out,
		errOut:   &errBuf,
		outStyle: termfmt.Style{Width: 44, Color: true},
		errStyle: termfmt.Style{Width: 44, Color: true},
	}
	styled.Say("Warning: one admin with one key. If it is lost, nobody can sign a new admins record.")
	if !strings.Contains(out.String(), "\x1b[1;33mWarning:\x1b[0m") || !strings.Contains(out.String(), "\n") {
		t.Errorf("styled Say:\n%s", out.String())
	}
	if i, err := styled.choose("Where does the policy live?", "GitHub protects the main branch, runs the build job and publishes the bundle.", []string{"GitHub, in a private repository (recommended)"}, 1); err != nil || i != 0 {
		t.Fatalf("styled choose: %d %v", i, err)
	}
	if !strings.Contains(errBuf.String(), "\x1b[1mWhere does the policy live?\x1b[0m") || !strings.Contains(errBuf.String(), "\n  build job and publishes") {
		t.Errorf("styled choose output:\n%s", errBuf.String())
	}
}

func TestFindKeys(t *testing.T) {
	w := newWorld(t)
	_, plain := w.key("tim", "id_ed25519", sshsig.KeyTypeEd25519)
	_, sk := w.key("tim", "id_ed25519_sk", sshsig.KeyTypeEd25519SK)
	other := keyLine(sk, "x") // the same key as a file: merged
	w.agent = []string{keyLine(plain, "tim@laptop"), other, "ssh-rsa AAAAB3NzaC1yc2E rsa"}
	os.WriteFile(filepath.Join(w.home(), ".ssh", "id_rsa.pub"), []byte("ssh-rsa AAAAB3NzaC1yc2E rsa\n"), 0o644)

	keys := findKeys(context.Background(), w.deps(false))
	if len(keys) != 2 {
		t.Fatalf("%d keys: %+v", len(keys), keys)
	}
	if !keys[0].security() || keys[0].path == "" || !keys[0].inAgent || keys[1].security() {
		t.Errorf("keys: %+v", keys)
	}
	if d := keys[0].describe(); !strings.Contains(d, "asks for a touch") || !strings.Contains(d, "in ssh-agent") {
		t.Errorf("describe: %s", d)
	}

	// A key only the agent holds signs through a .pub file made for it,
	// removed afterwards.
	path, cleanup, err := signPath(keyLine(plain, "c"), "")
	if err != nil {
		t.Fatal(err)
	}
	if line, _, err := readKeyArg(path); err != nil || !strings.HasPrefix(line, plain.Public().String()) {
		t.Errorf("the .pub made: %q %v", line, err)
	}
	cleanup()
	if _, err := os.Stat(path); err == nil {
		t.Error("the .pub made is still there")
	}
}
