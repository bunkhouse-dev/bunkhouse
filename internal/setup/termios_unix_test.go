//go:build linux || darwin

package setup

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// syncBuffer is a buffer that a command writes while the test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// waitFor waits until b holds s.
func waitFor(t *testing.T, b *syncBuffer, s string) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !strings.Contains(b.String(), s); {
		if time.Now().After(deadline) {
			t.Fatalf("no %q in %q", s, b.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// termios is the terminal's settings.
func termios(t *testing.T, tty *os.File) unix.Termios {
	t.Helper()
	st, err := unix.IoctlGetTermios(int(tty.Fd()), ioctlGet)
	if err != nil {
		t.Fatal(err)
	}
	return *st
}

// sameSettings reports whether two settings are the same in what readHidden
// changes and what a person sees.
func sameSettings(a, b unix.Termios) bool {
	return a.Iflag == b.Iflag && a.Oflag == b.Oflag && a.Lflag == b.Lflag && a.Cc == b.Cc
}

// echoed is what the terminal showed on its master since it was last read:
// everything before a mark the test writes to the terminal now.
func echoed(t *testing.T, master, tty *os.File) string {
	t.Helper()
	const mark = "<mark>"
	if _, err := tty.WriteString(mark); err != nil {
		t.Fatal(err)
	}
	var got []byte
	buf := make([]byte, 256)
	for !bytes.Contains(got, []byte(mark)) {
		n, err := master.Read(buf)
		if err != nil {
			t.Fatalf("the master: %v, after %q", err, got)
		}
		got = append(got, buf[:n]...)
	}
	return string(got[:bytes.Index(got, []byte(mark))])
}

// hidden is one run of readHidden on a pseudo-terminal.
type hidden struct {
	line           string
	err            error
	out            string
	before, during unix.Termios
	after          unix.Termios
	echo           string
}

// readOnPTY runs readHidden on a new pseudo-terminal, and, once the prompt
// is out, act on its master.
func readOnPTY(t *testing.T, ctx context.Context, limit int, act func(master *os.File)) (hidden, *os.File) {
	t.Helper()
	master, tty := openPTY(t)
	h := hidden{before: termios(t, tty)}
	out := &syncBuffer{}
	type res struct {
		line []byte
		err  error
	}
	done := make(chan res, 1)
	go func() {
		line, err := readHidden(ctx, tty, out, valuePrompt, limit)
		done <- res{line, err}
	}()
	waitFor(t, out, valuePrompt)
	h.during = termios(t, tty)
	act(master)
	select {
	case r := <-done:
		h.line, h.err = string(r.line), r.err
	case <-time.After(20 * time.Second):
		t.Fatal("readHidden did not return")
	}
	h.out = out.String()
	h.after = termios(t, tty)
	h.echo = echoed(t, master, tty)
	return h, tty
}

// typing writes s on the master.
func typing(s string) func(*os.File) {
	return func(master *os.File) { master.WriteString(s) }
}

// checkRestored checks what every run of readHidden leaves: echo off while
// it read, the settings put back, the prompt and a newline written, and
// nothing typed shown.
func (h hidden) checkRestored(t *testing.T) {
	t.Helper()
	if h.during.Lflag&unix.ECHO != 0 || h.during.Lflag&unix.ICANON != 0 {
		t.Errorf("echo or line editing on while reading: lflag %#x", h.during.Lflag)
	}
	if h.before.Lflag&unix.ECHO == 0 {
		t.Fatalf("the terminal had no echo to begin with: lflag %#x", h.before.Lflag)
	}
	if !sameSettings(h.before, h.after) {
		t.Errorf("the settings were not put back:\nbefore %+v\nafter  %+v", h.before, h.after)
	}
	if h.out != valuePrompt+"\n" {
		t.Errorf("written: %q", h.out)
	}
	if h.echo != "" {
		t.Errorf("the terminal showed %q", h.echo)
	}
}

// A line typed at the prompt: not shown, edited as on a terminal, and the
// settings put back after.
func TestReadHidden(t *testing.T) {
	for _, c := range []struct{ typed, want string }{
		{"s3cret\n", "s3cret"},
		{"s3cret\r", "s3cret"},
		{"a b c\n", "a b c"},
		{"ab\x7fc\n", "ac"},
		{"ab\bc\n", "ac"},
		{"xy\x15z\n", "z"},
		{"caf\u00e9\x7fe\n", "cafe"},
		{"\x7f\n", ""},
		{"\n", ""},
	} {
		h, _ := readOnPTY(t, context.Background(), 1<<20, typing(c.typed))
		if h.err != nil || h.line != c.want {
			t.Errorf("%q: %q, %v", c.typed, h.line, h.err)
		}
		h.checkRestored(t)
	}
}

// A line with a control character in it is refused after the line
// editing: an arrow key, Ctrl-Z, a tab, an escape.
func TestReadHiddenControl(t *testing.T) {
	for _, typed := range []string{"ab\x1b[Dc\n", "abc\x1a\n", "a\tb\n", "\x1b\n", "\x1bOA\n"} {
		h, _ := readOnPTY(t, context.Background(), 1<<20, typing(typed))
		if !errors.Is(h.err, errHiddenControl) || h.line != "" {
			t.Errorf("%q: %q, %v", typed, h.line, h.err)
		}
		h.checkRestored(t)
	}
	// Erased, a control character is gone.
	h, _ := readOnPTY(t, context.Background(), 1<<20, typing("ab\x1a\x7fc\n"))
	if h.err != nil || h.line != "abc" {
		t.Errorf("an erased Ctrl-Z: %q, %v", h.line, h.err)
	}
}

// What is typed after the line is left on the terminal for the next
// question.
func TestReadHiddenOneLine(t *testing.T) {
	h, tty := readOnPTY(t, context.Background(), 1<<20, typing("one\ny\n"))
	if h.err != nil || h.line != "one" {
		t.Fatalf("%q, %v", h.line, h.err)
	}
	h.checkRestored(t)
	buf := make([]byte, 16)
	n, err := tty.Read(buf)
	if err != nil || string(buf[:n]) != "y\n" {
		t.Errorf("left on the terminal: %q, %v", buf[:n], err)
	}
}

// A line longer than the limit is kept to one byte more, for the caller to
// refuse.
func TestReadHiddenLimit(t *testing.T) {
	h, _ := readOnPTY(t, context.Background(), 4, typing("abcdefgh\n"))
	if h.err != nil || h.line != "abcde" {
		t.Errorf("%q, %v", h.line, h.err)
	}
	h.checkRestored(t)
}

// An interrupt, the end of input and a signal stop the prompt with the
// settings put back.
func TestReadHiddenStops(t *testing.T) {
	for _, c := range []struct {
		typed string
		want  string
	}{
		{"\x03", errHiddenInterrupted.Error()},
		{"ab\x03", errHiddenInterrupted.Error()},
		{"\x1c", errHiddenInterrupted.Error()},
		{"\x04", "the input ended before the line did"},
	} {
		h, _ := readOnPTY(t, context.Background(), 1<<20, typing(c.typed))
		if h.err == nil || h.err.Error() != c.want || h.line != "" {
			t.Errorf("%q: %q, %v", c.typed, h.line, h.err)
		}
		h.checkRestored(t)
	}

	// SIGINT, as kill -INT sends it, cancels the context as bunkhouse's
	// main does.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	h, _ := readOnPTY(t, ctx, 1<<20, func(*os.File) {
		syscall.Kill(os.Getpid(), syscall.SIGINT)
	})
	if !errors.Is(h.err, errHiddenInterrupted) {
		t.Errorf("SIGINT: %q, %v", h.line, h.err)
	}
	h.checkRestored(t)
}

// Off a terminal there is no prompt.
func TestReadHiddenNotATerminal(t *testing.T) {
	var out bytes.Buffer
	if _, err := readHidden(context.Background(), strings.NewReader("v\n"), &out, valuePrompt, 10); err == nil || out.Len() != 0 {
		t.Errorf("%v, %q", err, out.String())
	}
}
