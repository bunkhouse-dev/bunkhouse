package gitsshsource

import (
	"bytes"
	"context"
	"io"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"bunkhouse.io/internal/agent/source"
	"golang.org/x/crypto/ssh"
)

// Regression tests for the findings of the code review of 2026-12-17, each
// named after its finding.

// allocated returns how many bytes f allocates.
func allocated(f func()) uint64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// M10, the first half: a version 2 advertisement of a million empty lines
// is refused after a few, and costs no memory for each line.
func TestReviewAgentM10Capabilities(t *testing.T) {
	answer := pktLine("version 2\n") + strings.Repeat("0004", 1<<20) + flushPkt
	var err error
	if n := allocated(func() { _, err = start(strings.NewReader(answer), io.Discard) }); n > 256<<10 {
		t.Errorf("reading %d bytes of capabilities allocated %d bytes", len(answer), n)
	}
	if err == nil || !strings.Contains(err.Error(), "capabilities") {
		t.Errorf("got %v", err)
	}
}

// M10, the second half: after a failure, what the server keeps sending on
// its standard output and its standard error is read within the bound on
// what is read from it, and not for as long as the fetch waits for its last
// words.
func TestReviewAgentM10Drain(t *testing.T) {
	w := newWorld(t)
	var sent atomic.Int64
	done := make(chan struct{})
	w.srv = newServer(t, w.key.PublicKey(), func(_ map[string]string, _ string, ch ssh.Channel) uint32 {
		defer close(done)
		io.WriteString(ch, pktLine("ERR no\n"))
		junk := bytes.Repeat([]byte("x"), 32<<10)
		var wg sync.WaitGroup
		for _, out := range []io.Writer{ch, ch.Stderr()} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					n, err := out.Write(junk)
					sent.Add(int64(n))
					if err != nil {
						return
					}
				}
			}()
		}
		wg.Wait()
		return 1
	})
	s := w.source(t, w.src.repo, Options{})
	s.maxRead = 1 << 20
	_, err := s.Fetch(context.Background(), source.Version{})
	if err == nil || !strings.Contains(err.Error(), "the server says: no") {
		t.Errorf("got %v", err)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the server still writes")
	}
	// The bound, what stderr may take, and one SSH window of 2 MiB that
	// the server may fill before it waits for the client to read.
	if most := s.maxRead + maxStderr + 3<<20; sent.Load() > most {
		t.Errorf("the server sent %d bytes, and at most %d are read", sent.Load(), most)
	}
}
