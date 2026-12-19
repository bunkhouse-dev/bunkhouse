package source_test

import (
	"io"
	"strings"
	"testing"

	"bunkhouse.io/internal/agent/source"
)

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestReadLimited(t *testing.T) {
	b, err := source.ReadLimited(strings.NewReader("bundle"))
	if err != nil || string(b) != "bundle" {
		t.Errorf("%q %v", b, err)
	}
	if b, err := source.ReadLimited(io.LimitReader(zeros{}, source.MaxBundle)); err != nil || len(b) != source.MaxBundle {
		t.Errorf("at the limit: %d %v", len(b), err)
	}
	if _, err := source.ReadLimited(zeros{}); err == nil {
		t.Error("read past the limit")
	}
	if _, err := source.ReadLimited(failing{}); err == nil {
		t.Error("a failing reader")
	}
}

type failing struct{}

func (failing) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
