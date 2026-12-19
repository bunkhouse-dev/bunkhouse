package table

import (
	"bytes"
	"encoding/binary"
	"runtime"
	"strings"
	"testing"
)

// TestReviewLoginpathH8: a table whose records share one list, or one long
// string, is refused before its records are expanded, so that what Parse
// allocates stays in proportion to the file.
func TestReviewLoginpathH8(t *testing.T) {
	const n, long = 200, 1 << 10
	le := binary.LittleEndian
	b := make([]byte, headerSize)
	copy(b, magic[:])
	le.PutUint32(b[8:], Version)
	le.PutUint32(b[24:], n) // G
	le.PutUint32(b[28:], n) // W
	for i := range n {
		// Every group lists all n entries of the lists section.
		for _, v := range [4]uint32{0, uint32(40100 + i), 0, n} {
			b = le.AppendUint32(b, v)
		}
	}
	for i := range n {
		b = le.AppendUint32(b, uint32(i))
	}
	for range n {
		b = le.AppendUint32(b, 0)
	}
	b = append(b, bytes.Repeat([]byte("x"), long)...)
	b = append(b, 0)
	b = fix(b)

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	_, err := Parse(b)
	runtime.ReadMemStats(&after)
	if err == nil {
		t.Fatal("Parse accepted it")
	}
	if got := after.TotalAlloc - before.TotalAlloc; got > 4<<20 {
		t.Errorf("Parse allocated %d bytes for a file of %d", got, len(b))
	}

	// A string that starts in the middle of another is refused before any
	// record is read.
	if _, err := Parse(fix(put(example(t), 0x20, 1))); err == nil || !strings.Contains(err.Error(), "string pool is not laid out") {
		t.Errorf("an offset into a string: %v", err)
	}
	// So is a member that names a string no record uses.
	b = example(t)
	if _, err := Parse(fix(put(b, 0x8c, 0x0b))); err == nil || !strings.Contains(err.Error(), "member") {
		t.Errorf("a member that names no account's string: %v", err)
	}
}
