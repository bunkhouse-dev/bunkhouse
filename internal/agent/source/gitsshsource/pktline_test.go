package gitsshsource

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestPktReader(t *testing.T) {
	r := newPktReader(strings.NewReader("0009hello" + "0000" + "0001" + "0002" + "0004" + "000AHELLO\n"))
	for _, want := range []struct {
		kind pktKind
		data string
	}{
		{pktData, "hello"}, {pktFlush, ""}, {pktDelim, ""}, {pktEnd, ""}, {pktData, ""}, {pktData, "HELLO\n"},
	} {
		kind, data, err := r.next()
		if err != nil || kind != want.kind || string(data) != want.data {
			t.Errorf("got %v %q %v, want %v %q", kind, data, err, want.kind, want.data)
		}
	}
	if _, _, err := r.next(); err != io.EOF {
		t.Errorf("at the end: %v", err)
	}

	for _, bad := range []string{"0003", "zzzz", "00g1", "fff1", "ffff" + strings.Repeat("x", 70000), "000ahel", "00"} {
		_, _, err := newPktReader(strings.NewReader(bad)).next()
		if err == nil {
			t.Errorf("read %.12q", bad)
		}
	}
	// A line of the largest length is read.
	big := pktLine(strings.Repeat("x", maxPktLen-4))
	if _, data, err := newPktReader(strings.NewReader(big)).next(); err != nil || len(data) != maxPktLen-4 {
		t.Errorf("the largest line: %d %v", len(data), err)
	}
}

func TestPktLineText(t *testing.T) {
	if got := pktLine("want x\n"); got != "000bwant x\n" {
		t.Errorf("pktLine %q", got)
	}
	r := newPktReader(strings.NewReader(pktLine("version 2\n") + flushPkt + pktLine("ERR no \x1b[31mway\n") + delimPkt))
	if line, err := r.line("a version"); err != nil || line != "version 2" {
		t.Errorf("line %q %v", line, err)
	}
	if _, err := r.line("a line"); err == nil || !strings.Contains(err.Error(), "flush") {
		t.Errorf("a flush as a line: %v", err)
	}
	var se *serverError
	if _, err := r.line("a line"); !errors.As(err, &se) || se.msg != "no ?[31mway" {
		t.Errorf("an ERR line: %v", err)
	}
	if _, err := r.line("a line"); err == nil {
		t.Error("a delimiter as a line")
	}
	if _, err := r.line("a line"); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("the end as a line: %v", err)
	}
}

func band(n byte, s string) string { return pktLine(string([]byte{n}) + s) }

func TestSideband(t *testing.T) {
	in := band(2, "Counting objects\r") + band(1, "PA") + band(2, "done\n") + band(1, "CK") + flushPkt + "trailing"
	got, err := io.ReadAll(&sideband{pkt: newPktReader(strings.NewReader(in))})
	if err != nil || string(got) != "PACK" {
		t.Errorf("read %q %v", got, err)
	}
	for _, tc := range []struct {
		in, want string
	}{
		{band(1, "PA") + band(3, "fatal: out of memory\n"), "the server says: fatal: out of memory"},
		{band(1, "PA") + band(4, "x"), "side band 4"},
		{band(1, "PA") + "0004", "no side band"},
		{band(1, "PA") + delimPkt, "delimiter"},
		{band(1, "PA"), "unexpected EOF"},
	} {
		_, err := io.ReadAll(&sideband{pkt: newPktReader(strings.NewReader(tc.in))})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: %v, want %q", tc.in, err, tc.want)
		}
	}
}

func TestLimitedReader(t *testing.T) {
	r := &limitedReader{r: strings.NewReader("0123456789"), n: 4}
	got, err := io.ReadAll(r)
	if string(got) != "0123" || !errors.Is(err, errTooLarge) {
		t.Errorf("read %q %v", got, err)
	}
	r = &limitedReader{r: strings.NewReader("0123"), n: 4}
	got, err = io.ReadAll(r)
	if string(got) != "0123" || !errors.Is(err, errTooLarge) {
		// Exactly n bytes is as far as it reads; whether more follow
		// is not known, so it fails rather than say it ended.
		t.Errorf("read %q %v", got, err)
	}
	r = &limitedReader{r: strings.NewReader("012"), n: 4}
	if got, err = io.ReadAll(r); string(got) != "012" || err != nil {
		t.Errorf("read %q %v", got, err)
	}
}

func TestPrintable(t *testing.T) {
	if got := printable([]byte("  a\x00b\xffc\n")); got != "a?b?c" {
		t.Errorf("printable %q", got)
	}
	if got := printable(bytes.Repeat([]byte("x"), 300)); len(got) != 203 || !strings.HasSuffix(got, "...") {
		t.Errorf("printable of 300 bytes: %d", len(got))
	}
}

func FuzzPktLine(f *testing.F) {
	f.Add([]byte("0009hello0000000100020004"))
	f.Add([]byte(band(1, "PACK") + band(2, "x") + flushPkt))
	f.Add([]byte(band(3, "boom")))
	f.Add(testdata(f, "v2.response"))
	f.Add(testdata(f, "v0.response"))
	f.Fuzz(func(t *testing.T, b []byte) {
		r := newPktReader(bytes.NewReader(b))
		for range 10000 {
			kind, data, err := r.next()
			if err != nil {
				break
			}
			if kind != pktData && len(data) != 0 || len(data) > maxPktLen-4 {
				t.Fatalf("a %v packet of %d bytes", kind, len(data))
			}
		}
		out, _ := io.ReadAll(&sideband{pkt: newPktReader(bytes.NewReader(b))})
		if len(out) > len(b) {
			t.Fatalf("%d bytes out of %d in", len(out), len(b))
		}
		// The client's side of a conversation reads anything without
		// a panic, and writes only what it means to.
		s := &Source{repo: Repo{Owner: "o", Name: "r", Path: "bundle.json"}}
		s.converse(bytes.NewReader(b), io.Discard, "")
	})
}
