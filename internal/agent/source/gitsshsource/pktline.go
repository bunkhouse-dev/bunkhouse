package gitsshsource

import (
	"errors"
	"fmt"
	"io"
	"strings"
)

// Git's wire protocol frames everything in pkt-lines (gitprotocol-common(5),
// "pkt-line Format"): four hexadecimal digits giving the length of the line
// including themselves, then the data. Three lengths are not lines: 0000 is
// a flush packet, 0001 a delimiter packet and 0002 a response-end packet.
// A line holds at most 65516 bytes of data.

// maxPktLen is the largest pkt-line, length prefix included.
const maxPktLen = 65520

// pktKind is what a packet is.
type pktKind int

const (
	pktData pktKind = iota
	pktFlush
	pktDelim
	pktEnd
)

// pktReader reads pkt-lines.
type pktReader struct {
	r   io.Reader
	buf [maxPktLen]byte
}

func newPktReader(r io.Reader) *pktReader { return &pktReader{r: r} }

// next reads one packet. The data of a data packet is valid until the next
// call. At the end of the input before a packet it returns io.EOF, and in
// the middle of one io.ErrUnexpectedEOF.
func (p *pktReader) next() (pktKind, []byte, error) {
	head := p.buf[:4]
	if _, err := io.ReadFull(p.r, head); err != nil {
		return 0, nil, err
	}
	n := 0
	for _, c := range head {
		var v int
		switch {
		case c >= '0' && c <= '9':
			v = int(c - '0')
		case c >= 'a' && c <= 'f':
			v = int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v = int(c-'A') + 10
		default:
			return 0, nil, fmt.Errorf("gitsshsource: a pkt-line length %q is not hexadecimal", printable(head))
		}
		n = n<<4 | v
	}
	switch {
	case n == 0:
		return pktFlush, nil, nil
	case n == 1:
		return pktDelim, nil, nil
	case n == 2:
		return pktEnd, nil, nil
	case n < 4:
		return 0, nil, fmt.Errorf("gitsshsource: a pkt-line of length %d", n)
	case n > maxPktLen:
		return 0, nil, fmt.Errorf("gitsshsource: a pkt-line of length %d, over %d", n, maxPktLen)
	}
	data := p.buf[4:n]
	if _, err := io.ReadFull(p.r, data); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}
	return pktData, data, nil
}

// line reads a data packet as text, without its final newline. A packet
// that is not data is an error that names what was expected. A packet
// "ERR message" is the server's error, and returned as one.
func (p *pktReader) line(what string) (string, error) {
	kind, data, err := p.next()
	if err != nil {
		return "", fmt.Errorf("gitsshsource: reading %s: %w", what, unexpected(err))
	}
	if kind != pktData {
		return "", fmt.Errorf("gitsshsource: a %s packet where %s was expected", kindName(kind), what)
	}
	s := strings.TrimSuffix(string(data), "\n")
	if msg, ok := strings.CutPrefix(s, "ERR "); ok {
		return "", &serverError{msg: printable([]byte(msg))}
	}
	return s, nil
}

// unexpected turns an end of input into an unexpected one: every caller of
// line expects more.
func unexpected(err error) error {
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF
	}
	return err
}

func kindName(k pktKind) string {
	switch k {
	case pktFlush:
		return "flush"
	case pktDelim:
		return "delimiter"
	case pktEnd:
		return "response-end"
	}
	return "data"
}

// serverError is what the server said went wrong, in an ERR packet or on
// side band 3.
type serverError struct{ msg string }

func (e *serverError) Error() string { return "gitsshsource: the server says: " + e.msg }

// pktLine returns s as a data pkt-line. s is one of the short requests this
// package writes, never longer than a line may be.
func pktLine(s string) string {
	return fmt.Sprintf("%04x%s", len(s)+4, s)
}

// The packets that are not data.
const (
	flushPkt = "0000"
	delimPkt = "0001"
)

// sideband reads the data of side band 1 from a stream multiplexed as
// gitprotocol-pack(5), "Packfile Data", has it: each pkt-line's first byte
// is its band. Band 1 is the pack, band 2 progress, which is dropped, and
// band 3 an error, which ends the stream. A flush packet ends it.
type sideband struct {
	pkt  *pktReader
	cur  []byte
	done bool
}

func (s *sideband) Read(p []byte) (int, error) {
	for len(s.cur) == 0 {
		if s.done {
			return 0, io.EOF
		}
		kind, data, err := s.pkt.next()
		if err != nil {
			return 0, unexpected(err)
		}
		switch {
		case kind == pktFlush:
			s.done = true
			return 0, io.EOF
		case kind != pktData:
			return 0, fmt.Errorf("gitsshsource: a %s packet in the pack's side bands", kindName(kind))
		case len(data) == 0:
			return 0, errors.New("gitsshsource: a pkt-line with no side band")
		}
		switch data[0] {
		case 1:
			s.cur = data[1:]
		case 2:
		case 3:
			return 0, &serverError{msg: printable(data[1:])}
		default:
			return 0, fmt.Errorf("gitsshsource: side band %d", data[0])
		}
	}
	n := copy(p, s.cur)
	s.cur = s.cur[n:]
	return n, nil
}

// printable returns at most 200 bytes of b as text that is safe to log:
// printable ASCII, with anything else as '?', and with surrounding white
// space trimmed.
func printable(b []byte) string {
	b = []byte(strings.TrimSpace(string(b)))
	cut := len(b) > 200
	if cut {
		b = b[:200]
	}
	out := make([]byte, len(b))
	for i, c := range b {
		if c < ' ' || c > '~' {
			c = '?'
		}
		out[i] = c
	}
	if cut {
		return string(out) + "..."
	}
	return string(out)
}

// limitedReader reads at most n bytes from r, and fails after that, unlike
// io.LimitReader, which would make the rest of a stream look like its end.
type limitedReader struct {
	r io.Reader
	n int64
}

// errTooLarge is what limitedReader fails with.
var errTooLarge = errors.New("gitsshsource: the server sent more than a bundle can need")

func (l *limitedReader) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, errTooLarge
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	n, err := l.r.Read(p)
	l.n -= int64(n)
	return n, err
}
