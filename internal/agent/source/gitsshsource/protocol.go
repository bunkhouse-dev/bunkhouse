package gitsshsource

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// conversation is the client's side of one git-upload-pack, in protocol
// version 2 (gitprotocol-v2(5)) when the server speaks it, and else in
// version 0 (gitprotocol-pack(5)). It asks for one ref, and then for a pack
// that holds that ref's commit and its tree and nothing older.
type conversation struct {
	pkt *pktReader
	w   io.Writer

	v2 bool

	// caps are the server's capabilities: in version 2 the advertised
	// lines, and in version 0 the words after the first ref's NUL.
	caps []string

	// refs are the refs a version 0 server advertised, by name.
	refs map[string]oid
}

// maxRefs is the most refs of a version 0 advertisement kept: the bundle
// repository has one branch or a few.
const maxRefs = 10000

// maxCaps is the most lines of a version 2 capability advertisement: git
// and GitHub advertise about ten. Each line is kept, so without a bound a
// stream of empty lines would cost memory for each four bytes read.
const maxCaps = 100

// start reads the server's first answer: a capability advertisement in
// version 2, or the refs in version 0.
func start(r io.Reader, w io.Writer) (*conversation, error) {
	c := &conversation{pkt: newPktReader(r), w: w}
	kind, data, err := c.pkt.next()
	if err != nil {
		return nil, fmt.Errorf("gitsshsource: the server's first answer: %w", unexpected(err))
	}
	first := strings.TrimSuffix(string(data), "\n")
	if kind == pktData && first == "version 2" {
		c.v2 = true
		for {
			line, done, err := c.lineOrFlush("the capabilities")
			if err != nil {
				return nil, err
			}
			if done {
				break
			}
			if len(c.caps) >= maxCaps {
				return nil, fmt.Errorf("gitsshsource: the server advertises more than %d capabilities", maxCaps)
			}
			c.caps = append(c.caps, line)
		}
		if f, ok := c.capability("object-format"); ok && f != "sha1" {
			return nil, fmt.Errorf("gitsshsource: the repository's object format is %s, and only sha1 is read", printable([]byte(f)))
		}
		return c, nil
	}

	// Version 0, or version 1, which is version 0 after a line that says
	// so.
	c.refs = map[string]oid{}
	if kind == pktData && first == "version 1" {
		kind, data, err = c.pkt.next()
		if err != nil {
			return nil, fmt.Errorf("gitsshsource: the server's refs: %w", unexpected(err))
		}
	}
	for n := 0; kind != pktFlush; n++ {
		if kind != pktData {
			return nil, fmt.Errorf("gitsshsource: a %s packet among the refs", kindName(kind))
		}
		line := strings.TrimSuffix(string(data), "\n")
		if msg, ok := strings.CutPrefix(line, "ERR "); ok {
			return nil, &serverError{msg: printable([]byte(msg))}
		}
		if n == 0 {
			var caps string
			line, caps, _ = strings.Cut(line, "\x00")
			c.caps = strings.Fields(caps)
		}
		if !strings.HasPrefix(line, "shallow ") {
			hexID, name, ok := strings.Cut(line, " ")
			if !ok {
				return nil, fmt.Errorf("gitsshsource: a ref line %q", printable([]byte(line)))
			}
			id, err := parseOID(hexID)
			if err != nil {
				return nil, err
			}
			if len(c.refs) >= maxRefs {
				return nil, fmt.Errorf("gitsshsource: the server lists more than %d refs", maxRefs)
			}
			c.refs[name] = id
		}
		if kind, data, err = c.pkt.next(); err != nil {
			return nil, fmt.Errorf("gitsshsource: the server's refs: %w", unexpected(err))
		}
	}
	if f, ok := c.capability("object-format"); ok && f != "sha1" {
		return nil, fmt.Errorf("gitsshsource: the repository's object format is %s, and only sha1 is read", printable([]byte(f)))
	}
	return c, nil
}

// lineOrFlush reads a data line, or a flush packet, which it reports as
// done.
func (c *conversation) lineOrFlush(what string) (string, bool, error) {
	kind, data, err := c.pkt.next()
	if err != nil {
		return "", false, fmt.Errorf("gitsshsource: reading %s: %w", what, unexpected(err))
	}
	switch kind {
	case pktFlush:
		return "", true, nil
	case pktData:
		line := strings.TrimSuffix(string(data), "\n")
		if msg, ok := strings.CutPrefix(line, "ERR "); ok {
			return "", false, &serverError{msg: printable([]byte(msg))}
		}
		return line, false, nil
	}
	return "", false, fmt.Errorf("gitsshsource: a %s packet in %s", kindName(kind), what)
}

// capability returns the value of a capability, "" for one without, and
// whether the server has it.
func (c *conversation) capability(name string) (string, bool) {
	for _, cp := range c.caps {
		if k, v, _ := strings.Cut(cp, "="); k == name {
			return v, true
		}
	}
	return "", false
}

// hasFeature reports whether a version 2 command's capability lists a
// feature, as "fetch=shallow wait-for-done" lists shallow.
func (c *conversation) hasFeature(command, feature string) bool {
	v, ok := c.capability(command)
	return ok && slices.Contains(strings.Fields(v), feature)
}

// send writes packets in one write.
func (c *conversation) send(pkts ...string) error {
	if _, err := io.WriteString(c.w, strings.Join(pkts, "")); err != nil {
		return fmt.Errorf("gitsshsource: writing to the server: %w", err)
	}
	return nil
}

// commandHead is the start of a version 2 command, up to its delimiter.
func (c *conversation) commandHead(command string) []string {
	pkts := []string{pktLine("command=" + command + "\n")}
	if _, ok := c.capability("object-format"); ok {
		pkts = append(pkts, pktLine("object-format=sha1\n"))
	}
	return append(pkts, delimPkt)
}

// errNoRef is a ref the server does not have.
var errNoRef = errors.New("gitsshsource: the repository has no such branch")

// ref returns the commit of a ref, "HEAD" or "refs/heads/<branch>".
func (c *conversation) ref(name string) (oid, error) {
	if !c.v2 {
		id, ok := c.refs[name]
		if !ok {
			return oid{}, fmt.Errorf("%w: %s", errNoRef, name)
		}
		return id, nil
	}
	pkts := append(c.commandHead("ls-refs"), pktLine("ref-prefix "+name+"\n"), flushPkt)
	if err := c.send(pkts...); err != nil {
		return oid{}, err
	}
	// A ref-prefix is a prefix: refs/heads/main also brings
	// refs/heads/main-old. Only the name itself counts.
	var found *oid
	for n := 0; ; n++ {
		line, done, err := c.lineOrFlush("the refs")
		if err != nil {
			return oid{}, err
		}
		if done {
			break
		}
		if n >= maxRefs {
			return oid{}, fmt.Errorf("gitsshsource: the server lists more than %d refs", maxRefs)
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return oid{}, fmt.Errorf("gitsshsource: a ref line %q", printable([]byte(line)))
		}
		if fields[1] != name {
			continue
		}
		id, err := parseOID(fields[0])
		if err != nil {
			return oid{}, err
		}
		found = &id
	}
	if found == nil {
		return oid{}, fmt.Errorf("%w: %s", errNoRef, name)
	}
	return *found, nil
}

// fetch asks for the commit want and its tree, and nothing older, and
// returns the pack the server sends.
func (c *conversation) fetch(want oid) ([]byte, error) {
	if c.v2 {
		return c.fetchV2(want)
	}
	return c.fetchV0(want)
}

func (c *conversation) fetchV2(want oid) ([]byte, error) {
	if _, ok := c.capability("fetch"); !ok {
		return nil, errors.New("gitsshsource: the server does not offer fetch")
	}
	// No thin-pack, so that every delta's base is in the pack; no
	// include-tag, since only the commit is read.
	pkts := append(c.commandHead("fetch"), pktLine("no-progress\n"), pktLine("ofs-delta\n"))
	if c.hasFeature("fetch", "shallow") {
		pkts = append(pkts, pktLine("deepen 1\n"))
	}
	pkts = append(pkts, pktLine("want "+want.String()+"\n"), pktLine("done\n"), flushPkt)
	if err := c.send(pkts...); err != nil {
		return nil, err
	}
	// The answer is sections, each a header line and its lines, separated
	// by delimiter packets. With "done" sent there are no
	// acknowledgments; with "deepen" there is shallow-info first. The
	// packfile section is last.
	for {
		header, err := c.pkt.line("a section of the fetch's answer")
		if err != nil {
			return nil, err
		}
		if header == "packfile" {
			return readPack(&sideband{pkt: c.pkt})
		}
		switch header {
		case "acknowledgments", "shallow-info", "wanted-refs", "packfile-uris":
		default:
			return nil, fmt.Errorf("gitsshsource: a section %q in the fetch's answer", printable([]byte(header)))
		}
		for {
			kind, data, err := c.pkt.next()
			if err != nil {
				return nil, fmt.Errorf("gitsshsource: the %s section: %w", header, unexpected(err))
			}
			if kind == pktDelim {
				break
			}
			if kind != pktData {
				return nil, fmt.Errorf("gitsshsource: the fetch's answer ends with no pack (after a %s packet)", kindName(kind))
			}
			if msg, ok := bytes.CutPrefix(data, []byte("ERR ")); ok {
				return nil, &serverError{msg: printable(msg)}
			}
		}
	}
}

func (c *conversation) fetchV0(want oid) ([]byte, error) {
	var caps []string
	band := ""
	for _, cp := range []string{"side-band-64k", "side-band"} {
		if _, ok := c.capability(cp); ok {
			band = cp
			caps = append(caps, cp)
			break
		}
	}
	_, shallow := c.capability("shallow")
	for _, cp := range []string{"ofs-delta", "shallow", "no-progress"} {
		if _, ok := c.capability(cp); ok {
			caps = append(caps, cp)
		}
	}
	pkts := []string{pktLine("want " + want.String() + " " + strings.Join(caps, " ") + "\n")}
	if shallow {
		pkts = append(pkts, pktLine("deepen 1\n"))
	}
	if err := c.send(append(pkts, flushPkt)...); err != nil {
		return nil, err
	}
	if shallow {
		// The server answers a deepen with the shallow and unshallow
		// lines, and a flush.
		for {
			line, done, err := c.lineOrFlush("the shallow update")
			if err != nil {
				return nil, err
			}
			if done {
				break
			}
			if !strings.HasPrefix(line, "shallow ") && !strings.HasPrefix(line, "unshallow ") {
				return nil, fmt.Errorf("gitsshsource: a line %q in the shallow update", printable([]byte(line)))
			}
		}
	}
	if err := c.send(pktLine("done\n")); err != nil {
		return nil, err
	}
	// With no haves, the server says NAK and sends the pack.
	line, err := c.pkt.line("the server's NAK")
	if err != nil {
		return nil, err
	}
	if line != "NAK" && !strings.HasPrefix(line, "ACK ") {
		return nil, fmt.Errorf("gitsshsource: %q where NAK was expected", printable([]byte(line)))
	}
	if band != "" {
		return readPack(&sideband{pkt: c.pkt})
	}
	return readPack(c.pkt.r)
}

// end tells the server that the client asks for nothing more. Version 0
// expects a flush when the client wants nothing; version 2 needs nothing,
// and the server stops when the client closes its input.
func (c *conversation) end() error {
	if c.v2 {
		return nil
	}
	return c.send(flushPkt)
}

// readPack reads a pack to the end of r. The bound on what the server may
// send is the reader's.
func readPack(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("gitsshsource: reading the pack: %w", err)
	}
	return b, nil
}
