package gitsshsource

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"

	"bunkhouse.io/internal/agent/source"
)

// A pack is gitformat-pack(5): "PACK", a version, an object count, the
// objects, and the SHA-1 of everything before it. Each object is a header
// that gives its type and size, then its data compressed with zlib. An
// OFS_DELTA object is a delta against the object a given number of bytes
// before it; a REF_DELTA object a delta against the object of a given name.
// This package asks for no thin pack, so every base is in the same pack.
//
// The whole pack is in memory when it is parsed: it is read from the
// server with a bound, and its checksum is over all of it.

// oid is a SHA-1 object name. GitHub's repositories use SHA-1.
type oid [sha1.Size]byte

func (o oid) String() string { return hex.EncodeToString(o[:]) }

// parseOID reads a name in hexadecimal.
func parseOID(s string) (oid, error) {
	var o oid
	if len(s) != 2*len(o) {
		return o, fmt.Errorf("gitsshsource: %q is not an object name", printable([]byte(s)))
	}
	if _, err := hex.Decode(o[:], []byte(s)); err != nil {
		return o, fmt.Errorf("gitsshsource: %q is not an object name", printable([]byte(s)))
	}
	return o, nil
}

// The object types of a pack.
const (
	objCommit   = 1
	objTree     = 2
	objBlob     = 3
	objTag      = 4
	objOfsDelta = 6
	objRefDelta = 7
)

var typeNames = map[int]string{objCommit: "commit", objTree: "tree", objBlob: "blob", objTag: "tag"}

// packLimits are the bounds on a pack from the server. A pack of one commit
// of the bundle repository holds the bundle, at most source.MaxBundle
// bytes, and a few small objects beside it.
var packLimits = limits{
	objects:  10000,
	object:   source.MaxBundle,
	inflated: source.MaxBundle + 16<<20,
	// git's own packs chain at most 50 deltas by default; a pack of one
	// commit cannot chain more deltas than it has objects.
	depth: 500,
}

// limits bound what parsing a pack may cost.
type limits struct {
	// objects is the most objects a pack may hold.
	objects int
	// object is the largest an object may be, whole or as a delta.
	object int64
	// inflated is the most bytes all objects may take once inflated,
	// deltas and the objects made from them both counted.
	inflated int64
	// depth is the longest chain of deltas.
	depth int
}

// object is one object of a pack.
type object struct {
	typ  int
	data []byte

	// A delta until it is resolved: its base, by offset or by name, and
	// how many deltas its chain holds.
	delta   bool
	baseOff int64
	baseID  oid
	depth   int

	id oid
}

// pack is a parsed pack: every object, resolved, by name.
type pack struct {
	byID map[oid]*object

	// ofsDeltas and refDeltas count the deltas of each kind it held.
	ofsDeltas, refDeltas int
}

// parsePack parses and checks a whole pack, and resolves its deltas.
func parsePack(b []byte, lim limits) (*pack, error) {
	if len(b) < 12+sha1.Size {
		return nil, errors.New("gitsshsource: the pack is shorter than a pack can be")
	}
	if string(b[:4]) != "PACK" {
		return nil, errors.New("gitsshsource: the pack does not start with PACK")
	}
	if v := binary.BigEndian.Uint32(b[4:8]); v != 2 && v != 3 {
		return nil, fmt.Errorf("gitsshsource: pack version %d", v)
	}
	count := binary.BigEndian.Uint32(b[8:12])
	if uint64(count) > uint64(lim.objects) {
		return nil, fmt.Errorf("gitsshsource: the pack holds %d objects, over %d", count, lim.objects)
	}
	body, sum := b[:len(b)-sha1.Size], b[len(b)-sha1.Size:]
	if h := sha1.Sum(body); !bytes.Equal(h[:], sum) {
		return nil, errors.New("gitsshsource: the pack's checksum does not match")
	}

	objs := make([]*object, 0, count)
	byOff := make(map[int64]*object, count)
	r := bytes.NewReader(body[12:])
	budget := lim.inflated
	var z io.ReadCloser
	for range count {
		off := int64(len(body) - r.Len())
		o, err := readObject(r, off, lim, &budget, &z)
		if err != nil {
			return nil, fmt.Errorf("%w (object at %d)", err, off)
		}
		objs = append(objs, o)
		byOff[off] = o
	}
	if r.Len() != 0 {
		return nil, fmt.Errorf("gitsshsource: %d bytes after the pack's last object", r.Len())
	}

	p := &pack{byID: make(map[oid]*object, count)}
	for _, o := range objs {
		switch o.typ {
		case objOfsDelta:
			p.ofsDeltas++
		case objRefDelta:
			p.refDeltas++
		default:
			o.id = hashObject(o.typ, o.data)
			p.byID[o.id] = o
		}
	}
	// Resolve deltas whose base is resolved, until none is left. An
	// offset delta's base comes before it, so one pass in pack order
	// resolves all of those; a reference delta whose base is a delta
	// later in the pack takes another pass. A pass that resolves nothing
	// means a base that is missing or a loop.
	pending := p.ofsDeltas + p.refDeltas
	for pending > 0 {
		progress := false
		for _, o := range objs {
			if !o.delta {
				continue
			}
			var base *object
			if o.typ == objOfsDelta {
				base = byOff[o.baseOff]
				if base == nil {
					return nil, fmt.Errorf("gitsshsource: a delta's base at %d is not an object", o.baseOff)
				}
			} else {
				base = p.byID[o.baseID]
			}
			if base == nil || base.delta {
				continue
			}
			if base.depth+1 > lim.depth {
				return nil, fmt.Errorf("gitsshsource: a chain of deltas longer than %d", lim.depth)
			}
			data, err := applyDelta(base.data, o.data, lim.object, &budget)
			if err != nil {
				return nil, err
			}
			o.typ, o.data, o.delta, o.depth = base.typ, data, false, base.depth+1
			o.id = hashObject(o.typ, o.data)
			p.byID[o.id] = o
			pending--
			progress = true
		}
		if !progress {
			return nil, errors.New("gitsshsource: a delta whose base is not in the pack")
		}
	}
	return p, nil
}

// readObject reads the object at off. budget is what is left of
// lim.inflated, and z a zlib reader to reuse.
func readObject(r *bytes.Reader, off int64, lim limits, budget *int64, z *io.ReadCloser) (*object, error) {
	c, err := r.ReadByte()
	if err != nil {
		return nil, errors.New("gitsshsource: the pack ends inside an object's header")
	}
	typ := int(c>>4) & 7
	size := uint64(c & 0x0f)
	for shift := uint(4); c&0x80 != 0; shift += 7 {
		if shift > 56 {
			return nil, errors.New("gitsshsource: an object's size is too long")
		}
		if c, err = r.ReadByte(); err != nil {
			return nil, errors.New("gitsshsource: the pack ends inside an object's header")
		}
		size |= uint64(c&0x7f) << shift
	}
	o := &object{typ: typ}
	switch typ {
	case objCommit, objTree, objBlob, objTag:
	case objOfsDelta:
		// gitformat-pack(5): "n bytes with MSB set in all but the last
		// one. The offset is then the number constructed by
		// concatenating the lower 7 bit of each byte, and for n >= 2
		// adding 2^7 + 2^14 + ... + 2^(7*(n-1)) to the result."
		c, err := r.ReadByte()
		if err != nil {
			return nil, errors.New("gitsshsource: the pack ends inside a delta's base offset")
		}
		rel := int64(c & 0x7f)
		for c&0x80 != 0 {
			if rel >= 1<<48 {
				return nil, errors.New("gitsshsource: a delta's base offset is too long")
			}
			if c, err = r.ReadByte(); err != nil {
				return nil, errors.New("gitsshsource: the pack ends inside a delta's base offset")
			}
			rel = (rel+1)<<7 | int64(c&0x7f)
		}
		if rel <= 0 || rel > off-12 {
			return nil, fmt.Errorf("gitsshsource: a delta's base is %d bytes back, outside the pack", rel)
		}
		o.delta, o.baseOff = true, off-rel
	case objRefDelta:
		if _, err := io.ReadFull(r, o.baseID[:]); err != nil {
			return nil, errors.New("gitsshsource: the pack ends inside a delta's base name")
		}
		o.delta = true
	default:
		return nil, fmt.Errorf("gitsshsource: object type %d", typ)
	}
	if size > uint64(lim.object) {
		return nil, fmt.Errorf("gitsshsource: an object of %d bytes, over %d", size, lim.object)
	}
	if int64(size) > *budget {
		return nil, fmt.Errorf("gitsshsource: the pack's objects take more than %d bytes", lim.inflated)
	}
	*budget -= int64(size)

	// bytes.Reader is an io.ByteReader, so zlib reads no further than the
	// end of the object's stream, and the next object starts there.
	if *z == nil {
		if *z, err = zlib.NewReader(r); err != nil {
			return nil, fmt.Errorf("gitsshsource: an object's zlib stream: %w", err)
		}
	} else if err := (*z).(zlib.Resetter).Reset(r, nil); err != nil {
		return nil, fmt.Errorf("gitsshsource: an object's zlib stream: %w", err)
	}
	o.data = make([]byte, size)
	if _, err := io.ReadFull(*z, o.data); err != nil {
		return nil, fmt.Errorf("gitsshsource: an object's data: %w", unexpected(err))
	}
	// Reading past the end checks that the stream ends there, and its
	// Adler-32 checksum.
	var one [1]byte
	if n, err := (*z).Read(one[:]); n != 0 || err != io.EOF {
		if err == nil || err == io.EOF {
			err = errors.New("more data than its header says")
		}
		return nil, fmt.Errorf("gitsshsource: an object's data: %w", err)
	}
	return o, nil
}

// hashObject returns an object's name: the SHA-1 of its type, its size and
// its data.
func hashObject(typ int, data []byte) oid {
	h := sha1.New()
	h.Write([]byte(typeNames[typ] + " " + strconv.Itoa(len(data)) + "\x00"))
	h.Write(data)
	var o oid
	h.Sum(o[:0])
	return o
}

// applyDelta makes the object that delta describes from base
// (gitformat-pack(5), "Deltified representation"). The result is at most
// max bytes, and is taken from budget.
func applyDelta(base, delta []byte, max int64, budget *int64) ([]byte, error) {
	src, delta, err := deltaSize(delta)
	if err != nil {
		return nil, err
	}
	dst, delta, err := deltaSize(delta)
	if err != nil {
		return nil, err
	}
	if src != uint64(len(base)) {
		return nil, fmt.Errorf("gitsshsource: a delta for a base of %d bytes, against one of %d", src, len(base))
	}
	if dst > uint64(max) {
		return nil, fmt.Errorf("gitsshsource: a delta makes an object of %d bytes, over %d", dst, max)
	}
	if int64(dst) > *budget {
		return nil, errors.New("gitsshsource: the pack's objects take more than the bound")
	}
	*budget -= int64(dst)
	out := make([]byte, 0, dst)
	for len(delta) > 0 {
		op := delta[0]
		delta = delta[1:]
		switch {
		case op&0x80 != 0:
			// Copy from the base: bits 0-3 say which of four offset bytes
			// follow, bits 4-6 which of three size bytes. A size of 0 is
			// 0x10000.
			var offset, size uint64
			for i := range 7 {
				if op&(1<<i) == 0 {
					continue
				}
				if len(delta) == 0 {
					return nil, errors.New("gitsshsource: a delta ends inside a copy")
				}
				if i < 4 {
					offset |= uint64(delta[0]) << (8 * i)
				} else {
					size |= uint64(delta[0]) << (8 * (i - 4))
				}
				delta = delta[1:]
			}
			if size == 0 {
				size = 0x10000
			}
			if offset > uint64(len(base)) || size > uint64(len(base))-offset {
				return nil, errors.New("gitsshsource: a delta copies from outside its base")
			}
			if size > dst-uint64(len(out)) {
				return nil, errors.New("gitsshsource: a delta makes more than it says")
			}
			out = append(out, base[offset:offset+size]...)
		case op != 0:
			// Insert the next op bytes.
			n := int(op)
			if n > len(delta) {
				return nil, errors.New("gitsshsource: a delta ends inside an insert")
			}
			if uint64(n) > dst-uint64(len(out)) {
				return nil, errors.New("gitsshsource: a delta makes more than it says")
			}
			out = append(out, delta[:n]...)
			delta = delta[n:]
		default:
			return nil, errors.New("gitsshsource: a delta with the reserved instruction 0")
		}
	}
	if uint64(len(out)) != dst {
		return nil, fmt.Errorf("gitsshsource: a delta makes %d bytes and says %d", len(out), dst)
	}
	return out, nil
}

// deltaSize reads one of the two sizes at the start of a delta: seven bits
// a byte, least significant first.
func deltaSize(b []byte) (uint64, []byte, error) {
	var n uint64
	for i, shift := 0, uint(0); i < len(b); i, shift = i+1, shift+7 {
		if shift > 56 {
			break
		}
		n |= uint64(b[i]&0x7f) << shift
		if b[i]&0x80 == 0 {
			return n, b[i+1:], nil
		}
	}
	return 0, nil, errors.New("gitsshsource: a delta's size is cut short or too long")
}
