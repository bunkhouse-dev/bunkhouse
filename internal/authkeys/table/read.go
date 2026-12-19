package table

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"strings"
)

// Table is a table that has passed every check. Parse makes one.
type Table struct {
	data    []byte
	a, g, w uint32
	// Where each section starts.
	accounts, uidIndex, groups, gidIndex, lists, pool uint64
	// strs holds the strings of the pool by offset while Parse checks the
	// table.
	strs map[uint32]string
}

// Parse checks the bytes of a table and returns it, or an error if a reader
// must not trust it (C4, "A reader that cannot trust a file serves nothing
// from it").
//
// It makes the checks of "What a reader checks", 2 to 5, in order: the
// caller has made check 1 when it opened the file (rootfile.Read). Then it
// reads every record, with the checks "at each use", and requires what
// "What the writer guarantees" and the sorting rules promise: in the end,
// that Write gives these bytes again from what they hold. A file that a
// writer bug or a damaged disk has made disagree with itself is refused
// whole, rather than answering some lookups and not others.
func Parse(data []byte) (*Table, error) {
	le := binary.LittleEndian
	switch {
	case len(data) > MaxSize:
		return nil, errors.New("table: larger than 64 MiB")
	case len(data) < headerSize:
		return nil, errors.New("table: shorter than its header")
	case !bytes.Equal(data[:8], magic[:]):
		return nil, errors.New("table: not a table")
	case le.Uint32(data[8:]) != Version:
		return nil, errors.New("table: version " + itoa(le.Uint32(data[8:])) + ", and this reader knows only version 1")
	case uint64(le.Uint32(data[12:])) != uint64(len(data)):
		return nil, errors.New("table: its header gives another size")
	}
	t := &Table{data: data, a: le.Uint32(data[20:]), g: le.Uint32(data[24:]), w: le.Uint32(data[28:])}
	// "32 + 40 × A + 20 × G + 4 × W is less than the size, computed so that
	// it cannot wrap around." Each count is below 2^32, so in 64 bits none
	// of this can.
	t.accounts = headerSize
	t.uidIndex = t.accounts + accountSize*uint64(t.a)
	t.groups = t.uidIndex + 4*uint64(t.a)
	t.gidIndex = t.groups + groupSize*uint64(t.g)
	t.lists = t.gidIndex + 4*uint64(t.g)
	t.pool = t.lists + 4*uint64(t.w)
	if t.pool >= uint64(len(data)) {
		return nil, errors.New("table: its counts leave no room for the string pool")
	}
	if data[len(data)-1] != 0 {
		return nil, errors.New("table: the string pool does not end in a zero byte")
	}
	sum := crc32.NewIEEE()
	sum.Write(data[:16])
	sum.Write([]byte{0, 0, 0, 0})
	sum.Write(data[20:])
	if sum.Sum32() != le.Uint32(data[16:]) {
		return nil, errors.New("table: wrong checksum")
	}

	// The records are read only once the lists and the pool are seen to
	// lie as Write lays them out, so that what reading them allocates is in
	// proportion to the file: every list entry belongs to one record, and
	// every distinct string is read once. A file whose records share one
	// long list or reuse a string out of order is refused here.
	if err := t.checkLayout(); err != nil {
		return nil, err
	}
	err := t.checkAll()
	t.strs = nil
	if err != nil {
		return nil, err
	}
	return t, nil
}

// checkLayout requires, without reading any record whole, what "What the
// writer guarantees" says of the lists and the pool: the lists of the
// account records and then the group records follow each other from the
// start of the lists section and fill it, an empty list has both of its
// numbers zero, and the pool holds each distinct string once in the order
// in which the records first use it, and nothing else. A member names a
// string the records use. It keeps each string, so that checkAll reads it
// once.
func (t *Table) checkLayout() error {
	poolSize := uint64(len(t.data)) - t.pool
	t.strs = make(map[uint32]string)
	var next uint64
	use := func(off uint32) error {
		if uint64(off) >= poolSize {
			return errors.New("table: a string offset outside the pool")
		}
		if _, ok := t.strs[off]; ok {
			return nil
		}
		if uint64(off) != next {
			return errors.New("table: the string pool is not laid out as the writer lays it out")
		}
		start := t.pool + uint64(off)
		end := uint64(bytes.IndexByte(t.data[start:], 0))
		t.strs[off] = string(t.data[start : start+end])
		next += end + 1
		return nil
	}
	var entries uint64
	list := func(at, count uint32) error {
		if _, err := t.list(at, count); err != nil {
			return err
		}
		if count == 0 && at != 0 || count != 0 && uint64(at) != entries {
			return errors.New("table: the lists are not laid out as the writer lays them out")
		}
		entries += uint64(count)
		return nil
	}
	for i := range t.a {
		base := t.accounts + accountSize*uint64(i)
		for _, k := range [4]uint64{0, 3, 4, 5} {
			if err := use(t.u32(base + 4*k)); err != nil {
				return err
			}
		}
		if err := list(t.u32(base+28), t.u32(base+32)); err != nil {
			return err
		}
	}
	for i := range t.g {
		base := t.groups + groupSize*uint64(i)
		if err := use(t.u32(base)); err != nil {
			return err
		}
		if err := list(t.u32(base+8), t.u32(base+12)); err != nil {
			return err
		}
	}
	if entries != uint64(t.w) {
		return errors.New("table: the lists do not fill the lists section")
	}
	// With no strings, the pool is one zero byte.
	if next != poolSize && (next != 0 || poolSize != 1) {
		return errors.New("table: the string pool is not laid out as the writer lays it out: it ends in bytes no record uses")
	}
	for i := range t.g {
		base := t.groups + groupSize*uint64(i)
		at, count := uint64(t.u32(base+8)), uint64(t.u32(base+12))
		for k := range count {
			off := t.u32(t.lists + 4*(at+k))
			if uint64(off) >= poolSize {
				return errors.New("table: a string offset outside the pool")
			}
			if _, ok := t.strs[off]; !ok {
				return errors.New("table: a member names a string that no record uses")
			}
		}
	}
	return nil
}

// checkAll reads every record and index entry, and requires the file to be
// exactly what Write makes of its content.
func (t *Table) checkAll() error {
	accounts, err := t.Accounts()
	if err != nil {
		return err
	}
	groups, err := t.Groups()
	if err != nil {
		return err
	}
	// "Sorted means strictly increasing", for the two indexes. validate,
	// below, does it for the names. Every entry is read, the first too, so
	// that each is seen to be below A or G.
	var prevUID, prevGID uint32
	for k := range t.a {
		i, err := t.accountAt(t.uidIndex, k)
		if err != nil {
			return err
		}
		uid := accounts[i].UID
		if k > 0 && prevUID >= uid {
			return errors.New("table: the UID index is not in increasing order of UID")
		}
		prevUID = uid
	}
	for k := range t.g {
		i, err := t.groupAt(k)
		if err != nil {
			return err
		}
		gid := groups[i].GID
		if k > 0 && prevGID >= gid {
			return errors.New("table: the GID index is not in increasing order of GID")
		}
		prevGID = gid
	}
	lists, err := validate(accounts, groups)
	if err != nil {
		return err
	}
	again, err := encode(accounts, groups, lists)
	if err != nil {
		return err
	}
	if !bytes.Equal(again, t.data) {
		return errors.New("table: not laid out as the writer lays out the same content")
	}
	return nil
}

func (t *Table) u32(off uint64) uint32 {
	return binary.LittleEndian.Uint32(t.data[off:])
}

// str returns the string at an offset into the pool. C4, "At each use": "a
// string's offset is inside the pool". The pool ends in a zero byte, so the
// string ends inside it.
func (t *Table) str(off uint32) (string, error) {
	if s, ok := t.strs[off]; ok {
		return s, nil
	}
	start := t.pool + uint64(off)
	if start >= uint64(len(t.data)) {
		return "", errors.New("table: a string offset outside the pool")
	}
	end := bytes.IndexByte(t.data[start:], 0)
	return string(t.data[start : start+uint64(end)]), nil
}

// list returns where a list starts in the file. C4, "At each use": "a list
// lies wholly inside the lists section".
func (t *Table) list(at, count uint32) (uint64, error) {
	if uint64(at)+uint64(count) > uint64(t.w) {
		return 0, errors.New("table: a list runs past the lists section")
	}
	return t.lists + 4*uint64(at), nil
}

// accountAt returns the record number held at position k of an index of
// account records. C4, "At each use": "a record number in an index is below
// A".
func (t *Table) accountAt(index uint64, k uint32) (uint32, error) {
	n := t.u32(index + 4*uint64(k))
	if n >= t.a {
		return 0, errors.New("table: the UID index names a record that is not there")
	}
	return n, nil
}

// groupAt returns the record number held at position k of the GID index.
func (t *Table) groupAt(k uint32) (uint32, error) {
	n := t.u32(t.gidIndex + 4*uint64(k))
	if n >= t.g {
		return 0, errors.New("table: the GID index names a record that is not there")
	}
	return n, nil
}

// account reads account record i, which is below A.
func (t *Table) account(i uint32) (Account, error) {
	var f [9]uint32
	base := t.accounts + accountSize*uint64(i)
	for k := range f {
		f[k] = t.u32(base + 4*uint64(k))
	}
	var a Account
	var err error
	if a.Name, err = t.str(f[0]); err != nil {
		return Account{}, err
	}
	a.UID, a.GID = f[1], f[2]
	if a.Gecos, err = t.str(f[3]); err != nil {
		return Account{}, err
	}
	if a.Home, err = t.str(f[4]); err != nil {
		return Account{}, err
	}
	if a.Shell, err = t.str(f[5]); err != nil {
		return Account{}, err
	}
	switch f[6] {
	case loginYes:
		a.Login = true
	case loginNo:
	default:
		return Account{}, errors.New("table: account " + quote(a.Name) + " has login " + itoa(f[6]) + ", neither 1 nor 2")
	}
	at, err := t.list(f[7], f[8])
	if err != nil {
		return Account{}, err
	}
	if f[8] > 0 {
		a.Groups = make([]uint32, f[8])
		for k := range a.Groups {
			a.Groups[k] = t.u32(at + 4*uint64(k))
		}
	}
	return a, nil
}

// group reads group record i, which is below G.
func (t *Table) group(i uint32) (Group, error) {
	base := t.groups + groupSize*uint64(i)
	var g Group
	var err error
	if g.Name, err = t.str(t.u32(base)); err != nil {
		return Group{}, err
	}
	g.GID = t.u32(base + 4)
	count := t.u32(base + 12)
	at, err := t.list(t.u32(base+8), count)
	if err != nil {
		return Group{}, err
	}
	if count > 0 {
		g.Members = make([]string, count)
		for k := range g.Members {
			if g.Members[k], err = t.str(t.u32(at + 4*uint64(k))); err != nil {
				return Group{}, err
			}
		}
	}
	return g, nil
}

// accountName and groupName read only the name of a record, for the
// binary searches.
func (t *Table) accountName(i uint32) (string, error) {
	return t.str(t.u32(t.accounts + accountSize*uint64(i)))
}

func (t *Table) groupName(i uint32) (string, error) {
	return t.str(t.u32(t.groups + groupSize*uint64(i)))
}

// search finds, among n entries in increasing order, the one for which cmp
// returns 0. cmp returns <0 when the entry sorts before the one sought.
func search(n uint32, cmp func(k uint32) (int, error)) (uint32, bool, error) {
	lo, hi := uint32(0), n
	for lo < hi {
		mid := lo + (hi-lo)/2
		c, err := cmp(mid)
		if err != nil {
			return 0, false, err
		}
		switch {
		case c == 0:
			return mid, true, nil
		case c < 0:
			lo = mid + 1
		default:
			hi = mid
		}
	}
	return 0, false, nil
}

// AccountByName returns the account record with this name.
func (t *Table) AccountByName(name string) (Account, bool, error) {
	i, ok, err := search(t.a, func(k uint32) (int, error) {
		n, err := t.accountName(k)
		return strings.Compare(n, name), err
	})
	if !ok || err != nil {
		return Account{}, false, err
	}
	a, err := t.account(i)
	return a, err == nil, err
}

// AccountByUID returns the account record with this UID.
func (t *Table) AccountByUID(uid uint32) (Account, bool, error) {
	var found uint32
	_, ok, err := search(t.a, func(k uint32) (int, error) {
		i, err := t.accountAt(t.uidIndex, k)
		if err != nil {
			return 0, err
		}
		found = i
		return cmp.Compare(t.u32(t.accounts+accountSize*uint64(i)+4), uid), nil
	})
	if !ok || err != nil {
		return Account{}, false, err
	}
	a, err := t.account(found)
	return a, err == nil, err
}

// GroupByName returns the group record with this name, with its members.
func (t *Table) GroupByName(name string) (Group, bool, error) {
	i, ok, err := search(t.g, func(k uint32) (int, error) {
		n, err := t.groupName(k)
		return strings.Compare(n, name), err
	})
	if !ok || err != nil {
		return Group{}, false, err
	}
	g, err := t.group(i)
	return g, err == nil, err
}

// GroupByGID returns the group record with this GID, with its members.
func (t *Table) GroupByGID(gid uint32) (Group, bool, error) {
	var found uint32
	_, ok, err := search(t.g, func(k uint32) (int, error) {
		i, err := t.groupAt(k)
		if err != nil {
			return 0, err
		}
		found = i
		return cmp.Compare(t.u32(t.groups+groupSize*uint64(i)+4), gid), nil
	})
	if !ok || err != nil {
		return Group{}, false, err
	}
	g, err := t.group(found)
	return g, err == nil, err
}

// GroupsOf returns the GIDs of the groups that list the account, in
// increasing order: the account's list.
func (t *Table) GroupsOf(name string) ([]uint32, bool, error) {
	a, ok, err := t.AccountByName(name)
	return a.Groups, ok, err
}

// Accounts returns every account record, in order of name.
func (t *Table) Accounts() ([]Account, error) {
	out := make([]Account, t.a)
	for i := range out {
		a, err := t.account(uint32(i))
		if err != nil {
			return nil, err
		}
		out[i] = a
	}
	return out, nil
}

// Groups returns every group record with its members, in order of name.
func (t *Table) Groups() ([]Group, error) {
	out := make([]Group, t.g)
	for i := range out {
		g, err := t.group(uint32(i))
		if err != nil {
			return nil, err
		}
		out[i] = g
	}
	return out, nil
}
