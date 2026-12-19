package gitsshsource

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The files in testdata are made by testdata/make.sh with real Git.

func testdata(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func commitOf(t testing.TB, n string) oid {
	t.Helper()
	id, err := parseOID(strings.TrimSpace(string(testdata(t, "commit"+n+".txt"))))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// testLimits are the production bounds.
var testLimits = packLimits

func TestPacksFromGit(t *testing.T) {
	for _, tc := range []struct {
		name     string
		ofs, ref bool
	}{
		{"history-ofs.pack", true, false},
		{"history-ref.pack", false, true},
		{"history-nodelta.pack", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := parsePack(testdata(t, tc.name), testLimits)
			if err != nil {
				t.Fatal(err)
			}
			if (p.ofsDeltas > 0) != tc.ofs || (p.refDeltas > 0) != tc.ref {
				t.Errorf("%d offset deltas and %d reference deltas", p.ofsDeltas, p.refDeltas)
			}
			for _, n := range []string{"1", "2", "3"} {
				got, err := p.file(commitOf(t, n), []string{"bundle.json"})
				if err != nil {
					t.Fatalf("commit %s: %v", n, err)
				}
				if !bytes.Equal(got, testdata(t, "bundle"+n+".json")) {
					t.Errorf("commit %s: bundle.json is not bundle%s.json", n, n)
				}
			}
			head := commitOf(t, "3")
			got, err := p.file(head, []string{"sub", "dir", "copy.json"})
			if err != nil || !bytes.Equal(got, testdata(t, "copy.json")) {
				t.Errorf("sub/dir/copy.json: %v", err)
			}
			if _, err := p.file(commitOf(t, "1"), []string{"sub", "dir", "copy.json"}); err == nil {
				t.Error("found sub/dir/copy.json in the first commit")
			}
			for _, path := range []string{"missing.json", "sub", "README/x", "sub/dir"} {
				if _, err := p.file(head, strings.Split(path, "/")); err == nil {
					t.Errorf("read %s as a file", path)
				}
			}
			var missing oid
			if _, err := p.file(missing, []string{"bundle.json"}); err == nil {
				t.Error("read a commit the pack does not hold")
			}
			// The tree is not a commit.
			if _, err := p.file(hashObject(objTree, p.byID[head].data[5:45]), []string{"bundle.json"}); err == nil {
				t.Error("read a commit that is not one")
			}
		})
	}
}

// withChecksum puts a pack's checksum right after a change to it.
func withChecksum(b []byte) []byte {
	body := b[:len(b)-sha1.Size]
	sum := sha1.Sum(body)
	return append(append([]byte(nil), body...), sum[:]...)
}

func TestPackRefused(t *testing.T) {
	good := testdata(t, "history-ofs.pack")
	mutate := func(f func(b []byte) []byte) []byte {
		return f(append([]byte(nil), good...))
	}
	small := func(f func(*limits)) limits {
		l := testLimits
		f(&l)
		return l
	}
	for _, tc := range []struct {
		name string
		pack []byte
		lim  limits
	}{
		{"empty", nil, testLimits},
		{"short", good[:20], testLimits},
		{"not PACK", mutate(func(b []byte) []byte { b[0] = 'X'; return withChecksum(b) }), testLimits},
		{"version 4", mutate(func(b []byte) []byte { b[7] = 4; return withChecksum(b) }), testLimits},
		{"a bad checksum", mutate(func(b []byte) []byte { b[len(b)-1] ^= 1; return b }), testLimits},
		{"a changed byte", mutate(func(b []byte) []byte { b[100] ^= 0x40; return b }), testLimits},
		{"a changed byte with its checksum", mutate(func(b []byte) []byte { b[600] ^= 0x40; return withChecksum(b) }), testLimits},
		{"one object more than it has", mutate(func(b []byte) []byte { b[11]++; return withChecksum(b) }), testLimits},
		{"one object fewer than it has", mutate(func(b []byte) []byte { b[11]--; return withChecksum(b) }), testLimits},
		{"too many objects", good, small(func(l *limits) { l.objects = 5 })},
		{"an object too large", good, small(func(l *limits) { l.object = 1000 })},
		{"too much inflated", good, small(func(l *limits) { l.inflated = 30000 })},
		{"no deltas allowed", good, small(func(l *limits) { l.depth = 0 })},
		{"cut", withChecksum(good[:len(good)-100]), testLimits},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parsePack(tc.pack, tc.lim)
			if err == nil {
				t.Fatal("parsed")
			}
			t.Log(err)
		})
	}
	if _, err := parsePack(good, small(func(l *limits) { l.depth = 1 })); err != nil {
		t.Errorf("the pack's chains are 1 delta long: %v", err)
	}
}

// packObject is an object of a pack made by a test.
type packObject struct {
	typ  int
	data []byte
	// The base of a delta: an index into the objects before it for an
	// offset delta, a name for a reference delta.
	base int
	ref  oid
	size int // the header's size, when it is not len(data)
	// shift is added to an offset delta's distance to its base.
	shift int
}

// makePack builds a pack from objects.
func makePack(t testing.TB, objs []packObject) []byte {
	t.Helper()
	var b bytes.Buffer
	b.WriteString("PACK")
	binary.Write(&b, binary.BigEndian, uint32(2))
	binary.Write(&b, binary.BigEndian, uint32(len(objs)))
	offs := make([]int, len(objs))
	for i, o := range objs {
		offs[i] = b.Len()
		size := len(o.data)
		if o.size != 0 {
			size = o.size
		}
		c := byte(o.typ<<4) | byte(size&0x0f)
		size >>= 4
		for size > 0 {
			b.WriteByte(c | 0x80)
			c = byte(size & 0x7f)
			size >>= 7
		}
		b.WriteByte(c)
		switch o.typ {
		case objOfsDelta:
			rel := offs[i] - offs[o.base] + o.shift
			var enc []byte
			enc = append(enc, byte(rel&0x7f))
			for rel >>= 7; rel > 0; rel >>= 7 {
				rel--
				enc = append([]byte{byte(0x80 | rel&0x7f)}, enc...)
			}
			b.Write(enc)
		case objRefDelta:
			b.Write(o.ref[:])
		}
		z := zlib.NewWriter(&b)
		z.Write(o.data)
		z.Close()
	}
	sum := sha1.Sum(b.Bytes())
	b.Write(sum[:])
	return b.Bytes()
}

// delta builds a delta: the sizes, then the instructions as they are.
func delta(src, dst int, ops ...byte) []byte {
	var b []byte
	for _, n := range []int{src, dst} {
		for n >= 0x80 {
			b = append(b, byte(n&0x7f|0x80))
			n >>= 7
		}
		b = append(b, byte(n))
	}
	return append(b, ops...)
}

func TestDeltas(t *testing.T) {
	base := []byte("hello, world\n")
	baseID := hashObject(objBlob, base)
	// Copy "hello, ", insert "there", copy ", world\n".
	d1 := delta(len(base), 20, 0x90, 7, 5, 't', 'h', 'e', 'r', 'e', 0x91, 5, 8)
	want1 := []byte("hello, there, world\n")
	d2 := delta(len(want1), 3, 3, 'a', 'b', 'c')

	t.Run("a chain of offset deltas", func(t *testing.T) {
		p, err := parsePack(makePack(t, []packObject{
			{typ: objBlob, data: base},
			{typ: objOfsDelta, base: 0, data: d1},
			{typ: objOfsDelta, base: 1, data: d2},
		}), testLimits)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.byID[hashObject(objBlob, want1)]; got == nil || got.depth != 1 {
			t.Errorf("the first delta: %+v", got)
		}
		if got := p.byID[hashObject(objBlob, []byte("abc"))]; got == nil || got.depth != 2 {
			t.Errorf("the second delta: %+v", got)
		}
		lim := testLimits
		lim.depth = 1
		if _, err := parsePack(makePack(t, []packObject{
			{typ: objBlob, data: base},
			{typ: objOfsDelta, base: 0, data: d1},
			{typ: objOfsDelta, base: 1, data: d2},
		}), lim); err == nil {
			t.Error("a chain of 2 with a bound of 1")
		}
	})

	t.Run("a reference delta before its base", func(t *testing.T) {
		p, err := parsePack(makePack(t, []packObject{
			{typ: objRefDelta, ref: hashObject(objBlob, want1), data: d2},
			{typ: objRefDelta, ref: baseID, data: d1},
			{typ: objBlob, data: base},
		}), testLimits)
		if err != nil {
			t.Fatal(err)
		}
		if p.byID[hashObject(objBlob, []byte("abc"))] == nil {
			t.Error("not resolved")
		}
	})

	for name, objs := range map[string][]packObject{
		"a missing base": {{typ: objRefDelta, ref: baseID, data: d1}},
		"bases that are only deltas": {
			{typ: objRefDelta, ref: hashObject(objBlob, want1), data: d1},
			{typ: objRefDelta, ref: hashObject(objBlob, base), data: d1},
		},
		"a wrong base size":    {{typ: objBlob, data: base}, {typ: objOfsDelta, data: delta(5, 20, 0x90, 7)}},
		"a copy past the base": {{typ: objBlob, data: base}, {typ: objOfsDelta, data: delta(len(base), 20, 0x91, 10, 20)}},
		"a copy past the end":  {{typ: objBlob, data: base}, {typ: objOfsDelta, data: delta(len(base), 3, 0x90, 7)}},
		"an insert past the end": {
			{typ: objBlob, data: base}, {typ: objOfsDelta, data: delta(len(base), 1, 2, 'a', 'b')},
		},
		"an insert cut short":          {{typ: objBlob, data: base}, {typ: objOfsDelta, data: delta(len(base), 3, 3, 'a')}},
		"a copy cut short":             {{typ: objBlob, data: base}, {typ: objOfsDelta, data: delta(len(base), 3, 0x91, 1)}},
		"instruction 0":                {{typ: objBlob, data: base}, {typ: objOfsDelta, data: delta(len(base), 3, 0)}},
		"too short a result":           {{typ: objBlob, data: base}, {typ: objOfsDelta, data: delta(len(base), 4, 3, 'a', 'b', 'c')}},
		"a result too large":           {{typ: objBlob, data: base}, {typ: objOfsDelta, data: delta(len(base), 1<<30, 3, 'a', 'b', 'c')}},
		"a delta with no sizes":        {{typ: objBlob, data: base}, {typ: objOfsDelta, data: []byte{0x80}}},
		"a base inside an object":      {{typ: objBlob, data: base}, {typ: objOfsDelta, data: d1, shift: -1}},
		"a base before the pack":       {{typ: objBlob, data: base}, {typ: objOfsDelta, data: d1, shift: 1}},
		"a base far before":            {{typ: objBlob, data: base}, {typ: objOfsDelta, data: d1, shift: 1 << 40}},
		"object type 5":                {{typ: 5, data: base}},
		"a size larger than the data":  {{typ: objBlob, data: base, size: len(base) + 1}},
		"a size smaller than the data": {{typ: objBlob, data: base, size: len(base) - 1}},
	} {
		t.Run(name, func(t *testing.T) {
			b := makePack(t, objs)
			_, err := parsePack(b, testLimits)
			if err == nil {
				t.Fatal("parsed")
			}
			t.Log(err)
		})
	}
}

func TestTrees(t *testing.T) {
	blob := []byte("{}")
	blobID := hashObject(objBlob, blob)
	entry := func(mode, name string, id oid) []byte {
		return append([]byte(mode+" "+name+"\x00"), id[:]...)
	}
	for _, tc := range []struct {
		name string
		tree []byte
		ok   bool
	}{
		{"a file", entry("100644", "bundle.json", blobID), true},
		{"an executable file", entry("100755", "bundle.json", blobID), true},
		{"a symbolic link", entry("120000", "bundle.json", blobID), false},
		{"a submodule", entry("160000", "bundle.json", blobID), false},
		{"a directory", entry("40000", "bundle.json", blobID), false},
		{"cut short", entry("100644", "bundle.json", blobID)[:20], false},
		{"no mode", []byte(" bundle.json\x00" + string(blobID[:])), false},
		{"another name", entry("100644", "bundle.jso", blobID), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			treeID := hashObject(objTree, tc.tree)
			commit := []byte("tree " + treeID.String() + "\nauthor x\n\nmessage\n")
			p, err := parsePack(makePack(t, []packObject{
				{typ: objCommit, data: commit},
				{typ: objTree, data: tc.tree},
				{typ: objBlob, data: blob},
			}), testLimits)
			if err != nil {
				t.Fatal(err)
			}
			got, err := p.file(hashObject(objCommit, commit), []string{"bundle.json"})
			if tc.ok != (err == nil) || (tc.ok && !bytes.Equal(got, blob)) {
				t.Errorf("got %q, %v", got, err)
			}
		})
	}
	for _, commit := range []string{"", "tree\n", "tree 123\n", "parent " + blobID.String() + "\n"} {
		p, err := parsePack(makePack(t, []packObject{{typ: objCommit, data: []byte(commit)}}), testLimits)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.file(hashObject(objCommit, []byte(commit)), []string{"bundle.json"}); err == nil {
			t.Errorf("read a file from the commit %q", commit)
		}
	}
}

func FuzzPack(f *testing.F) {
	for _, name := range []string{"history-ofs.pack", "history-ref.pack", "history-nodelta.pack"} {
		f.Add(testdata(f, name))
	}
	lim := limits{objects: 64, object: 1 << 16, inflated: 1 << 18, depth: 8}
	f.Fuzz(func(t *testing.T, b []byte) {
		// The checksum is the fuzzer's to get right only by chance, so
		// it is put right half of the time, to reach what is after it.
		if len(b) > 0 && b[0]&1 == 1 && len(b) >= 12+sha1.Size {
			b = withChecksum(b)
		}
		p, err := parsePack(b, lim)
		if err != nil {
			return
		}
		for id, o := range p.byID {
			if hashObject(o.typ, o.data) != id || o.delta {
				t.Fatalf("object %s is not what its name says", id)
			}
			if o.typ == objCommit {
				p.file(id, []string{"bundle.json"})
				p.file(id, []string{"a", "b"})
			}
		}
	})
}
