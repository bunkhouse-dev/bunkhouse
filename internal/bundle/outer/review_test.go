package outer

import (
	"runtime"
	"strings"
	"testing"

	"bunkhouse.io/internal/signing"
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

// H1: a dotfile's path of many slashes is refused for its number of segments
// without being split, so it costs no memory in proportion to its length, and
// the error does not repeat it.
func TestReviewSigningH1(t *testing.T) {
	path := strings.Repeat("/", 4<<20)
	var err error
	if n := allocated(func() { err = checkDotfilePath(path) }); n > 64<<10 {
		t.Errorf("checking a path of %d slashes allocated %d bytes", len(path), n)
	}
	if err == nil {
		t.Fatal("the path is accepted")
	}
	if len(err.Error()) > 1<<10 {
		t.Errorf("the error is %d bytes: %.200v", len(err.Error()), err)
	}

	// The same path in a payload: what Parse takes is bounded by a small
	// multiple of the payload, not by 16 bytes for each slash.
	obj := fixtureValue(t)
	files := obj[indexOf(t, obj, "dotfiles")].Value.(signing.Object)[0].Value.(signing.Array)
	file := files[0].(signing.Object)
	for i := range file {
		if file[i].Name == "path" {
			file[i].Value = signing.String(path)
		}
	}
	payload, cerr := signing.Canonical(obj)
	if cerr != nil {
		t.Fatal(cerr)
	}
	var perr error
	if n := allocated(func() { _, perr = Parse(payload) }); n > 4*uint64(len(payload)) {
		t.Errorf("parsing a payload of %d bytes allocated %d bytes", len(payload), n)
	}
	if perr == nil {
		t.Fatal("the payload is accepted")
	}
	if !strings.Contains(perr.Error(), "dotfiles.files[0].path") || len(perr.Error()) > 1<<10 {
		t.Errorf("the error is %d bytes: %.200v", len(perr.Error()), perr)
	}
}

func indexOf(t *testing.T, obj signing.Object, name string) int {
	t.Helper()
	for i, m := range obj {
		if m.Name == name {
			return i
		}
	}
	t.Fatalf("no member %s", name)
	return -1
}

// M5: an error of the outer payload quotes a string the payload holds cut
// short, so a long string that breaks a rule does not make a long message.
func TestReviewSigningM5(t *testing.T) {
	long := signing.String(strings.Repeat("x", 4<<20))
	for _, c := range []struct {
		name string
		at   func(signing.Object) signing.Object // the object whose member is set
		key  string
	}{
		{"a username", func(o signing.Object) signing.Object {
			return o[indexOf(t, o, "accounts")].Value.(signing.Array)[0].(signing.Object)
		}, "username"},
		{"an unknown member", func(o signing.Object) signing.Object { return o }, string(long)},
		{"a status", func(o signing.Object) signing.Object {
			return o[indexOf(t, o, "accounts")].Value.(signing.Array)[0].(signing.Object)
		}, "status"},
	} {
		t.Run(c.name, func(t *testing.T) {
			obj := fixtureValue(t)
			o := c.at(obj)
			if i := slicesIndex(o, c.key); i >= 0 {
				o[i].Value = long
			} else {
				obj = append(obj, signing.Member{Name: c.key, Value: signing.Int(0)})
			}
			payload, err := signing.Canonical(obj)
			if err != nil {
				t.Fatal(err)
			}
			var perr error
			if n := allocated(func() { _, perr = Parse(payload) }); n > 4*uint64(len(payload)) {
				t.Errorf("parsing a payload of %d bytes allocated %d bytes", len(payload), n)
			}
			if perr == nil {
				t.Fatal("the payload is accepted")
			}
			if len(perr.Error()) > 1<<10 {
				t.Errorf("the error is %d bytes: %.200v", len(perr.Error()), perr)
			}
		})
	}
}

func slicesIndex(o signing.Object, name string) int {
	for i, m := range o {
		if m.Name == name {
			return i
		}
	}
	return -1
}
