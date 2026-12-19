package load

import (
	"errors"
	"slices"
	"strings"
	"time"

	"bunkhouse.io/internal/policy/yamlprofile"
)

// yamlFile reads one YAML policy file into typed values. Every problem is a
// finding at its line and column; reading goes on past a problem where it
// can, so one run reports as much as it can find.
type yamlFile struct {
	r    *Report
	path string
	// failed is set by the first blocking finding in this file.
	failed bool
}

func (f *yamlFile) at(line, column int) Pos { return Pos{File: f.path, Line: line, Column: column} }

func (f *yamlFile) node(n *yamlprofile.Node) Pos { return f.at(n.Line, n.Column) }

func (f *yamlFile) entry(e yamlprofile.Entry) Pos { return f.at(e.Line, e.Column) }

// block records a blocking finding in this file.
func (f *yamlFile) block(check int, at Pos, format string, args ...any) {
	f.failed = true
	f.r.Block(check, at, format, args...)
}

// fail records an error from yamlprofile as a blocking finding of check 1,
// "Every file parses under the rules above".
func (f *yamlFile) fail(err error) {
	var e *yamlprofile.Error
	if errors.As(err, &e) {
		f.block(1, f.at(e.Line, e.Column), "%s", e.Detail)
		return
	}
	f.block(1, Pos{File: f.path}, "%s", Quote(err.Error()))
}

// parse reads the file under the YAML profile and checks that schema: 1 is
// its first key, as every YAML file that people own must have. The files
// that tools own have it as their literal first line, which their fixed form
// checks.
func (f *yamlFile) parse(data []byte) *yamlprofile.Node {
	root, err := yamlprofile.Parse(data)
	if err != nil {
		f.fail(err)
		return nil
	}
	if err := yamlprofile.Schema(root); err != nil {
		f.fail(err)
		return nil
	}
	return root
}

// fields checks that n is a mapping with every key in required and no key
// outside required and optional, and returns its entries by key. what names
// the mapping in a message. A missing key is reported at where, the place of
// the mapping's own key.
func (f *yamlFile) fields(n *yamlprofile.Node, where Pos, what string, required, optional []string) (map[string]yamlprofile.Entry, bool) {
	if n.Kind != yamlprofile.Mapping {
		f.block(1, f.node(n), "%s is a %s: it is a mapping", what, kindName(n))
		return nil, false
	}
	byKey := make(map[string]yamlprofile.Entry, len(n.Entries))
	for _, e := range n.Entries {
		if !slices.Contains(required, e.Key) && !slices.Contains(optional, e.Key) {
			f.block(1, f.entry(e), "%s has the key %s, which C1 does not give it: the keys are %s", what, Quote(e.Key), strings.Join(slices.Concat(required, optional), ", "))
			continue
		}
		byKey[e.Key] = e
	}
	for _, key := range required {
		if _, ok := byKey[key]; !ok {
			f.block(1, where, "%s has no %s, which it must have", what, key)
		}
	}
	return byKey, true
}

// mapping checks that n is a mapping, block or "{}", and returns its entries.
func (f *yamlFile) mapping(n *yamlprofile.Node, what string) []yamlprofile.Entry {
	if n.Kind != yamlprofile.Mapping {
		f.block(1, f.node(n), "%s is a %s: it is a mapping, written {} when empty", what, kindName(n))
		return nil
	}
	return n.Entries
}

// sequence checks that n is a sequence and returns its items.
func (f *yamlFile) sequence(n *yamlprofile.Node, what string) ([]*yamlprofile.Node, bool) {
	if n.Kind != yamlprofile.Sequence {
		f.block(1, f.node(n), "%s is a %s: it is a list, written [] when empty", what, kindName(n))
		return nil, false
	}
	return n.Items, true
}

func (f *yamlFile) str(n *yamlprofile.Node) (Value[string], bool) {
	s, err := yamlprofile.String(n)
	if err != nil {
		f.fail(err)
		return Value[string]{}, false
	}
	return Value[string]{Pos: f.node(n), V: s}, true
}

func (f *yamlFile) text(n *yamlprofile.Node) (string, bool) {
	s, err := yamlprofile.Text(n)
	if err != nil {
		f.fail(err)
		return "", false
	}
	return s, true
}

func (f *yamlFile) integer(n *yamlprofile.Node) (Value[int64], bool) {
	v, err := yamlprofile.Integer(n)
	if err != nil {
		f.fail(err)
		return Value[int64]{}, false
	}
	return Value[int64]{Pos: f.node(n), V: v}, true
}

func (f *yamlFile) boolean(n *yamlprofile.Node) (bool, bool) {
	v, err := yamlprofile.Boolean(n)
	if err != nil {
		f.fail(err)
		return false, false
	}
	return v, true
}

func (f *yamlFile) timestamp(n *yamlprofile.Node) (Value[time.Time], bool) {
	v, err := yamlprofile.Timestamp(n)
	if err != nil {
		f.fail(err)
		return Value[time.Time]{}, false
	}
	return Value[time.Time]{Pos: f.node(n), V: v}, true
}

func (f *yamlFile) duration(n *yamlprofile.Node) (Value[int64], bool) {
	v, err := yamlprofile.Duration(n)
	if err != nil {
		f.fail(err)
		return Value[int64]{}, false
	}
	return Value[int64]{Pos: f.node(n), V: v}, true
}

// oneOf reads a string that must be one of the values given.
func (f *yamlFile) oneOf(n *yamlprofile.Node, what string, values ...string) (string, bool) {
	v, ok := f.str(n)
	if !ok {
		return "", false
	}
	if !slices.Contains(values, v.V) {
		f.block(1, v.Pos, "%s is %s: it is one of %s", what, Quote(v.V), strings.Join(values, ", "))
		return "", false
	}
	return v.V, true
}

// strings reads a list of strings. An entry may appear once: a list C1 gives
// is a set, and some of them are signed.
func (f *yamlFile) strings(n *yamlprofile.Node, what string) []Value[string] {
	items, ok := f.sequence(n, what)
	if !ok {
		return nil
	}
	var out []Value[string]
	seen := map[string]bool{}
	for _, item := range items {
		v, ok := f.str(item)
		if !ok {
			continue
		}
		if seen[v.V] {
			f.block(1, v.Pos, "%s lists %s twice", what, Quote(v.V))
			continue
		}
		seen[v.V] = true
		out = append(out, v)
	}
	return out
}

// refs reads a list of references, each with one of the prefixes given. C1,
// "References": "A reference is a prefix and a name ... Every field that
// names one of these uses the prefix." Whether the name resolves is check 5.
func (f *yamlFile) refs(n *yamlprofile.Node, what string, prefixes ...string) []Ref {
	var out []Ref
	for _, v := range f.strings(n, what) {
		if ref, ok := f.ref(v, what, prefixes...); ok {
			out = append(out, ref)
		}
	}
	return out
}

// ref reads one reference.
func (f *yamlFile) ref(v Value[string], what string, prefixes ...string) (Ref, bool) {
	prefix, name, found := strings.Cut(v.V, ":")
	if !found || !slices.Contains(prefixes, prefix) {
		want := make([]string, len(prefixes))
		for i, p := range prefixes {
			want[i] = p + ":"
		}
		f.block(5, v.Pos, "%s holds %s, which is not a reference it can hold: a reference here starts with %s", what, Quote(v.V), strings.Join(want, " or "))
		return Ref{}, false
	}
	return Ref{Pos: v.Pos, Prefix: prefix, Name: name}, true
}

// appendable checks the rule for a file that tools append to. C1, "Appending
// to YAML that people own": "that mapping must be the last top-level key, in
// block style with two-space indentation. bunkhouse check fails if it is
// not." The empty mapping {} is accepted: C1 writes it for an empty
// organisation and says a tool prints the lines to paste when it finds one.
// Two-space indentation is required at every level below the key, since an
// appended entry is written that way.
func (f *yamlFile) appendable(root *yamlprofile.Node, key string) {
	last := root.Entries[len(root.Entries)-1]
	if last.Key != key {
		for _, e := range root.Entries {
			if e.Key == key {
				f.block(1, f.entry(e), "%s is not the last top-level key: tools append to it, so it comes after every other key", key)
			}
		}
		return
	}
	if bad := indented(last.Value, 3); bad != nil {
		f.block(1, f.node(bad), "%s is indented %d spaces here: tools append to %s, so it is written in block style with two-space indentation at every level", key, bad.Column-1, key)
	}
}

// indented returns the first block collection under n, n included, that
// does not start in column want, where each level is two columns deeper
// than the one above it.
func indented(n *yamlprofile.Node, want int) *yamlprofile.Node {
	if n.Kind == yamlprofile.Scalar || n.Flow {
		return nil
	}
	if n.Column != want {
		return n
	}
	var children []*yamlprofile.Node
	for _, e := range n.Entries {
		children = append(children, e.Value)
	}
	children = append(children, n.Items...)
	for _, c := range children {
		if bad := indented(c, want+2); bad != nil {
			return bad
		}
	}
	return nil
}

// kindName names what a node is, for a message.
func kindName(n *yamlprofile.Node) string {
	switch n.Kind {
	case yamlprofile.Mapping:
		return "mapping"
	case yamlprofile.Sequence:
		return "list"
	}
	return "single value"
}
