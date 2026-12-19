package yamlprofile_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v4"

	"bunkhouse.io/internal/policy/yamlprofile"
)

// The referee is a YAML library, go.yaml.in/yaml/v4, and it is linked into
// tests only. For every input that Parse accepts, the referee must read one
// document with the same structure, the same keys in the same order and the
// same scalar text. An input that Parse accepts and the referee reads another
// way, or refuses, is a bug in Parse: it would be a file that two loaders read
// in two ways, which is what the profile of C1 exists to rule out.
//
// The comparison also covers what Parse says beyond the text: the place of
// every node, how each scalar was quoted, which collections are in flow
// style, and that the referee found no anchor, alias or tag. And it covers the
// field types: a scalar that a conversion of this package accepts must be of
// that type to the referee too, with the same value.

// referee reports, through t, every way in which the YAML library reads src
// differently from root, which is what Parse returned for src.
func referee(t testing.TB, src []byte, root *yamlprofile.Node) {
	t.Helper()
	loader, err := yaml.NewLoader(bytes.NewReader(src))
	if err != nil {
		t.Fatalf("referee: %v", err)
	}
	var doc yaml.Node
	if err := loader.Load(&doc); err != nil {
		t.Errorf("Parse accepts this and the referee refuses it: %v\ninput: %q", err, src)
		return
	}
	if err := loader.Load(new(yaml.Node)); !errors.Is(err, io.EOF) {
		t.Errorf("Parse accepts this and the referee reads a second document (error: %v)\ninput: %q", err, src)
		return
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		t.Errorf("the referee's document is of kind %d with %d nodes\ninput: %q", doc.Kind, len(doc.Content), src)
		return
	}
	for _, difference := range compare(root, doc.Content[0], "the file") {
		t.Errorf("%s\ninput: %q", difference, src)
	}
}

// compare returns the differences between a node of ours and the referee's
// node for the same place. where names the place for the messages.
func compare(ours *yamlprofile.Node, theirs *yaml.Node, where string) []string {
	var found []string
	differ := func(format string, args ...any) {
		found = append(found, where+": "+fmt.Sprintf(format, args...))
	}
	if theirs.Anchor != "" || theirs.Kind == yaml.AliasNode || theirs.Style&yaml.TaggedStyle != 0 {
		differ("the referee found an anchor, an alias or a tag")
	}
	if ours.Line != theirs.Line || ours.Column != theirs.Column {
		differ("we are at %d:%d, the referee at %d:%d", ours.Line, ours.Column, theirs.Line, theirs.Column)
	}
	if flow := theirs.Style&yaml.FlowStyle != 0; flow != ours.Flow {
		differ("flow style is %v for us and %v for the referee", ours.Flow, flow)
	}

	switch ours.Kind {
	case yamlprofile.Mapping:
		if theirs.Kind != yaml.MappingNode || theirs.Tag != "!!map" {
			return append(found, where+fmt.Sprintf(": a mapping for us, kind %d with tag %s for the referee", theirs.Kind, theirs.Tag))
		}
		if len(theirs.Content) != 2*len(ours.Entries) {
			return append(found, where+fmt.Sprintf(": %d entries for us, %d keys and values for the referee", len(ours.Entries), len(theirs.Content)))
		}
		for i, entry := range ours.Entries {
			key, value := theirs.Content[2*i], theirs.Content[2*i+1]
			at := fmt.Sprintf("%s, key %d (%q)", where, i+1, entry.Key)
			// A key is text to us whatever it looks like, so the referee's
			// tag for it is not compared: it reads "true:" as a boolean.
			if key.Kind != yaml.ScalarNode || key.Style != 0 || key.Anchor != "" {
				found = append(found, at+fmt.Sprintf(": the referee's key is of kind %d and style %d", key.Kind, key.Style))
			}
			if key.Value != entry.Key {
				found = append(found, at+fmt.Sprintf(": the referee's key is %q", key.Value))
			}
			if key.Line != entry.Line || key.Column != entry.Column {
				found = append(found, at+fmt.Sprintf(": our key is at %d:%d, the referee's at %d:%d", entry.Line, entry.Column, key.Line, key.Column))
			}
			found = append(found, compare(entry.Value, value, at)...)
		}

	case yamlprofile.Sequence:
		if theirs.Kind != yaml.SequenceNode || theirs.Tag != "!!seq" {
			return append(found, where+fmt.Sprintf(": a sequence for us, kind %d with tag %s for the referee", theirs.Kind, theirs.Tag))
		}
		if len(theirs.Content) != len(ours.Items) {
			return append(found, where+fmt.Sprintf(": %d items for us, %d for the referee", len(ours.Items), len(theirs.Content)))
		}
		for i, item := range ours.Items {
			found = append(found, compare(item, theirs.Content[i], fmt.Sprintf("%s, item %d", where, i+1))...)
		}

	case yamlprofile.Scalar:
		if theirs.Kind != yaml.ScalarNode {
			return append(found, where+fmt.Sprintf(": a scalar for us, kind %d for the referee", theirs.Kind))
		}
		if theirs.Value != ours.Text {
			differ("our text is %q, the referee's %q", ours.Text, theirs.Value)
		}
		style := map[yaml.Style]yamlprofile.Style{
			0:                      yamlprofile.Unquoted,
			yaml.SingleQuotedStyle: yamlprofile.SingleQuoted,
			yaml.DoubleQuotedStyle: yamlprofile.DoubleQuoted,
		}[theirs.Style]
		if style != ours.Style {
			differ("our style is %d, the referee's %d", ours.Style, theirs.Style)
		}
		// C1 allows no nulls and no floats. The one unquoted text Parse
		// accepts that the referee may read as a float is a run of digits too
		// long for 64 bits, which Integer refuses for its size.
		if ours.Style == yamlprofile.Unquoted {
			if theirs.Tag == "!!null" || theirs.Tag == "!!float" && strings.Trim(ours.Text, "0123456789") != "" {
				differ("the referee reads %q as %s", ours.Text, theirs.Tag)
			}
		}
		found = append(found, compareTypes(ours, theirs, where)...)

	default:
		differ("our node is of kind %d", ours.Kind)
	}
	return found
}

// compareTypes checks the field types against the referee. Whatever one of
// our conversions accepts for a scalar, the referee must resolve the scalar to
// that type by its own rules, and decode it to the same value. So a file that
// passes our loader holds no integer, boolean, timestamp or string that a YAML
// library would take for something else.
func compareTypes(ours *yamlprofile.Node, theirs *yaml.Node, where string) []string {
	var found []string
	check := func(typ, tag string, same bool) {
		if theirs.Tag != tag {
			found = append(found, fmt.Sprintf("%s: %q is %s for us, and the referee resolves it to %s", where, ours.Text, typ, theirs.Tag))
		} else if !same {
			found = append(found, fmt.Sprintf("%s: %q is %s for us, and the referee decodes it to another value", where, ours.Text, typ))
		}
	}
	quoted := ours.Style != yamlprofile.Unquoted

	if v, err := yamlprofile.Integer(ours); err == nil {
		var w int64
		check("an integer", "!!int", theirs.Decode(&w) == nil && v == w)
	}
	if v, err := yamlprofile.Boolean(ours); err == nil {
		var w bool
		check("a boolean", "!!bool", theirs.Decode(&w) == nil && v == w)
	}
	if v, err := yamlprofile.Text(ours); err == nil {
		var w string
		check("a string", "!!str", theirs.Decode(&w) == nil && v == w)
	}
	if v, err := yamlprofile.String(ours); err == nil {
		var w string
		check("a string", "!!str", theirs.Decode(&w) == nil && v == w)
	}
	if _, err := yamlprofile.Duration(ours); err == nil {
		// YAML has no durations: to the referee one is a string.
		check("a duration", "!!str", true)
	}
	if _, err := yamlprofile.Size(ours); err == nil {
		// YAML has no sizes: to the referee one is a string.
		check("a size", "!!str", true)
	}
	if v, err := yamlprofile.Decimal(ours); err == nil {
		if quoted {
			// A fraction is written in quotes, so that no reader takes it
			// for a float: to the referee it is a string.
			check("a decimal in quotes", "!!str", true)
		} else {
			var w int64
			check("a decimal", "!!int", theirs.Decode(&w) == nil && v == w*100)
		}
	}
	if v, err := yamlprofile.Timestamp(ours); err == nil {
		if quoted {
			check("a timestamp in quotes", "!!str", true)
		} else {
			var w time.Time
			check("a timestamp", "!!timestamp", theirs.Decode(&w) == nil && v.Equal(w))
		}
	}
	return found
}
