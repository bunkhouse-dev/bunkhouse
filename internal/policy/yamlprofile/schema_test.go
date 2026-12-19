package yamlprofile_test

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"

	"bunkhouse.io/internal/policy/yamlprofile"
)

func TestSchema(t *testing.T) {
	for _, src := range []string{
		"schema: 1\n",
		"# people/extras.yaml\n\n# a comment\nschema: 1   # x\npeople: {}\n",
	} {
		if err := yamlprofile.Schema(mustParse(t, src)); err != nil {
			t.Errorf("%q: %v", src, err)
		}
	}
	for _, c := range []struct {
		src          string
		line, column int
		says         string
	}{
		{"people: {}\nschema: 1\n", 1, 1, `the first key is "people"`},
		{"schemas: 1\n", 1, 1, `"schemas"`},
		{"schema: 2\n", 1, 9, "schema: 2"},
		{"schema: \"1\"\n", 1, 9, `"1"`},
		{"schema: '1'\n", 1, 9, `"1"`},
		{"schema: 9007199254740992\n", 1, 9, "over the limit"},
		{"schema: one\n", 1, 9, `"one"`},
		{"schema: {}\n", 1, 9, "mapping"},
		{"schema:\n  - 1\n", 2, 3, "sequence"},
	} {
		err := yamlprofile.Schema(mustParse(t, c.src))
		if err == nil {
			t.Errorf("%q: accepted", c.src)
			continue
		}
		checkError(t, err)
		var e *yamlprofile.Error
		errors.As(err, &e)
		if !errors.Is(err, yamlprofile.ErrSchema) || e.Line != c.line || e.Column != c.column || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%q: %v", c.src, err)
		}
	}
	// Parse never returns an empty mapping; a tree built by hand may be one.
	for _, root := range []*yamlprofile.Node{{Kind: yamlprofile.Mapping, Line: 1, Column: 1}, sequence} {
		if err := yamlprofile.Schema(root); !errors.Is(err, yamlprofile.ErrSchema) {
			t.Errorf("a node of kind %d: %v", root.Kind, err)
		}
	}
}

// TestContractExamples reads every YAML example of C1 that is a policy file
// under the YAML profile: each must parse, pass Schema, and mean the same to
// the referee. The examples under "The SOPS profile" follow another profile
// and do not start with schema: 1, which is how they are told apart.
func TestContractExamples(t *testing.T) {
	doc, err := os.ReadFile("../../../docs/contracts/C1-policy-repo.md")
	if err != nil {
		t.Fatal(err)
	}
	var blocks []string
	var block *bytes.Buffer
	for line := range strings.Lines(string(doc)) {
		switch {
		case block == nil && line == "```yaml\n":
			block = new(bytes.Buffer)
		case block != nil && line == "```\n":
			blocks = append(blocks, block.String())
			block = nil
		case block != nil:
			block.WriteString(line)
		}
	}
	policy := 0
	for _, src := range blocks {
		root, err := yamlprofile.Parse([]byte(src))
		if err == nil && yamlprofile.Schema(root) != nil {
			continue // a SOPS example
		}
		if err != nil {
			if strings.Contains(src, "\nschema: 1\n") || strings.HasPrefix(src, "schema: 1\n") {
				t.Errorf("Parse: %v\nexample:\n%s", err, src)
			}
			continue
		}
		policy++
		referee(t, []byte(src), root)
	}
	if policy < 12 {
		t.Errorf("found %d policy file examples in C1, and it has at least 12", policy)
	}
}
