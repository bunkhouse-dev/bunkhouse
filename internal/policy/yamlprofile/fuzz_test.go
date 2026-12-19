package yamlprofile_test

import (
	"testing"

	"bunkhouse.io/internal/policy/yamlprofile"
)

// FuzzParse checks Parse on any bytes. Whatever it refuses, it refuses with a
// well-formed *Error. Whatever it accepts, the referee reads the same way, and
// every conversion of every scalar returns without a panic.
//
// The seeds are both corpora of this package.
func FuzzParse(f *testing.F) {
	for _, src := range accepted {
		f.Add([]byte(src))
	}
	for _, r := range refused {
		f.Add([]byte(r.src))
	}
	f.Fuzz(func(t *testing.T, src []byte) {
		root, err := yamlprofile.Parse(src)
		if err != nil {
			checkError(t, err)
			return
		}
		referee(t, src, root)
		_ = yamlprofile.Schema(root)
		convertAll(root)
	})
}

// convertAll runs every conversion on n and on everything under it.
func convertAll(n *yamlprofile.Node) {
	_, _ = yamlprofile.Integer(n)
	_, _ = yamlprofile.Boolean(n)
	_, _ = yamlprofile.Timestamp(n)
	_, _ = yamlprofile.Duration(n)
	_, _ = yamlprofile.Size(n)
	_, _ = yamlprofile.Decimal(n)
	_, _ = yamlprofile.String(n)
	_, _ = yamlprofile.Text(n)
	for _, e := range n.Entries {
		convertAll(e.Value)
	}
	for _, item := range n.Items {
		convertAll(item)
	}
}
