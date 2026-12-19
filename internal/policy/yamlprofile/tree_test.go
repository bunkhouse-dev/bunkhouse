package yamlprofile_test

import (
	"fmt"
	"strings"

	"bunkhouse.io/internal/policy/yamlprofile"
)

// dump writes a tree in the form the tests compare: one line for each key,
// item and scalar, with its place as line:column.
//
//	map 1:1
//	  schema 1:1 = plain "1" 1:9
//	  members 2:1 = flow seq 2:10
//	    - double "user:sarah" 2:11
func dump(n *yamlprofile.Node) string {
	var b strings.Builder
	dumpNode(&b, n, "")
	return b.String()
}

func dumpNode(b *strings.Builder, n *yamlprofile.Node, indent string) {
	flow := ""
	if n.Flow {
		flow = "flow "
	}
	switch n.Kind {
	case yamlprofile.Mapping:
		fmt.Fprintf(b, "%smap %d:%d\n", flow, n.Line, n.Column)
		for _, e := range n.Entries {
			fmt.Fprintf(b, "%s  %s %d:%d = ", indent, e.Key, e.Line, e.Column)
			dumpNode(b, e.Value, indent+"  ")
		}
	case yamlprofile.Sequence:
		fmt.Fprintf(b, "%sseq %d:%d\n", flow, n.Line, n.Column)
		for _, item := range n.Items {
			fmt.Fprintf(b, "%s  - ", indent)
			dumpNode(b, item, indent+"  ")
		}
	case yamlprofile.Scalar:
		style := map[yamlprofile.Style]string{
			yamlprofile.Unquoted:     "plain",
			yamlprofile.SingleQuoted: "single",
			yamlprofile.DoubleQuoted: "double",
		}[n.Style]
		fmt.Fprintf(b, "%s %q %d:%d\n", style, n.Text, n.Line, n.Column)
	default:
		fmt.Fprintf(b, "kind %d\n", n.Kind)
	}
}

// lines joins lines into a file, each ending with a newline.
func lines(l ...string) string {
	return strings.Join(l, "\n") + "\n"
}
