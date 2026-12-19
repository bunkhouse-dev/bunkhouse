// Package paste is the Destination that prints the generated "ssh" section
// for a person to paste into the tailnet's policy file.
//
// It prints a member of the policy file's object, "ssh": [...] with a
// trailing comma, one rule to a line so that a diff of the policy file
// shows one line per person and tag. A header of comments says where the
// rules came from, what is never generated, and who was left out.
package paste

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strings"

	"bunkhouse.io/internal/tailscale/sshrules"
)

// Printer writes sections to a writer.
type Printer struct {
	w io.Writer
}

// New returns a Printer that writes to w.
func New(w io.Writer) *Printer { return &Printer{w: w} }

// header is the start of what Put prints. %s is the section's Source.
const header = `// Tailscale SSH rules, made by bunkhouse tailscale ssh-rules from the
// accepted policy: %s.
//
// Paste this over the "ssh" section of the tailnet policy file. Each rule
// lets one person, by their directory email, log in as their own account
// on the machines of one delegated tag.
//
// Never generated: rules for protected tags, admin accounts, root,
// autogroup:nonroot or localpart:. Protected machines keep OpenSSH, with
// the security key and tickets.
//
`

// Put prints s.
func (p *Printer) Put(_ context.Context, s *sshrules.Section) error {
	b := bufio.NewWriter(p.w)
	fmt.Fprintf(b, header, comment(s.Source))
	fmt.Fprintf(b, "// Delegated tags: %s\n", names(s.Delegated))
	fmt.Fprintf(b, "// Protected tags, with no rule: %s\n", names(s.Protected))
	if len(s.LeftOut) > 0 {
		b.WriteString("//\n// Left out:\n")
		for _, l := range s.LeftOut {
			fmt.Fprintf(b, "//   %s: %s\n", comment(l.Username), comment(string(l.Reason)))
		}
	}
	if len(s.Rules) == 0 {
		b.WriteString("\"ssh\": [],\n")
		return b.Flush()
	}
	b.WriteString("\"ssh\": [\n")
	for _, r := range s.Rules {
		fmt.Fprintf(b, "\t%s,\n", r.Line())
	}
	b.WriteString("],\n")
	return b.Flush()
}

// names joins tag names with commas, or says none.
func names(n []string) string {
	if len(n) == 0 {
		return "none"
	}
	return comment(strings.Join(n, ", "))
}

// comment is sshrules.Comment.
func comment(s string) string { return sshrules.Comment(s) }
