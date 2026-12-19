package setup

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"bunkhouse.io/internal/policyhost"
	"bunkhouse.io/internal/termfmt"
)

// prompter asks the person questions. Questions and prompts go to errOut,
// what the person reads otherwise goes to out. It is the policyhost.UI the
// backends talk through.
type prompter struct {
	in       *bufio.Reader
	out      io.Writer
	errOut   io.Writer
	outStyle termfmt.Style
	errStyle termfmt.Style
}

var _ policyhost.UI = (*prompter)(nil)

// errNoInput is the end of input while a question waits.
var errNoInput = errors.New("no answer: the input ended")

// Say writes a line for the person.
func (p *prompter) Say(format string, args ...any) {
	fmt.Fprintln(p.out, p.outStyle.Prose(fmt.Sprintf(format, args...)))
}

// line reads one line.
func (p *prompter) line() (string, error) {
	s, err := p.in.ReadString('\n')
	if err != nil && (!errors.Is(err, io.EOF) || s == "") {
		if errors.Is(err, io.EOF) {
			return "", errNoInput
		}
		return "", err
	}
	return strings.TrimSpace(s), nil
}

// Confirm asks yes or no; an empty line is def.
func (p *prompter) Confirm(prompt string, def bool) (bool, error) {
	choices := "[y/N]"
	if def {
		choices = "[Y/n]"
	}
	styledPrompt := p.errStyle.Bold(prompt)
	if prompt == ">" {
		styledPrompt = p.errStyle.BoldCyan(">")
	} else if trimmed, ok := strings.CutPrefix(prompt, "\n"); ok {
		styledPrompt = "\n" + p.errStyle.Bold(trimmed)
	}
	for {
		fmt.Fprintf(p.errOut, "%s %s ", styledPrompt, p.errStyle.Dim(choices))
		s, err := p.line()
		if err != nil {
			return false, err
		}
		switch strings.ToLower(s) {
		case "":
			return def, nil
		case "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		}
		fmt.Fprintln(p.errOut, p.errStyle.Red("  Answer y or n."))
	}
}

// ask asks a question with a default and a one-line reason, and asks
// again until check accepts the answer. An empty line is def.
func (p *prompter) ask(question, reason, def string, check func(string) error) (string, error) {
	for {
		q := p.errStyle.Bold(p.errStyle.WrapIndent("", "", question))
		if def != "" {
			fmt.Fprintf(p.errOut, "\n%s %s\n", q, p.errStyle.Dim("["+def+"]"))
		} else {
			fmt.Fprintf(p.errOut, "\n%s\n", q)
		}
		if reason != "" {
			fmt.Fprintln(p.errOut, p.errStyle.Dim(p.errStyle.WrapIndent("  ", "  ", reason)))
		}
		fmt.Fprint(p.errOut, p.errStyle.BoldCyan(">")+" ")
		s, err := p.line()
		if err != nil {
			return "", err
		}
		if s == "" {
			s = def
		}
		if check == nil {
			return s, nil
		}
		if err := check(s); err != nil {
			fmt.Fprintln(p.errOut, p.errStyle.Red(p.errStyle.WrapIndent("  ", "  ", err.Error())))
			continue
		}
		return s, nil
	}
}

// yesNo asks a yes or no question with a reason.
func (p *prompter) yesNo(question, reason string, def bool) (bool, error) {
	fmt.Fprintf(p.errOut, "\n%s\n", p.errStyle.Bold(p.errStyle.WrapIndent("", "", question)))
	if reason != "" {
		fmt.Fprintln(p.errOut, p.errStyle.Dim(p.errStyle.WrapIndent("  ", "  ", reason)))
	}
	return p.Confirm(">", def)
}

// choose asks for one of options by number, def counting from 1.
func (p *prompter) choose(question, reason string, options []string, def int) (int, error) {
	q := p.errStyle.Bold(p.errStyle.WrapIndent("", "", question))
	fmt.Fprintf(p.errOut, "\n%s %s\n", q, p.errStyle.Dim(fmt.Sprintf("[%d]", def)))
	if reason != "" {
		fmt.Fprintln(p.errOut, p.errStyle.Dim(p.errStyle.WrapIndent("  ", "  ", reason)))
	}
	for i, o := range options {
		prefix := fmt.Sprintf("  %d. ", i+1)
		indent := strings.Repeat(" ", len(prefix))
		wrapped := p.errStyle.WrapIndent(prefix, indent, o)
		if rest, ok := strings.CutPrefix(wrapped, prefix); ok {
			fmt.Fprintf(p.errOut, "  %s %s\n", p.errStyle.BoldCyan(fmt.Sprintf("%d.", i+1)), rest)
		} else {
			fmt.Fprintln(p.errOut, wrapped)
		}
	}
	for {
		fmt.Fprint(p.errOut, p.errStyle.BoldCyan(">")+" ")
		s, err := p.line()
		if err != nil {
			return 0, err
		}
		if s == "" {
			return def - 1, nil
		}
		n, err := strconv.Atoi(s)
		if err == nil && n >= 1 && n <= len(options) {
			return n - 1, nil
		}
		fmt.Fprintln(p.errOut, p.errStyle.Red(fmt.Sprintf("  Give a number from 1 to %d.", len(options))))
	}
}
