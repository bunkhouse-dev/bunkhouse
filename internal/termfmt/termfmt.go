// Package termfmt formats human-facing CLI output for interactive terminals:
// word-wrapping prose to a readable measure and adding subtle ANSI styling.
//
// When writing to a pipe, a file, a test buffer, or when NO_COLOR is set,
// formatting degrades cleanly: non-TTY writers get plain, unwrapped bytes so
// scripts and tests are never affected.
package termfmt

import (
	"bytes"
	"io"
	"os"
	"strings"
	"unicode/utf8"
)

const (
	// DefaultMaxWidth is the widest prose measure used on a terminal.
	DefaultMaxWidth = 78
	// MinWidth prevents over-wrapping on tiny terminals.
	MinWidth = 40
)

// Style controls wrapping and ANSI styling for one output stream.
// The zero value does no wrapping and emits no escape codes.
type Style struct {
	Width int
	Color bool
}

// For inspects w and returns a Style suited to it. Non-terminal writers
// receive the zero Style.
func For(w io.Writer) Style {
	tty, cols, color := inspectWriter(w)
	if !tty {
		return Style{}
	}
	width := DefaultMaxWidth
	if cols > 0 && cols < width {
		width = max(cols, MinWidth)
	}
	return Style{Width: width, Color: color}
}

// Active reports whether Style transforms text at all.
func (s Style) Active() bool { return s.Width > 0 || s.Color }

func colorEnvOK() bool {
	return os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
}

func (s Style) paint(code, text string) string {
	if !s.Color || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

// Bold, Dim, Red, Green, Yellow, Cyan, BoldRed, BoldYellow, BoldCyan apply
// ANSI SGR codes when Color is true, and return text unchanged otherwise.
func (s Style) Bold(text string) string       { return s.paint("1", text) }
func (s Style) Dim(text string) string        { return s.paint("2", text) }
func (s Style) Red(text string) string        { return s.paint("31", text) }
func (s Style) Green(text string) string      { return s.paint("32", text) }
func (s Style) Yellow(text string) string     { return s.paint("33", text) }
func (s Style) Cyan(text string) string       { return s.paint("36", text) }
func (s Style) BoldRed(text string) string    { return s.paint("1;31", text) }
func (s Style) BoldYellow(text string) string { return s.paint("1;33", text) }
func (s Style) BoldCyan(text string) string   { return s.paint("1;36", text) }

// WrapIndent wraps text at word boundaries to s.Width, prefixing the first
// line of each paragraph with firstPrefix and continuation lines with
// contPrefix. A single token longer than the available width is never split.
// When s.Width <= 0, each line receives its prefix without wrapping.
func (s Style) WrapIndent(firstPrefix, contPrefix, text string) string {
	lines := strings.Split(text, "\n")
	out := make([]string, 0, len(lines))
	for i, raw := range lines {
		prefix := firstPrefix
		if i > 0 {
			prefix = contPrefix
		}
		if raw == "" {
			out = append(out, "")
			continue
		}
		if s.Width <= 0 {
			out = append(out, prefix+raw)
			continue
		}
		out = append(out, wrapLine(prefix, contPrefix, raw, s.Width))
	}
	return strings.Join(out, "\n")
}

func wrapLine(firstPrefix, contPrefix, text string, width int) string {
	words := strings.Fields(text)
	if len(words) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(firstPrefix)
	col := utf8.RuneCountInString(firstPrefix)
	first := true
	contWidth := utf8.RuneCountInString(contPrefix)
	for _, w := range words {
		wl := utf8.RuneCountInString(w)
		if first {
			b.WriteString(w)
			col += wl
			first = false
			continue
		}
		if col+1+wl > width {
			b.WriteByte('\n')
			b.WriteString(contPrefix)
			b.WriteString(w)
			col = contWidth + wl
			continue
		}
		b.WriteByte(' ')
		b.WriteString(w)
		col += 1 + wl
	}
	return b.String()
}

// Prose formats multi-line human prose for the terminal: wrapping paragraphs
// and bullet items while keeping indented commands, YAML stanzas, aligned
// columns, and long tokens (URLs, keys, anchors) intact.
func (s Style) Prose(text string) string {
	if !s.Active() {
		return text
	}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		lines[i] = s.formatProseLine(line)
	}
	return strings.Join(lines, "\n")
}

func (s Style) formatProseLine(line string) string {
	if line == "" {
		return ""
	}
	// Diff headers stay verbatim and muted.
	if strings.HasPrefix(line, "--- ") || strings.HasPrefix(line, "+++ ") || strings.HasPrefix(line, "@@ ") {
		return s.Dim(line)
	}
	// Deeper-indented lines (4+ spaces or tabs: YAML children, diffs, code)
	// stay verbatim.
	if strings.HasPrefix(line, "    ") || strings.HasPrefix(line, "\t") {
		trimmed := strings.TrimLeft(line, " \t")
		if looksLikeCommand(trimmed) {
			lead := line[:len(line)-len(trimmed)]
			return lead + s.Cyan(trimmed)
		}
		return line
	}
	// Two-space indented lines: preserve commands, YAML keys, and aligned
	// tables verbatim; wrap review items ("  + ...", "  - ...", "  prose").
	if rest, ok := strings.CutPrefix(line, "  "); ok {
		if looksLikeCommand(rest) {
			return "  " + s.Cyan(rest)
		}
		if looksLikeYAMLOrTable(rest) {
			return line
		}
		if body, ok := strings.CutPrefix(rest, "+ "); ok {
			wrapped := s.WrapIndent("  + ", "    ", body)
			if after, ok := strings.CutPrefix(wrapped, "  +"); ok {
				return "  " + s.Green("+") + after
			}
			return wrapped
		}
		if body, ok := strings.CutPrefix(rest, "- "); ok {
			wrapped := s.WrapIndent("  - ", "    ", body)
			if after, ok := strings.CutPrefix(wrapped, "  -"); ok {
				return "  " + s.Red("-") + after
			}
			return wrapped
		}
		return s.WrapIndent("  ", "  ", rest)
	}
	// Preserve column-aligned tables (two or more spaces inside a line).
	if strings.Contains(line, "  ") {
		return line
	}
	// Warning lines: wrap normally, highlight "Warning:".
	if strings.HasPrefix(line, "Warning: ") {
		wrapped := s.WrapIndent("", "", line)
		if rest, ok := strings.CutPrefix(wrapped, "Warning:"); ok {
			return s.BoldYellow("Warning:") + rest
		}
		return wrapped
	}
	// Review additions ("+ tim becomes an admin").
	if rest, ok := strings.CutPrefix(line, "+ "); ok {
		wrapped := s.WrapIndent("+ ", "  ", rest)
		if body, ok := strings.CutPrefix(wrapped, "+"); ok {
			return s.Green("+") + body
		}
		return wrapped
	}
	// Bullets with hanging indent.
	for _, bullet := range []string{"- ", "* "} {
		if rest, ok := strings.CutPrefix(line, bullet); ok {
			return s.WrapIndent(bullet, "  ", rest)
		}
	}
	// Checkmark milestones with hanging indent.
	if rest, ok := strings.CutPrefix(line, "✓ "); ok {
		wrapped := s.WrapIndent("✓ ", "  ", rest)
		if body, ok := strings.CutPrefix(wrapped, "✓"); ok {
			return s.Green("✓") + body
		}
		return wrapped
	}
	// Short section headings ending with ":".
	if isHeading(line) {
		return s.Bold(line)
	}
	return s.WrapIndent("", "", line)
}

func looksLikeCommand(s string) bool {
	for _, prefix := range []string{
		"bunkhouse ",
		"bunkhoused ",
		"curl ",
		"git ",
		"ssh ",
		"ssh-keygen ",
		"sudo ",
		"irm ",
		"gh ",
		"BUNKHOUSE_",
	} {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

func looksLikeYAMLOrTable(s string) bool {
	if strings.Contains(s, "  ") {
		return true
	}
	// YAML mapping key like "dev-2:" or "host_key: ...".
	colon := strings.IndexByte(s, ':')
	if colon > 0 && (colon == len(s)-1 || s[colon+1] == ' ') {
		key := s[:colon]
		if !strings.ContainsAny(key, " \t") && strings.ContainsAny(key, "_-") {
			return true
		}
		if colon == len(s)-1 && !strings.ContainsAny(key, " \t") {
			return true
		}
	}
	return false
}

func isHeading(line string) bool {
	if !strings.HasSuffix(line, ":") || utf8.RuneCountInString(line) > 64 {
		return false
	}
	// Exclude key: value lines or URLs like "https://...".
	return !strings.Contains(line, ": ") && !strings.Contains(line, "://")
}

// Error formats "<prog>: <msg>" with a highlighted prefix and wrapped prose,
// while leaving any indented command lines inside msg unwrapped.
func (s Style) Error(prog, msg string) string {
	if !s.Active() {
		return prog + ": " + msg
	}
	first, rest, hasRest := strings.Cut(msg, "\n")
	head := s.WrapIndent("", "", prog+": "+first)
	if after, ok := strings.CutPrefix(head, prog+":"); ok {
		head = s.BoldRed(prog+":") + after
	}
	if !hasRest {
		return head
	}
	return head + "\n" + s.Prose(rest)
}

// ProseWriter wraps w so that complete lines written to it are formatted with
// For(w).Prose. When w is not a terminal, it returns w directly.
func ProseWriter(w io.Writer) io.Writer {
	s := For(w)
	if !s.Active() {
		return w
	}
	return &proseWriter{w: w, style: s}
}

type proseWriter struct {
	w     io.Writer
	style Style
	buf   bytes.Buffer
}

func (p *proseWriter) Write(b []byte) (int, error) {
	n := len(b)
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			p.buf.Write(b)
			break
		}
		p.buf.Write(b[:i])
		line := p.style.Prose(p.buf.String()) + "\n"
		p.buf.Reset()
		if _, err := io.WriteString(p.w, line); err != nil {
			return 0, err
		}
		b = b[i+1:]
	}
	return n, nil
}
