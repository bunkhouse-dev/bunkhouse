package load

import (
	"cmp"
	"fmt"
	"slices"
)

// Severity says what a finding does to `bunkhouse check`.
type Severity int

// The severities. The zero Severity is none of them.
const (
	// Blocking fails the check and stops `bunkhouse build`. C1, "What
	// bunkhouse check enforces", "Blocking".
	Blocking Severity = iota + 1

	// FollowUp is reported and never stops a build. C1, "Follow-up".
	FollowUp
)

// String names the severity as the findings print it.
func (s Severity) String() string {
	switch s {
	case Blocking:
		return "blocking"
	case FollowUp:
		return "follow-up"
	}
	return "unknown"
}

// Pos is a place in the policy directory: a file, and a line and column in
// it, both counting from 1. Line 0 means the file as a whole.
type Pos struct {
	File         string
	Line, Column int
}

// String writes the place as file:line:column, or the file alone.
func (p Pos) String() string {
	if p.Line == 0 {
		return p.File
	}
	return fmt.Sprintf("%s:%d:%d", p.File, p.Line, p.Column)
}

// A Finding is one thing `bunkhouse check` reports.
type Finding struct {
	Severity Severity

	// Check is the number of the item in C1's list for the severity: 1 to
	// 16 for a blocking finding, 1 to 7 for a follow-up.
	Check int

	// Pos is where the finding is.
	Pos

	// Message says what was found and what the rule is. Text copied from a
	// file is quoted and escaped to printable ASCII.
	Message string
}

// String writes the finding on one line: place, severity and check, message.
func (f Finding) String() string {
	return fmt.Sprintf("%s: %s %d: %s", f.Pos, f.Severity, f.Check, f.Message)
}

// Blocked reports whether any finding is blocking.
func Blocked(findings []Finding) bool {
	return slices.ContainsFunc(findings, func(f Finding) bool { return f.Severity == Blocking })
}

// Sort orders findings by file, line and column, and keeps the order in which
// they were found for findings at one place.
func Sort(findings []Finding) {
	slices.SortStableFunc(findings, func(a, b Finding) int {
		return cmp.Or(
			cmp.Compare(a.File, b.File),
			cmp.Compare(a.Line, b.Line),
			cmp.Compare(a.Column, b.Column),
		)
	})
}

// Report collects findings.
type Report struct {
	Findings []Finding
}

// Add records a finding.
func (r *Report) Add(sev Severity, check int, at Pos, format string, args ...any) {
	r.Findings = append(r.Findings, Finding{Severity: sev, Check: check, Pos: at, Message: fmt.Sprintf(format, args...)})
}

// Block records a blocking finding.
func (r *Report) Block(check int, at Pos, format string, args ...any) {
	r.Add(Blocking, check, at, format, args...)
}
