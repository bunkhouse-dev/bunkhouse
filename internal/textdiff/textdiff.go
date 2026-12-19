// Package textdiff writes the difference between two texts as a unified
// diff, the form `diff -u` and `git diff` print, for a person to read: what
// bunkhouse sign shows of an admin dotfile before it asks for a touch (C1,
// "the content diff of every admin dotfile that changed"), and what the
// dotfiles commands show of a home against the policy.
//
// It uses the standard library only.
package textdiff

import (
	"fmt"
	"strings"
)

// Context is the number of unchanged lines around each change.
const Context = 3

// Unified returns the unified diff of old and new, with the header lines
// "--- oldName" and "+++ newName", or "" when the texts are equal. A text
// that does not end in a newline gets the marker "\ No newline at end of
// file" after its last line, as diff writes it.
func Unified(oldName, newName string, old, new []byte) string {
	if string(old) == string(new) {
		return ""
	}
	a, b := lines(old), lines(new)
	script := edits(a, b)
	var out strings.Builder
	fmt.Fprintf(&out, "--- %s\n+++ %s\n", oldName, newName)
	for _, h := range hunks(script) {
		writeHunk(&out, h, a, b)
	}
	return out.String()
}

// lines splits a text into lines, each with its newline when it has one.
func lines(text []byte) []string {
	var out []string
	for l := range strings.Lines(string(text)) {
		out = append(out, l)
	}
	return out
}

// op is one step of an edit script: keep a[i] (equal to b[j]), delete a[i],
// or insert b[j].
type op struct {
	kind byte // ' ', '-' or '+'
	i, j int
}

// maxEdits bounds the work of edits: past this many changed lines, the
// texts are written as all of one removed and all of the other added,
// which is still a correct diff.
const maxEdits = 2000

// edits returns an edit script from a to b: a shortest one by Myers'
// algorithm ("An O(ND) Difference Algorithm and Its Variations", 1986), or,
// when more than maxEdits lines differ, every line of a removed and every
// line of b added.
func edits(a, b []string) []op {
	n, m := len(a), len(b)
	most := min(n+m, maxEdits)
	// v[k] is the furthest x on diagonal k; trace[d] holds v for the
	// diagonals -d..d after round d.
	v := map[int]int{1: 0}
	var trace []map[int]int
	for d := 0; d <= most; d++ {
		next := make(map[int]int, 2*d+1)
		for k := -d; k <= d; k += 2 {
			var x int
			if k == -d || k != d && v[k-1] < v[k+1] {
				x = v[k+1]
			} else {
				x = v[k-1] + 1
			}
			y := x - k
			for x < n && y < m && a[x] == b[y] {
				x, y = x+1, y+1
			}
			next[k] = x
			if x >= n && y >= m {
				trace = append(trace, next)
				return backtrack(trace, n, m)
			}
		}
		trace = append(trace, next)
		v = next
	}
	var all []op
	for i := range a {
		all = append(all, op{'-', i, 0})
	}
	for j := range b {
		all = append(all, op{'+', n, j})
	}
	return all
}

// backtrack walks the trace from the end of both texts to their start and
// returns the script in order.
func backtrack(trace []map[int]int, n, m int) []op {
	x, y := n, m
	var rev []op
	for d := len(trace) - 1; d > 0; d-- {
		v := trace[d-1]
		k := x - y
		prevK := k - 1
		if k == -d || k != d && v[k-1] < v[k+1] {
			prevK = k + 1
		}
		prevX := v[prevK]
		prevY := prevX - prevK
		for x > prevX && y > prevY {
			x, y = x-1, y-1
			rev = append(rev, op{' ', x, y})
		}
		if x == prevX {
			rev = append(rev, op{'+', x, prevY})
		} else {
			rev = append(rev, op{'-', prevX, y})
		}
		x, y = prevX, prevY
	}
	for x > 0 && y > 0 {
		x, y = x-1, y-1
		rev = append(rev, op{' ', x, y})
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev
}

// hunks groups a script into hunks: each change with up to Context equal
// lines around it, changes closer than twice that in one hunk.
func hunks(script []op) [][]op {
	var out [][]op
	start := -1
	lastChange := -1
	for i, o := range script {
		if o.kind == ' ' {
			continue
		}
		if start >= 0 && i-lastChange-1 > 2*Context {
			out = append(out, script[start:lastChange+1+min(Context, len(script)-lastChange-1)])
			start = -1
		}
		if start < 0 {
			start = max(0, i-Context)
		}
		lastChange = i
	}
	if start >= 0 {
		out = append(out, script[start:lastChange+1+min(Context, len(script)-lastChange-1)])
	}
	return out
}

// writeHunk writes one hunk: its header with the lines it covers in each
// text, then its lines.
func writeHunk(out *strings.Builder, h []op, a, b []string) {
	aStart, bStart := -1, -1
	aLen, bLen := 0, 0
	for _, o := range h {
		if o.kind != '+' {
			if aStart < 0 {
				aStart = o.i
			}
			aLen++
		}
		if o.kind != '-' {
			if bStart < 0 {
				bStart = o.j
			}
			bLen++
		}
	}
	// A side with no line in the hunk is written as the line before it,
	// with length 0.
	if aStart < 0 {
		aStart = h[0].i - 1
	}
	if bStart < 0 {
		bStart = h[0].j - 1
	}
	fmt.Fprintf(out, "@@ -%s +%s @@\n", span(aStart, aLen), span(bStart, bLen))
	for _, o := range h {
		var l string
		switch o.kind {
		case '+':
			l = b[o.j]
		default:
			l = a[o.i]
		}
		out.WriteByte(o.kind)
		out.WriteString(l)
		if !strings.HasSuffix(l, "\n") {
			out.WriteString("\n\\ No newline at end of file\n")
		}
	}
}

// span writes the range of a hunk's header: the first line, counting from
// 1, and the length when it is not 1.
func span(start, n int) string {
	if n == 1 {
		return fmt.Sprintf("%d", start+1)
	}
	return fmt.Sprintf("%d,%d", start+1, n)
}
