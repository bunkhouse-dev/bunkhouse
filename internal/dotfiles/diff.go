package dotfiles

import (
	"bytes"
	"fmt"
	"strings"
	"unicode/utf8"

	"bunkhouse.io/internal/signing"
)

// maxEdits is the most line edits Unified works out. Two files further
// apart than that are shown by their sizes and hashes, so that a diff of
// two large files never takes long.
const maxEdits = 1000

// Unified returns a unified diff from a, named aName, to b, named bName,
// with three lines of context, as diff -u writes one. A file that is not
// text, and two files too far apart to diff quickly, are described by
// their sizes and hashes. Equal files give "".
func Unified(aName, bName string, a, b []byte) string {
	if bytes.Equal(a, b) {
		return ""
	}
	if !text(a) || !text(b) {
		return fmt.Sprintf("Binary files %s (%s, %s) and %s (%s, %s) differ\n",
			aName, Size(int64(len(a))), ShortHash(signing.HashOf(a).String()),
			bName, Size(int64(len(b))), ShortHash(signing.HashOf(b).String()))
	}
	x, y := splitLines(a), splitLines(b)
	ops, ok := edits(x, y)
	if !ok {
		return fmt.Sprintf("Files %s (%s, %s) and %s (%s, %s) differ in too many lines to show\n",
			aName, Size(int64(len(a))), ShortHash(signing.HashOf(a).String()),
			bName, Size(int64(len(b))), ShortHash(signing.HashOf(b).String()))
	}
	var out strings.Builder
	fmt.Fprintf(&out, "--- %s\n+++ %s\n", aName, bName)
	writeHunks(&out, x, y, ops)
	return out.String()
}

// text reports whether b reads as text: UTF-8 with no NUL byte.
func text(b []byte) bool { return utf8.Valid(b) && bytes.IndexByte(b, 0) < 0 }

// splitLines splits b into lines, each with its newline; a last line
// without one is marked as diff marks it.
func splitLines(b []byte) []string {
	var lines []string
	for len(b) > 0 {
		i := bytes.IndexByte(b, '\n')
		if i < 0 {
			lines = append(lines, string(b)+"\n\\ No newline at end of file\n")
			break
		}
		lines = append(lines, string(b[:i+1]))
		b = b[i+1:]
	}
	return lines
}

// op is one step of an edit script: keep a line of both, delete a line of
// x, or insert a line of y.
type op byte

const (
	keep op = iota
	del
	ins
)

// edits finds a shortest edit script from x to y with Myers' algorithm, or
// reports false when it needs more than maxEdits edits.
func edits(x, y []string) ([]op, bool) {
	n, m := len(x), len(y)
	most := min(n+m, maxEdits)
	offset := most + 1
	v := make([]int, 2*most+3)
	var trace [][]int
	for d := 0; d <= most; d++ {
		trace = append(trace, append([]int(nil), v...))
		for k := -d; k <= d; k += 2 {
			var i int
			if k == -d || k != d && v[offset+k-1] < v[offset+k+1] {
				i = v[offset+k+1]
			} else {
				i = v[offset+k-1] + 1
			}
			j := i - k
			for i < n && j < m && x[i] == y[j] {
				i++
				j++
			}
			v[offset+k] = i
			if i >= n && j >= m {
				return backtrack(trace, x, y, d, offset), true
			}
		}
	}
	return nil, false
}

// backtrack walks the saved rounds of edits back from the end to the
// start and returns the script.
func backtrack(trace [][]int, x, y []string, d, offset int) []op {
	i, j := len(x), len(y)
	var rev []op
	for ; d > 0; d-- {
		v := trace[d]
		k := i - j
		var prevK int
		if k == -d || k != d && v[offset+k-1] < v[offset+k+1] {
			prevK = k + 1
		} else {
			prevK = k - 1
		}
		prevI := v[offset+prevK]
		prevJ := prevI - prevK
		for i > prevI && j > prevJ {
			rev = append(rev, keep)
			i--
			j--
		}
		if i == prevI {
			rev = append(rev, ins)
			j--
		} else {
			rev = append(rev, del)
			i--
		}
	}
	for i > 0 && j > 0 {
		rev = append(rev, keep)
		i--
		j--
	}
	ops := make([]op, len(rev))
	for n, o := range rev {
		ops[len(rev)-1-n] = o
	}
	return ops
}

// writeHunks writes the script as hunks with three lines of context.
func writeHunks(out *strings.Builder, x, y []string, ops []op) {
	const context = 3
	type line struct {
		o    op
		i, j int // the line's index in x and y before it
	}
	var all []line
	i, j := 0, 0
	for _, o := range ops {
		all = append(all, line{o, i, j})
		switch o {
		case keep:
			i++
			j++
		case del:
			i++
		case ins:
			j++
		}
	}
	for start := 0; start < len(all); {
		if all[start].o == keep {
			start++
			continue
		}
		// A hunk: from context lines before the first change to context
		// lines after the last change that is no more than 2*context
		// kept lines from the next.
		from := max(0, start-context)
		end := start
		for k := start; k < len(all); k++ {
			if all[k].o != keep {
				end = k
				continue
			}
			if k-end > 2*context {
				break
			}
		}
		to := min(len(all), end+context+1)
		xs, ys, xn, yn := all[from].i, all[from].j, 0, 0
		var body strings.Builder
		for _, l := range all[from:to] {
			switch l.o {
			case keep:
				body.WriteString(" " + x[l.i])
				xn++
				yn++
			case del:
				body.WriteString("-" + x[l.i])
				xn++
			case ins:
				body.WriteString("+" + y[l.j])
				yn++
			}
		}
		fmt.Fprintf(out, "@@ -%s +%s @@\n%s", hunkRange(xs, xn), hunkRange(ys, yn), body.String())
		start = to
	}
}

// hunkRange writes a hunk's start and length as diff -u does: a range of
// no lines names the line before it.
func hunkRange(start, n int) string {
	switch n {
	case 0:
		return fmt.Sprintf("%d,0", start)
	case 1:
		return fmt.Sprintf("%d", start+1)
	}
	return fmt.Sprintf("%d,%d", start+1, n)
}
