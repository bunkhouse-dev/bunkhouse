package textdiff

import (
	"fmt"
	"strings"
	"testing"
)

func TestUnified(t *testing.T) {
	numbered := func(from, to int, extra ...string) string {
		var b strings.Builder
		for i := from; i <= to; i++ {
			fmt.Fprintf(&b, "%d\n", i)
		}
		for _, e := range extra {
			b.WriteString(e)
		}
		return b.String()
	}
	cases := []struct {
		name, old, new, want string
	}{
		{"equal", "a\n", "a\n", ""},
		{"from nothing", "", "a\nb\n", "--- a\n+++ b\n@@ -0,0 +1,2 @@\n+a\n+b\n"},
		{"to nothing", "a\n", "", "--- a\n+++ b\n@@ -1 +0,0 @@\n-a\n"},
		{"one line changed", "a\nb\nc\n", "a\nB\nc\n", "--- a\n+++ b\n@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n"},
		{"no newline at the end", "a\nb", "a\nb\n", "--- a\n+++ b\n@@ -1,2 +1,2 @@\n a\n-b\n\\ No newline at end of file\n+b\n"},
		{"two hunks", numbered(1, 20), strings.Replace(strings.Replace(numbered(1, 20), "2\n", "two\n", 1), "18\n", "eighteen\n", 1),
			"--- a\n+++ b\n@@ -1,5 +1,5 @@\n 1\n-2\n+two\n 3\n 4\n 5\n@@ -15,6 +15,6 @@\n 15\n 16\n 17\n-18\n+eighteen\n 19\n 20\n"},
		{"changes 6 lines apart are one hunk", numbered(1, 12), strings.Replace(strings.Replace(numbered(1, 12), "2\n", "x\n", 1), "9\n", "y\n", 1),
			"--- a\n+++ b\n@@ -1,12 +1,12 @@\n 1\n-2\n+x\n 3\n 4\n 5\n 6\n 7\n 8\n-9\n+y\n 10\n 11\n 12\n"},
		{"an insertion in the middle", numbered(1, 10), numbered(1, 5, "new\n") + numbered(6, 10),
			"--- a\n+++ b\n@@ -3,6 +3,7 @@\n 3\n 4\n 5\n+new\n 6\n 7\n 8\n"},
	}
	for _, c := range cases {
		if got := Unified("a", "b", []byte(c.old), []byte(c.new)); got != c.want {
			t.Errorf("%s:\n%s\nwant\n%s", c.name, got, c.want)
		}
	}
}

// Texts that differ everywhere still give a correct diff, quickly.
func TestUnifiedLarge(t *testing.T) {
	var a, b strings.Builder
	for i := range 5000 {
		fmt.Fprintf(&a, "a%d\n", i)
		fmt.Fprintf(&b, "b%d\n", i)
	}
	got := Unified("a", "b", []byte(a.String()), []byte(b.String()))
	if strings.Count(got, "\n-a") != 5000 || strings.Count(got, "\n+b") != 5000 || !strings.HasPrefix(got, "--- a\n+++ b\n@@ -1,5000 +1,5000 @@\n") {
		t.Errorf("%.200s", got)
	}
}

// Applying the script to the old text gives the new one.
func TestUnifiedRoundTrip(t *testing.T) {
	texts := []string{"", "a\n", "a\nb\nc\n", "b\nc\nd\n", "x\na\ny\nc\n", "c\nb\na\n", "a\na\na\nb\n"}
	for _, old := range texts {
		for _, new := range texts {
			a, b := lines([]byte(old)), lines([]byte(new))
			var out []string
			for _, o := range edits(a, b) {
				switch o.kind {
				case ' ':
					if a[o.i] != b[o.j] {
						t.Fatalf("%q -> %q: kept line %d is not line %d", old, new, o.i, o.j)
					}
					out = append(out, a[o.i])
				case '+':
					out = append(out, b[o.j])
				}
			}
			if strings.Join(out, "") != new {
				t.Errorf("%q -> %q gives %q", old, new, strings.Join(out, ""))
			}
		}
	}
}
