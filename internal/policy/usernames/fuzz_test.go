package usernames

import (
	"errors"
	"testing"
)

// FuzzCompileAndRun: whatever the file and the arguments, Compile and
// Username return; neither panics, and a call ends within its limits.
func FuzzCompileAndRun(f *testing.F) {
	f.Add(spike, "sarah@example.com", "Sarah", "Chen", 0)
	f.Add(spike, "", "", "", 99)
	f.Add(body(`s := ""
	for i, r := range givenName + familyName { if i%2 == 0 { s += string(r) } }
	return s`), "a@b", "Zoë", "Ünal", 3)
	f.Add(body(`rs := []rune(email)
	for i := len(rs)-1; i >= 0; i-- { if rs[i] == '@' { return string(rs[:i]) } }
	return strings.Map(func(r rune) rune { return r + 1 }, email)`), "x@y", "", "", 1)
	f.Add(body(`b := []byte(email)
	b = append(b, givenName...)
	return string(b[attempt%len(b):])`), "q@r", "s", "t", 2)
	f.Fuzz(func(t *testing.T, src, email, given, family string, attempt int) {
		p, err := Compile([]byte(src))
		if err != nil {
			var ps Problems
			if !errors.As(err, &ps) || len(ps) == 0 {
				t.Fatalf("Compile returned %T %v, not Problems", err, err)
			}
			return
		}
		p.Limits = Limits{Steps: 200_000, Alloc: 4 << 20, Depth: 100}
		_, err = p.Username(email, given, family, attempt)
		var re *RuntimeError
		if err != nil && !errors.As(err, &re) {
			t.Fatalf("Username returned %T %v, not a RuntimeError", err, err)
		}
	})
}
