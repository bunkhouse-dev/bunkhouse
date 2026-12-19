package usernames

import (
	"errors"
	"strings"
	"testing"
)

// spike is the rule spike S8 ran: first initial and family name, letters
// only, and a number on a clash.
const spike = `package usernames

import (
	"strconv"
	"strings"
	"unicode"
)

// Username: first initial plus family name, letters only; a number on a clash.
func Username(email, givenName, familyName string, attempt int) string {
	keep := func(r rune) rune {
		if unicode.IsLetter(r) {
			return unicode.ToLower(r)
		}
		return -1
	}
	u := strings.Map(keep, givenName[:1]+familyName)
	if attempt > 0 {
		u += strconv.Itoa(attempt + 1)
	}
	return u
}
`

func mustCompile(t *testing.T, src string) *Program {
	t.Helper()
	p, err := Compile([]byte(src))
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return p
}

func TestSpikeRule(t *testing.T) {
	p := mustCompile(t, spike)
	for _, c := range []struct {
		given, family string
		attempt       int
		want          string
	}{
		{"Sarah", "Chen", 0, "schen"},
		{"Sarah", "Chen", 1, "schen2"},
		{"Ève", "O'Brien-Lé", 0, "obrienlé"}, // givenName[:1] is half of È
	} {
		got, err := p.Username("x@example.com", c.given, c.family, c.attempt)
		if err != nil || got != c.want {
			t.Errorf("Username(%q, %q, %d) = %q, %v; want %q", c.given, c.family, c.attempt, got, err, c.want)
		}
	}
	// An empty given name is an index out of range: the call fails.
	_, err := p.Username("x@example.com", "", "Chen", 0)
	var re *RuntimeError
	if !errors.As(err, &re) || !strings.Contains(re.Msg, "out of range") || re.Line != 17 {
		t.Errorf("empty given name: %v", err)
	}
}

// body wraps the body of Username in a file.
func body(code string) string {
	return `package usernames

import (
	"strconv"
	"strings"
	"unicode"
)

var _ = strconv.Itoa
var _ = strings.ToLower
var _ = unicode.IsLetter

func Username(email, givenName, familyName string, attempt int) string {
` + code + `
}
`
}

func TestLanguage(t *testing.T) {
	for _, c := range []struct {
		name, src, want string
	}{
		{"local part", `local := strings.Split(email, "@")[0]
	return strings.ToLower(local)`, "sarah.chen"},
		{"for and bytes", `out := ""
	for i := 0; i < len(email); i++ {
		c := email[i]
		if c == '@' { break }
		if c == '.' { continue }
		out += string(rune(c))
	}
	return out`, "SarahChen"},
		{"range string", `n := 0
	for _, r := range givenName { if unicode.IsLetter(r) { n++ } }
	return strconv.Itoa(n)`, "5"},
		{"range int and slice", `var parts []string
	for i := range 3 { parts = append(parts, strconv.Itoa(i)) }
	s := ""
	for i, p := range parts { s += p; if i < len(parts)-1 { s += "," } }
	return s`, "0,1,2"},
		{"switch and fallthrough", `s := ""
	switch attempt {
	case 0:
		s = "zero"
		fallthrough
	case 1:
		s += "+one"
	default:
		s = "other"
	}
	switch {
	case len(s) > 100:
		return "long"
	}
	return s`, "zero+one"},
		{"closures per iteration", `var fs []func() int
	for i := 0; i < 3; i++ { fs = append(fs, func() int { return i }) }
	s := ""
	for _, f := range fs { s += strconv.Itoa(f()) }
	return s`, "012"},
		{"closure counter", `n := 0
	inc := func() { n++ }
	inc(); inc()
	return strconv.Itoa(n)`, "2"},
		{"rune and byte wrap", `var b byte = 250
	b += 10
	var r rune = 'a'
	r = r - 'a' + 'A'
	return strconv.Itoa(int(b)) + string(r)`, "4A"},
		{"slices and copy", `rs := []rune(givenName)
	bs := []byte("xyz")
	n := copy(bs, "ab")
	rs = rs[1:3]
	out := make([]string, 2, 4)
	out[0] = string(rs)
	out[1] = string(bs)
	return out[0] + out[1] + strconv.Itoa(n) + strconv.Itoa(cap(out))`, "arabz24"},
		{"min max and ops", `x := min(7, 3, 9) * max(2, 5)
	x = x % 4 << 2 | 1
	return strconv.Itoa(x) + strconv.Itoa(-x/2) + strconv.Itoa(x&^1)`, "13-612"},
		{"string ops", `s := strings.ReplaceAll(strings.TrimSpace("  a-b-c "), "-", "")
	if strings.HasPrefix(s, "ab") && strings.HasSuffix(s, "c") && strings.Index(s, "b") == 1 {
		return strings.Repeat(s, 2) + strings.ToUpper(strings.Fields(" x y ")[1])
	}
	return "no"`, "abcabcY"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := mustCompile(t, body(c.src))
			got, err := p.Username("Sarah.Chen@example.com", "Sarah", "Chen", 0)
			if err != nil || got != c.want {
				t.Errorf("got %q, %v; want %q", got, err, c.want)
			}
		})
	}
}

func TestHelpersAndGlobals(t *testing.T) {
	src := `package usernames

import "strconv"

const prefix = "u"

var calls int

func split(n int) (q, r int) {
	q, r = n/10, n%10
	return
}

func both(n int) (int, bool) { return n * 2, n > 1 }

func Username(email, givenName, familyName string, attempt int) string {
	calls++
	q, r := split(attempt + 42)
	d, big := both(attempt)
	if !big {
		d = -1
	}
	return prefix + strconv.Itoa(q) + strconv.Itoa(r) + strconv.Itoa(d) + "-" + strconv.Itoa(calls)
}
`
	p := mustCompile(t, src)
	if got, err := p.Username("", "", "", 0); err != nil || got != "u42-1-1" {
		t.Errorf("first call: %q, %v", got, err)
	}
	if got, err := p.Username("", "", "", 3); err != nil || got != "u456-2" {
		t.Errorf("second call: %q, %v", got, err)
	}
}

// TestRefused is check 7: what the file may not do.
func TestRefused(t *testing.T) {
	for _, c := range []struct {
		name, src, want string
	}{
		{"import os", `package usernames
import "os"
func Username(email, givenName, familyName string, attempt int) string { return os.Getenv("HOME") }`, "may import only"},
		{"import unsafe", `package usernames
import "unsafe"
func Username(email, givenName, familyName string, attempt int) string { return "" }
var _ = unsafe.Sizeof(1)`, "may import only"},
		{"another strings function", body(`return strings.Contains(email, "a")`), "Contains"},
		{"wrong package", `package main
func Username(email, givenName, familyName string, attempt int) string { return "" }`, "package usernames"},
		{"no Username", `package usernames
func username(email string) string { return email }`, "no function Username"},
		{"wrong signature", `package usernames
func Username(email, givenName string, attempt int) string { return "" }`, "wrong signature"},
		{"map", body(`m := map[string]int{}
	_ = m
	return ""`), "map"},
		{"struct", body(`var s struct{ a int }
	_ = s
	return ""`), "struct"},
		{"goroutine", body(`go func() {}()
	return ""`), "goroutine"},
		{"defer", body(`defer func() {}()
	return ""`), "defer"},
		{"label", body(`loop:
	for { break loop }
	return ""`), "label"},
		{"pointer", body(`x := 1
	p := &x
	_ = p
	return ""`), "pointer"},
		{"float", body(`f := 1.5
	_ = f
	return ""`), "float64"},
		{"type declaration", `package usernames
type name string
func Username(email, givenName, familyName string, attempt int) string { return "" }`, "type declaration"},
		{"method-free init", `package usernames
func init() {}
func Username(email, givenName, familyName string, attempt int) string { return "" }`, "init"},
		{"builtin print", body(`println(email)
	return ""`), "println"},
		{"array", body(`var a [3]int
	_ = a
	return ""`), "array"},
		{"int64", body(`var x int64
	_ = x
	return ""`), "int64"},
		{"variadic helper", `package usernames
func join(parts ...string) string { return "" }
func Username(email, givenName, familyName string, attempt int) string { return join() }`, "variadic"},
		{"syntax error", `package usernames
func Username(`, "expected"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Compile([]byte(c.src))
			var ps Problems
			if !errors.As(err, &ps) {
				t.Fatalf("Compile: %v; want problems", err)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("Compile: %v; want %q", err, c.want)
			}
			for _, p := range ps {
				if p.Line < 1 || p.Col < 1 {
					t.Errorf("problem without a place: %+v", p)
				}
			}
		})
	}
}

// TestLimits: a slow, deep or greedy function fails its call; the
// interpreter itself carries on.
func TestLimits(t *testing.T) {
	for _, c := range []struct {
		name, src, want string
	}{
		{"endless loop", body(`for { }`), "steps"},
		{"recursion", `package usernames
func f(n int) int { return f(n+1) }
func Username(email, givenName, familyName string, attempt int) string { f(0); return "" }`, "nest deeper"},
		{"string bomb", body(`s := "x"
	for { s += s }`), "bytes"},
		{"repeat bomb", body(`return strings.Repeat("abc", 1<<40)`), "bytes"},
		{"slice bomb", body(`var a [][]string
	for { a = append(a, make([]string, 1<<20)) }`), "bytes"},
		{"panic", body(`panic("no name for " + email)`), `panic: "no name for x@y"`},
		{"divide by zero", body(`return strconv.Itoa(1 / attempt)`), "divide by zero"},
		{"no return", body(`if attempt > 5 { return "" }`), ""},
		{"nil func", body(`var f func() string
	return f()`), "nil function"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, err := Compile([]byte(c.src))
			if err != nil {
				if c.want == "" {
					return // missing return is a compile error in Go
				}
				t.Fatalf("Compile: %v", err)
			}
			p.Limits = Limits{Steps: 2_000_000, Alloc: 16 << 20, Depth: 200}
			_, err = p.Username("x@y", "a", "b", 0)
			var re *RuntimeError
			if !errors.As(err, &re) || !strings.Contains(re.Msg, c.want) {
				t.Errorf("Username: %v; want a runtime error with %q", err, c.want)
			}
		})
	}
}
