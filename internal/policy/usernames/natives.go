package usernames

import (
	"go/token"
	"go/types"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// nativeFunc returns one of the 15 functions as a closure that calls the
// standard library. Every string or slice it makes counts against the
// call's limit.
func nativeFunc(fn *types.Func) *closure {
	sig := fn.Type().(*types.Signature)
	str := func(v value) string { return v.(string) }
	rn := func(v value) rune { return rune(v.(int64)) }
	strOut := func(r *run, s string) []value {
		r.use(token.NoPos, int64(len(s)))
		return []value{s}
	}
	listOut := func(r *run, list []string) []value {
		out := make([]value, len(list))
		r.use(token.NoPos, int64(len(list))*16)
		for i, s := range list {
			out[i] = s
		}
		return []value{out}
	}
	var native func(r *run, a []value) []value
	switch fn.Pkg().Path() + "." + fn.Name() {
	case "strings.ToLower":
		native = func(r *run, a []value) []value { return strOut(r, strings.ToLower(str(a[0]))) }
	case "strings.ToUpper":
		native = func(r *run, a []value) []value { return strOut(r, strings.ToUpper(str(a[0]))) }
	case "strings.TrimSpace":
		native = func(r *run, a []value) []value { return []value{strings.TrimSpace(str(a[0]))} }
	case "strings.Split":
		native = func(r *run, a []value) []value { return listOut(r, strings.Split(str(a[0]), str(a[1]))) }
	case "strings.Fields":
		native = func(r *run, a []value) []value { return listOut(r, strings.Fields(str(a[0]))) }
	case "strings.ReplaceAll":
		native = func(r *run, a []value) []value {
			s, old, repl := str(a[0]), str(a[1]), str(a[2])
			// Count the result before making it: with an empty old string
			// it can be far longer than s.
			n := strings.Count(s, old)
			r.use(token.NoPos, int64(len(s))+int64(n)*int64(len(repl)))
			return []value{strings.ReplaceAll(s, old, repl)}
		}
	case "strings.HasPrefix":
		native = func(r *run, a []value) []value { return []value{strings.HasPrefix(str(a[0]), str(a[1]))} }
	case "strings.HasSuffix":
		native = func(r *run, a []value) []value { return []value{strings.HasSuffix(str(a[0]), str(a[1]))} }
	case "strings.Index":
		native = func(r *run, a []value) []value { return []value{int64(strings.Index(str(a[0]), str(a[1])))} }
	case "strings.Repeat":
		native = func(r *run, a []value) []value {
			s, n := str(a[0]), a[1].(int64)
			if n < 0 {
				r.fail(token.NoPos, "panic: strings: negative Repeat count")
			}
			if len(s) > 0 && n > r.p.Limits.Alloc/int64(len(s)) {
				r.use(token.NoPos, r.p.Limits.Alloc+1)
			}
			r.use(token.NoPos, int64(len(s))*n)
			return []value{strings.Repeat(s, int(n))}
		}
	case "strings.Map":
		native = func(r *run, a []value) []value {
			mapping, _ := a[0].(*closure)
			s := str(a[1])
			var b strings.Builder
			for _, c := range s {
				r.step(token.NoPos)
				out := rune(r.call(token.NoPos, mapping, []value{int64(c)})[0].(int64))
				if out >= 0 {
					if !utf8.ValidRune(out) {
						out = utf8.RuneError
					}
					r.use(token.NoPos, int64(utf8.RuneLen(out)))
					b.WriteRune(out)
				}
			}
			return []value{b.String()}
		}
	case "unicode.IsLetter":
		native = func(r *run, a []value) []value { return []value{unicode.IsLetter(rn(a[0]))} }
	case "unicode.IsDigit":
		native = func(r *run, a []value) []value { return []value{unicode.IsDigit(rn(a[0]))} }
	case "unicode.ToLower":
		native = func(r *run, a []value) []value { return []value{int64(unicode.ToLower(rn(a[0])))} }
	case "strconv.Itoa":
		native = func(r *run, a []value) []value { return []value{strconv.Itoa(int(a[0].(int64)))} }
	default:
		// Compile allows no other function; reaching one is a bug in
		// this package, and the call fails rather than doing anything.
		native = func(r *run, a []value) []value {
			r.fail(token.NoPos, "%s.%s is not one of the 15 functions", fn.Pkg().Path(), fn.Name())
			return nil
		}
	}
	return &closure{typ: sig, native: native}
}
