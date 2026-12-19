// Package usernames reads and runs usernames.go, the username function of
// the policy directory (C1, "usernames.go").
//
// "The sync job interprets this file. It is never compiled into anything
// and nothing else runs it." Compile parses the file with go/parser and
// type-checks it with go/types against three stand-in packages, strings,
// unicode and strconv, that hold only the 15 functions C1 lists: "The
// identifiers it can reach are Go's builtins and these 15 functions". Any
// other import, and any other function of those packages, is a type error.
// Compile then refuses whatever is outside the subset of Go that the
// interpreter runs ("The interpreter runs a subset of Go"), so that a file
// that passes check 7 can be run.
//
// Program.Username runs the function by walking the syntax tree. It reaches
// nothing outside the interpreter: no file, no network, no environment and
// no clock, because nothing here offers them. It counts steps, bytes
// allocated and call depth, so that a run in the same process ends; the
// sync job also runs it in a child process with C1's time and memory
// limits (internal/dirsync), which "protect the job from a slow or greedy
// function. They are not a security boundary."
//
// It is CLI-only, like everything under internal/policy.
package usernames

import (
	"cmp"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"go/types"
	"slices"
	"strings"
)

// File is the name of the file in the policy directory.
const File = "usernames.go"

// FuncName is the function the sync job calls.
const FuncName = "Username"

// Problem is one thing wrong with the file, at a line and column.
type Problem struct {
	Line, Col int
	Msg       string
}

func (p Problem) Error() string { return fmt.Sprintf("%s:%d:%d: %s", File, p.Line, p.Col, p.Msg) }

// Problems is every problem Compile found, in order of place.
type Problems []Problem

func (ps Problems) Error() string {
	var lines []string
	for _, p := range ps {
		lines = append(lines, p.Error())
	}
	return strings.Join(lines, "\n")
}

// maxProblems is the most problems Compile reports.
const maxProblems = 20

// Program is a compiled usernames.go.
type Program struct {
	fset    *token.FileSet
	file    *ast.File
	info    *types.Info
	pkg     *types.Package
	funcs   map[*types.Func]*ast.FuncDecl
	entry   *ast.FuncDecl
	globals map[*types.Var]*cell
	inited  bool

	// Limits bound each call of Username. Compile sets DefaultLimits.
	Limits Limits
}

// Compile parses and checks src as usernames.go. It returns the problems
// found, as Problems, when there is any.
func Compile(src []byte) (*Program, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, File, src, parser.SkipObjectResolution)
	if err != nil {
		var list scanner.ErrorList
		if !errors.As(err, &list) || len(list) == 0 {
			return nil, Problems{{Line: 1, Col: 1, Msg: err.Error()}}
		}
		var out Problems
		for _, e := range list[:min(len(list), maxProblems)] {
			out = append(out, Problem{Line: e.Pos.Line, Col: e.Pos.Column, Msg: e.Msg})
		}
		return nil, out
	}
	var problems Problems
	add := func(pos token.Pos, format string, args ...any) {
		at := fset.Position(pos)
		problems = append(problems, Problem{Line: at.Line, Col: at.Column, Msg: fmt.Sprintf(format, args...)})
	}
	if file.Name.Name != "usernames" {
		add(file.Name.Pos(), "the package is %s: usernames.go is package usernames", file.Name.Name)
	}
	for _, imp := range file.Imports {
		path := strings.Trim(imp.Path.Value, "`\"")
		if _, ok := allowed[path]; !ok {
			add(imp.Path.Pos(), "imports %q: usernames.go may import only strings, unicode and strconv", path)
		}
		if imp.Name != nil && (imp.Name.Name == "." || imp.Name.Name == "_") {
			add(imp.Name.Pos(), "imports %q as %s: import it by its name", path, imp.Name.Name)
		}
	}
	info := &types.Info{
		Types:     map[ast.Expr]types.TypeAndValue{},
		Defs:      map[*ast.Ident]types.Object{},
		Uses:      map[*ast.Ident]types.Object{},
		Implicits: map[ast.Node]types.Object{},
	}
	conf := types.Config{
		Importer: importer{},
		Error: func(err error) {
			// An import outside the three is reported above, in plainer
			// words.
			if te, ok := err.(types.Error); ok && !strings.HasPrefix(te.Msg, "could not import") {
				add(te.Pos, "%s", te.Msg)
			}
		},
	}
	pkg, _ := conf.Check("usernames", fset, []*ast.File{file}, info)
	if len(problems) == 0 {
		v := &validator{fset: fset, info: info, add: add}
		v.file(file)
	}
	p := &Program{fset: fset, file: file, info: info, pkg: pkg, funcs: map[*types.Func]*ast.FuncDecl{}, Limits: DefaultLimits}
	if len(problems) == 0 {
		for _, d := range file.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok {
				if fn, ok := info.Defs[fd.Name].(*types.Func); ok {
					p.funcs[fn] = fd
				}
				if fd.Name.Name == FuncName {
					p.entry = fd
				}
			}
		}
		if p.entry == nil {
			add(file.Name.Pos(), "there is no function %s: usernames.go declares func %s(email, givenName, familyName string, attempt int) string", FuncName, FuncName)
		} else if !entrySignature(info.Defs[p.entry.Name]) {
			add(p.entry.Name.Pos(), "%s has the wrong signature: it is func %s(email, givenName, familyName string, attempt int) string", FuncName, FuncName)
		}
	}
	if len(problems) > 0 {
		slices.SortStableFunc(problems, func(a, b Problem) int {
			return cmp.Or(cmp.Compare(a.Line, b.Line), cmp.Compare(a.Col, b.Col))
		})
		problems = slices.CompactFunc(problems, func(a, b Problem) bool { return a == b })
		if len(problems) > maxProblems {
			problems = problems[:maxProblems]
		}
		return nil, problems
	}
	return p, nil
}

// entrySignature reports whether obj is func(string, string, string, int)
// string.
func entrySignature(obj types.Object) bool {
	sig, ok := obj.Type().(*types.Signature)
	if !ok || sig.Variadic() || sig.Params().Len() != 4 || sig.Results().Len() != 1 {
		return false
	}
	want := []types.BasicKind{types.String, types.String, types.String, types.Int}
	for i, k := range want {
		if b, ok := sig.Params().At(i).Type().(*types.Basic); !ok || b.Kind() != k {
			return false
		}
	}
	b, ok := sig.Results().At(0).Type().(*types.Basic)
	return ok && b.Kind() == types.String
}

// The 15 functions, by package. C1: "strings.ToLower, strings.ToUpper,
// strings.TrimSpace, strings.Split, strings.Fields, strings.Map,
// strings.ReplaceAll, strings.HasPrefix, strings.HasSuffix, strings.Index,
// strings.Repeat, unicode.IsLetter, unicode.IsDigit, unicode.ToLower and
// strconv.Itoa. Nothing else from those packages is reachable."
var allowed = map[string]map[string]*types.Signature{}

func init() {
	str, rn, in, bo := types.Typ[types.String], types.Universe.Lookup("rune").Type(), types.Typ[types.Int], types.Typ[types.Bool]
	strs := types.NewSlice(str)
	sig := func(results []types.Type, params ...types.Type) *types.Signature {
		var ps, rs []*types.Var
		for _, t := range params {
			ps = append(ps, types.NewParam(token.NoPos, nil, "", t))
		}
		for _, t := range results {
			rs = append(rs, types.NewParam(token.NoPos, nil, "", t))
		}
		return types.NewSignatureType(nil, nil, nil, types.NewTuple(ps...), types.NewTuple(rs...), false)
	}
	one := func(t types.Type) []types.Type { return []types.Type{t} }
	allowed["strings"] = map[string]*types.Signature{
		"ToLower":    sig(one(str), str),
		"ToUpper":    sig(one(str), str),
		"TrimSpace":  sig(one(str), str),
		"Split":      sig(one(strs), str, str),
		"Fields":     sig(one(strs), str),
		"Map":        sig(one(str), sig(one(rn), rn), str),
		"ReplaceAll": sig(one(str), str, str, str),
		"HasPrefix":  sig(one(bo), str, str),
		"HasSuffix":  sig(one(bo), str, str),
		"Index":      sig(one(in), str, str),
		"Repeat":     sig(one(str), str, in),
	}
	allowed["unicode"] = map[string]*types.Signature{
		"IsLetter": sig(one(bo), rn),
		"IsDigit":  sig(one(bo), rn),
		"ToLower":  sig(one(rn), rn),
	}
	allowed["strconv"] = map[string]*types.Signature{
		"Itoa": sig(one(str), in),
	}
}

// importer gives the type checker the three stand-in packages, and refuses
// every other import.
type importer struct{}

func (importer) Import(path string) (*types.Package, error) {
	funcs, ok := allowed[path]
	if !ok {
		return nil, fmt.Errorf("usernames.go may import only strings, unicode and strconv")
	}
	pkg := types.NewPackage(path, path)
	for name, sig := range funcs {
		pkg.Scope().Insert(types.NewFunc(token.NoPos, pkg, name, sig))
	}
	pkg.MarkComplete()
	return pkg, nil
}
