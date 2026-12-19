package usernames

import (
	"go/ast"
	"go/token"
	"go/types"
)

// validator refuses whatever is outside the subset of Go the interpreter
// runs. C1: "Functions declared at the top level, constants and variables;
// the types bool, int, rune, byte and string, slices of them, and
// functions; if, for (with range over a string, a slice or an integer),
// switch, break, continue, return, assignments and function literals; the
// builtins len, cap, append, copy, make of a slice, min, max and panic; and
// conversions among those types. Maps, structs, arrays, pointers, methods,
// type declarations, generics, goroutines, channels, defer, goto and labels
// are outside it. So is any other integer type."
type validator struct {
	fset *token.FileSet
	info *types.Info
	add  func(pos token.Pos, format string, args ...any)
}

// builtins are the builtins the interpreter runs.
var builtins = map[string]bool{
	"len": true, "cap": true, "append": true, "copy": true, "make": true,
	"min": true, "max": true, "panic": true,
}

func (v *validator) file(f *ast.File) {
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.GenDecl:
			if d.Tok == token.TYPE {
				v.add(d.Pos(), "a type declaration is outside the subset of Go that the interpreter runs")
				continue
			}
		case *ast.FuncDecl:
			switch {
			case d.Recv != nil:
				v.add(d.Pos(), "a method is outside the subset of Go that the interpreter runs")
				continue
			case d.Type.TypeParams != nil:
				v.add(d.Pos(), "a generic function is outside the subset of Go that the interpreter runs")
				continue
			case d.Name.Name == "init":
				v.add(d.Pos(), "an init function is outside the subset of Go that the interpreter runs")
				continue
			case d.Body == nil:
				v.add(d.Pos(), "a function without a body is outside the subset of Go that the interpreter runs")
				continue
			}
		}
		ast.Inspect(d, v.node)
	}
}

// node refuses a node outside the subset, and the type of every
// expression outside it.
func (v *validator) node(n ast.Node) bool {
	if n == nil {
		return false
	}
	outside := func(what string) bool {
		v.add(n.Pos(), "%s is outside the subset of Go that the interpreter runs", what)
		return false
	}
	switch n := n.(type) {
	case *ast.GoStmt:
		return outside("a goroutine")
	case *ast.DeferStmt:
		return outside("defer")
	case *ast.SelectStmt, *ast.SendStmt:
		return outside("a channel")
	case *ast.LabeledStmt:
		return outside("a label")
	case *ast.BranchStmt:
		if n.Tok == token.GOTO {
			return outside("goto")
		}
		if n.Label != nil {
			return outside("a label")
		}
	case *ast.TypeSwitchStmt, *ast.TypeAssertExpr:
		return outside("a type switch or assertion")
	case *ast.StarExpr:
		return outside("a pointer")
	case *ast.UnaryExpr:
		if n.Op == token.AND || n.Op == token.ARROW {
			return outside("a pointer or channel")
		}
	case *ast.MapType:
		return outside("a map")
	case *ast.StructType:
		return outside("a struct")
	case *ast.InterfaceType:
		return outside("an interface")
	case *ast.ChanType:
		return outside("a channel")
	case *ast.Ellipsis:
		return outside("a variadic function or an array of inferred length")
	case *ast.ArrayType:
		if n.Len != nil {
			return outside("an array")
		}
	case *ast.KeyValueExpr:
		return outside("a keyed element")
	case *ast.IndexListExpr:
		return outside("a generic instantiation")
	case *ast.SliceExpr:
		if n.Slice3 {
			return outside("a three-index slice")
		}
	case *ast.FuncType:
		if n.TypeParams != nil {
			return outside("a generic function")
		}
	case *ast.GenDecl:
		if n.Tok == token.TYPE {
			return outside("a type declaration")
		}
	case *ast.RangeStmt:
		if t := v.info.TypeOf(n.X); t != nil {
			switch u := t.Underlying().(type) {
			case *types.Basic:
				if u.Info()&(types.IsString|types.IsInteger) == 0 {
					return outside("range over " + t.String())
				}
			case *types.Slice:
			default:
				return outside("range over " + t.String())
			}
		}
	case *ast.Ident:
		switch obj := v.info.Uses[n].(type) {
		case *types.Builtin:
			if !builtins[obj.Name()] {
				return outside("the builtin " + obj.Name())
			}
			return false
		case *types.TypeName:
			if !allowedType(obj.Type()) {
				return outside("the type " + obj.Name())
			}
		}
	case *ast.CompositeLit:
		if t := v.info.TypeOf(n); t != nil {
			if _, ok := t.Underlying().(*types.Slice); !ok {
				return outside("a composite literal of " + t.String())
			}
		}
	}
	if e, ok := n.(ast.Expr); ok {
		if tv, ok := v.info.Types[e]; ok && !tv.IsBuiltin() && !tv.IsVoid() {
			if tv.Value == nil && !allowedType(tv.Type) {
				return outside("the type " + tv.Type.String())
			}
		}
	}
	return true
}

// allowedType reports whether t is a type the interpreter runs: bool, int,
// rune, byte, string, slices of them, functions of them, and the untyped
// constants and nil.
func allowedType(t types.Type) bool {
	switch t := t.(type) {
	case *types.Basic:
		switch t.Kind() {
		case types.Bool, types.Int, types.Int32, types.Uint8, types.String,
			types.UntypedBool, types.UntypedInt, types.UntypedRune, types.UntypedString, types.UntypedNil:
			return true
		}
		return false
	case *types.Alias:
		return allowedType(types.Unalias(t))
	case *types.Slice:
		return allowedType(t.Elem())
	case *types.Signature:
		if t.Recv() != nil || t.TypeParams() != nil || t.Variadic() {
			return false
		}
		return allowedType(t.Params()) && allowedType(t.Results())
	case *types.Tuple:
		for i := range t.Len() {
			if !allowedType(t.At(i).Type()) {
				return false
			}
		}
		return true
	}
	return false
}
