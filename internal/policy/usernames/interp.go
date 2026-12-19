package usernames

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"strings"
	"unicode/utf8"
)

// Limits bound one call of Username in the interpreter.
type Limits struct {
	// Steps is the most statements and expressions it evaluates.
	Steps int64

	// Alloc is the most bytes of strings and slice elements it makes, in
	// all. A slice element counts as 16 bytes.
	Alloc int64

	// Depth is the deepest the calls may nest.
	Depth int
}

// DefaultLimits are the limits of a call. They are far above what a
// username rule needs and keep a run well inside C1's 2 seconds and 1.5 GB.
var DefaultLimits = Limits{Steps: 20_000_000, Alloc: 256 << 20, Depth: 1000}

// RuntimeError is a call that failed: a panic of the function, an index out
// of range, a division by zero, or a limit reached.
type RuntimeError struct {
	Line, Col int
	Msg       string
}

func (e *RuntimeError) Error() string {
	if e.Line == 0 {
		return e.Msg
	}
	return fmt.Sprintf("%s:%d:%d: %s", File, e.Line, e.Col, e.Msg)
}

// Values in the interpreter: int64 for every integer type, string, bool,
// []value for a slice (nil for a nil slice), and *closure for a function
// (nil for a nil function). A Go slice of values gives the interpreter Go's
// own sharing of backing arrays, append and slicing.
type value = any

type cell struct{ v value }

// closure is a function value: a declared function, or a literal with the
// cells it captured.
type closure struct {
	typ      *types.Signature
	params   *ast.FieldList
	results  *ast.FieldList
	body     *ast.BlockStmt
	captured map[*types.Var]*cell
	native   func(r *run, args []value) []value
}

// run is one call of Username.
type run struct {
	p     *Program
	steps int64
	alloc int64
	depth int
}

// fail stops the call with a RuntimeError at pos.
func (r *run) fail(pos token.Pos, format string, args ...any) {
	e := &RuntimeError{Msg: fmt.Sprintf(format, args...)}
	if pos.IsValid() {
		at := r.p.fset.Position(pos)
		e.Line, e.Col = at.Line, at.Column
	}
	panic(e)
}

func (r *run) step(pos token.Pos) {
	r.steps++
	if r.steps > r.p.Limits.Steps {
		r.fail(pos, "the function took more than %d steps", r.p.Limits.Steps)
	}
}

// use counts n bytes made.
func (r *run) use(pos token.Pos, n int64) {
	r.alloc += n
	if n < 0 || r.alloc > r.p.Limits.Alloc {
		r.fail(pos, "the function made more than %d bytes of strings and slices", r.p.Limits.Alloc)
	}
}

// Username calls the function. It returns a *RuntimeError when the call
// fails.
func (p *Program) Username(email, givenName, familyName string, attempt int) (name string, err error) {
	r := &run{p: p}
	defer func() {
		if v := recover(); v != nil {
			e, ok := v.(*RuntimeError)
			if !ok {
				panic(v)
			}
			name, err = "", e
		}
	}()
	if !p.inited {
		p.globals = map[*types.Var]*cell{}
		p.inited = true
		r.initGlobals()
	}
	fn := r.declared(p.info.Defs[p.entry.Name].(*types.Func))
	out := r.call(p.entry.Pos(), fn, []value{email, givenName, familyName, int64(attempt)})
	return out[0].(string), nil
}

// initGlobals sets the package's variables, in the order the type checker
// found. Variables without an initialiser are zero.
func (r *run) initGlobals() {
	scope := r.p.pkg.Scope()
	for _, name := range scope.Names() {
		if v, ok := scope.Lookup(name).(*types.Var); ok {
			r.p.globals[v] = &cell{zero(v.Type())}
		}
	}
	f := &frame{vars: map[*types.Var]*cell{}}
	for _, init := range r.p.info.InitOrder {
		vals := r.evalMulti(f, []ast.Expr{init.Rhs}, len(init.Lhs))
		for i, v := range init.Lhs {
			if v.Name() != "_" {
				r.p.globals[v].v = vals[i]
			}
		}
	}
}

// frame is the variables of one call.
type frame struct {
	vars    map[*types.Var]*cell
	results []*types.Var
	ret     []value
}

func (r *run) lookup(f *frame, v *types.Var, pos token.Pos) *cell {
	if c, ok := f.vars[v]; ok {
		return c
	}
	if c, ok := r.p.globals[v]; ok {
		return c
	}
	r.fail(pos, "internal error: the variable %s has no value", v.Name())
	return nil
}

// define makes a new variable in f.
func (f *frame) define(v *types.Var, val value) {
	f.vars[v] = &cell{val}
}

// declared returns the closure of a declared function.
func (r *run) declared(fn *types.Func) *closure {
	if fn.Pkg() != nil && fn.Pkg() != r.p.pkg {
		return nativeFunc(fn)
	}
	d := r.p.funcs[fn]
	return &closure{typ: fn.Type().(*types.Signature), params: d.Type.Params, results: d.Type.Results, body: d.Body}
}

// call runs a function with its arguments and returns its results.
func (r *run) call(pos token.Pos, fn *closure, args []value) []value {
	if fn == nil {
		r.fail(pos, "call of a nil function")
	}
	if fn.native != nil {
		return fn.native(r, args)
	}
	r.depth++
	if r.depth > r.p.Limits.Depth {
		r.fail(pos, "the calls nest deeper than %d", r.p.Limits.Depth)
	}
	defer func() { r.depth-- }()
	f := &frame{vars: make(map[*types.Var]*cell, len(fn.captured)+4)}
	for v, c := range fn.captured {
		f.vars[v] = c
	}
	i := 0
	for _, field := range fn.params.List {
		if len(field.Names) == 0 {
			i++
			continue
		}
		for _, name := range field.Names {
			if v, ok := r.p.info.Defs[name].(*types.Var); ok {
				f.define(v, args[i])
			}
			i++
		}
	}
	if fn.results != nil {
		for _, field := range fn.results.List {
			for _, name := range field.Names {
				if v, ok := r.p.info.Defs[name].(*types.Var); ok {
					f.define(v, zero(v.Type()))
					f.results = append(f.results, v)
				}
			}
		}
	}
	switch r.block(f, fn.body.List) {
	case ctlReturn:
		return f.ret
	}
	if fn.typ.Results().Len() > 0 {
		r.fail(fn.body.Rbrace, "the function ended without a return")
	}
	return nil
}

// ctl is how a statement ends.
type ctl int

const (
	ctlNext ctl = iota
	ctlBreak
	ctlContinue
	ctlReturn
	ctlFallthrough
)

func (r *run) block(f *frame, list []ast.Stmt) ctl {
	for _, s := range list {
		if c := r.stmt(f, s); c != ctlNext {
			return c
		}
	}
	return ctlNext
}

func (r *run) stmt(f *frame, s ast.Stmt) ctl {
	r.step(s.Pos())
	switch s := s.(type) {
	case *ast.EmptyStmt:
	case *ast.BlockStmt:
		return r.block(f, s.List)
	case *ast.ExprStmt:
		r.evalMulti(f, []ast.Expr{s.X}, -1)
	case *ast.DeclStmt:
		r.decl(f, s.Decl.(*ast.GenDecl))
	case *ast.AssignStmt:
		r.assign(f, s)
	case *ast.IncDecStmt:
		c := r.place(f, s.X)
		v := c.get().(int64)
		if s.Tok == token.INC {
			v++
		} else {
			v--
		}
		c.set(wrap(r.p.info.TypeOf(s.X), v))
	case *ast.IfStmt:
		if s.Init != nil {
			if c := r.stmt(f, s.Init); c != ctlNext {
				return c
			}
		}
		if r.eval(f, s.Cond).(bool) {
			return r.block(f, s.Body.List)
		} else if s.Else != nil {
			return r.stmt(f, s.Else)
		}
	case *ast.ForStmt:
		return r.forStmt(f, s)
	case *ast.RangeStmt:
		return r.rangeStmt(f, s)
	case *ast.SwitchStmt:
		return r.switchStmt(f, s)
	case *ast.BranchStmt:
		switch s.Tok {
		case token.BREAK:
			return ctlBreak
		case token.CONTINUE:
			return ctlContinue
		case token.FALLTHROUGH:
			return ctlFallthrough
		}
		r.fail(s.Pos(), "%s is outside the subset", s.Tok)
	case *ast.ReturnStmt:
		switch {
		case len(s.Results) == 0:
			f.ret = make([]value, len(f.results))
			for i, v := range f.results {
				f.ret[i] = f.vars[v].v
			}
		default:
			n := len(s.Results)
			if n == 1 {
				if t, ok := r.p.info.TypeOf(s.Results[0]).(*types.Tuple); ok {
					n = t.Len()
				}
			}
			f.ret = r.evalMulti(f, s.Results, n)
		}
		return ctlReturn
	default:
		r.fail(s.Pos(), "this statement is outside the subset")
	}
	return ctlNext
}

func (r *run) decl(f *frame, d *ast.GenDecl) {
	if d.Tok != token.VAR {
		// Constants are folded by the type checker.
		return
	}
	for _, spec := range d.Specs {
		vs := spec.(*ast.ValueSpec)
		var vals []value
		if len(vs.Values) > 0 {
			vals = r.evalMulti(f, vs.Values, len(vs.Names))
		}
		for i, name := range vs.Names {
			v, ok := r.p.info.Defs[name].(*types.Var)
			if !ok {
				continue
			}
			if vals != nil {
				f.define(v, vals[i])
			} else {
				f.define(v, zero(v.Type()))
			}
		}
	}
}

// place is somewhere a value is stored: a variable or a slice element.
type place struct {
	c     *cell
	slice []value
	index int64
	blank bool
}

func (p place) get() value {
	if p.c != nil {
		return p.c.v
	}
	return p.slice[p.index]
}

func (p place) set(v value) {
	switch {
	case p.blank:
	case p.c != nil:
		p.c.v = v
	default:
		p.slice[p.index] = v
	}
}

func (r *run) place(f *frame, e ast.Expr) place {
	switch e := ast.Unparen(e).(type) {
	case *ast.Ident:
		if e.Name == "_" {
			return place{blank: true}
		}
		v, ok := r.p.info.Uses[e].(*types.Var)
		if !ok {
			v, ok = r.p.info.Defs[e].(*types.Var)
		}
		if !ok {
			r.fail(e.Pos(), "cannot assign to %s", e.Name)
		}
		return place{c: r.lookup(f, v, e.Pos())}
	case *ast.IndexExpr:
		s, _ := r.eval(f, e.X).([]value)
		i := r.eval(f, e.Index).(int64)
		if i < 0 || i >= int64(len(s)) {
			r.fail(e.Index.Pos(), "index %d out of range [0:%d]", i, len(s))
		}
		return place{slice: s, index: i}
	}
	r.fail(e.Pos(), "cannot assign to this expression")
	return place{}
}

func (r *run) assign(f *frame, s *ast.AssignStmt) {
	switch s.Tok {
	case token.DEFINE:
		vals := r.evalMulti(f, s.Rhs, len(s.Lhs))
		for i, lhs := range s.Lhs {
			id := lhs.(*ast.Ident)
			if id.Name == "_" {
				continue
			}
			if v, ok := r.p.info.Defs[id].(*types.Var); ok && v != nil {
				f.define(v, vals[i])
				continue
			}
			r.place(f, id).set(vals[i])
		}
	case token.ASSIGN:
		places := make([]place, len(s.Lhs))
		for i, lhs := range s.Lhs {
			places[i] = r.place(f, lhs)
		}
		vals := r.evalMulti(f, s.Rhs, len(s.Lhs))
		for i, p := range places {
			p.set(vals[i])
		}
	default:
		p := r.place(f, s.Lhs[0])
		op := map[token.Token]token.Token{
			token.ADD_ASSIGN: token.ADD, token.SUB_ASSIGN: token.SUB, token.MUL_ASSIGN: token.MUL,
			token.QUO_ASSIGN: token.QUO, token.REM_ASSIGN: token.REM, token.AND_ASSIGN: token.AND,
			token.OR_ASSIGN: token.OR, token.XOR_ASSIGN: token.XOR, token.SHL_ASSIGN: token.SHL,
			token.SHR_ASSIGN: token.SHR, token.AND_NOT_ASSIGN: token.AND_NOT,
		}[s.Tok]
		y := r.eval(f, s.Rhs[0])
		p.set(r.binary(s.Pos(), op, r.p.info.TypeOf(s.Lhs[0]), p.get(), y))
	}
}

func (r *run) forStmt(f *frame, s *ast.ForStmt) ctl {
	if s.Init != nil {
		r.stmt(f, s.Init)
	}
	// The variables the init statement declares: each iteration has its
	// own copy of them, as in Go 1.22 and later.
	var loopVars []*types.Var
	if a, ok := s.Init.(*ast.AssignStmt); ok && a.Tok == token.DEFINE {
		for _, lhs := range a.Lhs {
			if v, ok := r.p.info.Defs[lhs.(*ast.Ident)].(*types.Var); ok && v != nil {
				loopVars = append(loopVars, v)
			}
		}
	}
	for {
		r.step(s.Pos())
		if s.Cond != nil && !r.eval(f, s.Cond).(bool) {
			return ctlNext
		}
		switch r.block(f, s.Body.List) {
		case ctlBreak:
			return ctlNext
		case ctlReturn:
			return ctlReturn
		}
		for _, v := range loopVars {
			f.vars[v] = &cell{f.vars[v].v}
		}
		if s.Post != nil {
			r.stmt(f, s.Post)
		}
	}
}

func (r *run) rangeStmt(f *frame, s *ast.RangeStmt) ctl {
	x := r.eval(f, s.X)
	// set gives the key and the value to the loop's variables.
	set := func(key, val value) {
		for i, e := range []ast.Expr{s.Key, s.Value} {
			if e == nil {
				continue
			}
			v := key
			if i == 1 {
				v = val
			}
			if s.Tok == token.DEFINE {
				if id := e.(*ast.Ident); id.Name != "_" {
					if obj, ok := r.p.info.Defs[id].(*types.Var); ok {
						f.define(obj, v)
					}
				}
				continue
			}
			r.place(f, e).set(v)
		}
	}
	body := func() (stop bool, c ctl) {
		r.step(s.Pos())
		switch c := r.block(f, s.Body.List); c {
		case ctlBreak:
			return true, ctlNext
		case ctlReturn:
			return true, ctlReturn
		}
		return false, ctlNext
	}
	switch x := x.(type) {
	case int64:
		for i := int64(0); i < x; i++ {
			set(i, nil)
			if stop, c := body(); stop {
				return c
			}
		}
	case string:
		for i, ch := range x {
			set(int64(i), int64(ch))
			if stop, c := body(); stop {
				return c
			}
		}
	case []value:
		n := len(x)
		for i := range n {
			set(int64(i), x[i])
			if stop, c := body(); stop {
				return c
			}
		}
	default:
		if x != nil {
			r.fail(s.X.Pos(), "range over this value is outside the subset")
		}
	}
	return ctlNext
}

func (r *run) switchStmt(f *frame, s *ast.SwitchStmt) ctl {
	if s.Init != nil {
		r.stmt(f, s.Init)
	}
	var tag value = true
	var tagType types.Type = types.Typ[types.Bool]
	if s.Tag != nil {
		tag = r.eval(f, s.Tag)
		tagType = r.p.info.TypeOf(s.Tag)
	}
	clauses := s.Body.List
	match := -1
	def := -1
	for i, c := range clauses {
		cc := c.(*ast.CaseClause)
		if cc.List == nil {
			def = i
			continue
		}
		for _, e := range cc.List {
			if r.binary(e.Pos(), token.EQL, tagType, tag, r.eval(f, e)).(bool) {
				match = i
				break
			}
		}
		if match >= 0 {
			break
		}
	}
	if match < 0 {
		match = def
	}
	if match < 0 {
		return ctlNext
	}
	for i := match; i < len(clauses); i++ {
		switch c := r.block(f, clauses[i].(*ast.CaseClause).Body); c {
		case ctlFallthrough:
			continue
		case ctlBreak:
			return ctlNext
		default:
			return c
		}
	}
	return ctlNext
}

// evalMulti evaluates exprs to n values: either one expression per value,
// or one call that returns n values. n -1 is a call statement, whose
// results are dropped.
func (r *run) evalMulti(f *frame, exprs []ast.Expr, n int) []value {
	if len(exprs) == 1 && n != 1 {
		if call, ok := ast.Unparen(exprs[0]).(*ast.CallExpr); ok {
			return r.callExpr(f, call)
		}
	}
	out := make([]value, len(exprs))
	for i, e := range exprs {
		out[i] = r.eval(f, e)
	}
	return out
}

func (r *run) eval(f *frame, e ast.Expr) value {
	r.step(e.Pos())
	tv := r.p.info.Types[e]
	if tv.Value != nil {
		return constValue(tv.Value, tv.Type)
	}
	switch e := e.(type) {
	case *ast.ParenExpr:
		return r.eval(f, e.X)
	case *ast.Ident:
		switch obj := r.p.info.Uses[e].(type) {
		case *types.Var:
			return r.lookup(f, obj, e.Pos()).v
		case *types.Func:
			return r.declared(obj)
		case *types.Nil:
			return zero(tv.Type)
		}
		r.fail(e.Pos(), "%s is outside the subset", e.Name)
	case *ast.SelectorExpr:
		if fn, ok := r.p.info.Uses[e.Sel].(*types.Func); ok {
			return r.declared(fn)
		}
		r.fail(e.Pos(), "this selector is outside the subset")
	case *ast.FuncLit:
		return r.funcLit(f, e)
	case *ast.CompositeLit:
		out := make([]value, len(e.Elts))
		r.use(e.Pos(), int64(len(out))*16)
		for i, elt := range e.Elts {
			out[i] = r.eval(f, elt)
		}
		return out
	case *ast.UnaryExpr:
		x := r.eval(f, e.X)
		switch e.Op {
		case token.NOT:
			return !x.(bool)
		case token.SUB:
			return wrap(tv.Type, -x.(int64))
		case token.ADD:
			return x
		case token.XOR:
			return wrap(tv.Type, ^x.(int64))
		}
		r.fail(e.Pos(), "the operator %s is outside the subset", e.Op)
	case *ast.BinaryExpr:
		switch e.Op {
		case token.LAND:
			return r.eval(f, e.X).(bool) && r.eval(f, e.Y).(bool)
		case token.LOR:
			return r.eval(f, e.X).(bool) || r.eval(f, e.Y).(bool)
		}
		x, y := r.eval(f, e.X), r.eval(f, e.Y)
		t := tv.Type
		if isComparison(e.Op) {
			t = r.p.info.TypeOf(e.X)
		}
		return r.binary(e.OpPos, e.Op, t, x, y)
	case *ast.IndexExpr:
		x := r.eval(f, e.X)
		i := r.eval(f, e.Index).(int64)
		switch x := x.(type) {
		case string:
			if i < 0 || i >= int64(len(x)) {
				r.fail(e.Index.Pos(), "index %d out of range [0:%d]", i, len(x))
			}
			return int64(x[i])
		default:
			s, _ := x.([]value)
			if i < 0 || i >= int64(len(s)) {
				r.fail(e.Index.Pos(), "index %d out of range [0:%d]", i, len(s))
			}
			return s[i]
		}
	case *ast.SliceExpr:
		return r.slice(f, e)
	case *ast.CallExpr:
		out := r.callExpr(f, e)
		if len(out) != 1 {
			r.fail(e.Pos(), "a call with %d results used as one value", len(out))
		}
		return out[0]
	}
	r.fail(e.Pos(), "this expression is outside the subset")
	return nil
}

func (r *run) slice(f *frame, e *ast.SliceExpr) value {
	x := r.eval(f, e.X)
	var length, capacity int64
	switch x := x.(type) {
	case string:
		length, capacity = int64(len(x)), int64(len(x))
	case []value:
		length, capacity = int64(len(x)), int64(cap(x))
	case nil:
	}
	lo, hi := int64(0), length
	if e.Low != nil {
		lo = r.eval(f, e.Low).(int64)
	}
	if e.High != nil {
		hi = r.eval(f, e.High).(int64)
	}
	if lo < 0 || hi < lo || hi > capacity || (isString(x) && hi > length) {
		r.fail(e.Lbrack, "slice bounds out of range [%d:%d] with length %d", lo, hi, length)
	}
	switch x := x.(type) {
	case string:
		return x[lo:hi]
	case []value:
		return x[lo:hi]
	}
	return []value(nil)
}

func isString(v value) bool {
	_, ok := v.(string)
	return ok
}

func (r *run) funcLit(f *frame, e *ast.FuncLit) *closure {
	c := &closure{typ: r.p.info.TypeOf(e).(*types.Signature), params: e.Type.Params, results: e.Type.Results, body: e.Body, captured: map[*types.Var]*cell{}}
	ast.Inspect(e.Body, func(n ast.Node) bool {
		id, ok := n.(*ast.Ident)
		if !ok {
			return true
		}
		v, ok := r.p.info.Uses[id].(*types.Var)
		if !ok {
			return true
		}
		if cl, ok := f.vars[v]; ok && (v.Pos() < e.Pos() || v.Pos() >= e.End()) {
			c.captured[v] = cl
		}
		return true
	})
	return c
}

func (r *run) callExpr(f *frame, e *ast.CallExpr) []value {
	ftv := r.p.info.Types[e.Fun]
	if ftv.IsType() {
		return []value{r.convert(e, ftv.Type, r.eval(f, e.Args[0]))}
	}
	if id, ok := ast.Unparen(e.Fun).(*ast.Ident); ok {
		if b, ok := r.p.info.Uses[id].(*types.Builtin); ok {
			return r.builtin(f, e, b.Name())
		}
	}
	fn, _ := r.eval(f, e.Fun).(*closure)
	sig := ftv.Type.(*types.Signature)
	args := r.evalMulti(f, e.Args, sig.Params().Len())
	out := r.call(e.Lparen, fn, args)
	return out
}

func (r *run) builtin(f *frame, e *ast.CallExpr, name string) []value {
	arg := func(i int) value { return r.eval(f, e.Args[i]) }
	switch name {
	case "len", "cap":
		switch x := arg(0).(type) {
		case string:
			return []value{int64(len(x))}
		case []value:
			if name == "cap" {
				return []value{int64(cap(x))}
			}
			return []value{int64(len(x))}
		case nil:
			return []value{int64(0)}
		}
	case "append":
		s, _ := arg(0).([]value)
		var add []value
		if e.Ellipsis.IsValid() {
			switch y := arg(1).(type) {
			case string:
				for i := 0; i < len(y); i++ {
					add = append(add, int64(y[i]))
				}
			case []value:
				add = y
			}
		} else {
			for i := 1; i < len(e.Args); i++ {
				add = append(add, arg(i))
			}
		}
		if len(s)+len(add) > cap(s) {
			r.use(e.Pos(), int64(len(s)+len(add))*2*16)
		}
		return []value{append(s, add...)}
	case "copy":
		dst, _ := arg(0).([]value)
		switch src := arg(1).(type) {
		case string:
			n := 0
			for ; n < len(dst) && n < len(src); n++ {
				dst[n] = int64(src[n])
			}
			return []value{int64(n)}
		case []value:
			return []value{int64(copy(dst, src))}
		}
		return []value{int64(0)}
	case "make":
		t := r.p.info.TypeOf(e.Args[0]).(*types.Slice)
		n := arg(1).(int64)
		c := n
		if len(e.Args) > 2 {
			c = arg(2).(int64)
		}
		if n < 0 || c < n {
			r.fail(e.Pos(), "make: length %d and capacity %d out of range", n, c)
		}
		r.use(e.Pos(), c*16)
		out := make([]value, n, c)
		z := zero(t.Elem())
		for i := range out {
			out[i] = z
		}
		return []value{out}
	case "min", "max":
		t := r.p.info.TypeOf(e)
		best := arg(0)
		for i := 1; i < len(e.Args); i++ {
			v := arg(i)
			less := r.binary(e.Pos(), token.LSS, t, v, best).(bool)
			if (name == "min") == less && v != best {
				best = v
			}
		}
		return []value{best}
	case "panic":
		r.fail(e.Pos(), "panic: %s", describe(arg(0)))
	}
	r.fail(e.Pos(), "the builtin %s is outside the subset", name)
	return nil
}

func describe(v value) string {
	switch v := v.(type) {
	case string:
		return fmt.Sprintf("%q", v)
	case nil:
		return "nil"
	}
	return fmt.Sprint(v)
}

func (r *run) convert(e *ast.CallExpr, to types.Type, x value) value {
	switch u := to.Underlying().(type) {
	case *types.Basic:
		switch {
		case u.Info()&types.IsString != 0:
			switch x := x.(type) {
			case string:
				return x
			case int64:
				if x < 0 || x > utf8.MaxRune {
					return string(utf8.RuneError)
				}
				return string(rune(x))
			case []value:
				var b strings.Builder
				byteSlice := isByteSlice(r.p.info.TypeOf(e.Args[0]))
				for _, v := range x {
					if byteSlice {
						b.WriteByte(byte(v.(int64)))
					} else {
						b.WriteRune(rune(v.(int64)))
					}
				}
				r.use(e.Pos(), int64(b.Len()))
				return b.String()
			case nil:
				return ""
			}
		case u.Info()&types.IsInteger != 0:
			return wrap(to, x.(int64))
		case u.Kind() == types.Bool:
			return x
		}
	case *types.Slice:
		s, ok := x.(string)
		if !ok {
			return x
		}
		var out []value
		if isByteSlice(to) {
			r.use(e.Pos(), int64(len(s))*16)
			out = make([]value, len(s))
			for i := 0; i < len(s); i++ {
				out[i] = int64(s[i])
			}
		} else {
			out = make([]value, 0, utf8.RuneCountInString(s))
			r.use(e.Pos(), int64(cap(out))*16)
			for _, ch := range s {
				out = append(out, int64(ch))
			}
		}
		return out
	case *types.Signature:
		return x
	}
	r.fail(e.Pos(), "this conversion is outside the subset")
	return nil
}

func isByteSlice(t types.Type) bool {
	s, ok := t.Underlying().(*types.Slice)
	if !ok {
		return false
	}
	b, ok := s.Elem().Underlying().(*types.Basic)
	return ok && b.Kind() == types.Uint8
}

func isComparison(op token.Token) bool {
	switch op {
	case token.EQL, token.NEQ, token.LSS, token.LEQ, token.GTR, token.GEQ:
		return true
	}
	return false
}

// binary applies op to x and y. t is the type of the result for
// arithmetic, and of the operands for a comparison.
func (r *run) binary(pos token.Pos, op token.Token, t types.Type, x, y value) value {
	switch x := x.(type) {
	case int64:
		y := y.(int64)
		switch op {
		case token.EQL:
			return x == y
		case token.NEQ:
			return x != y
		case token.LSS:
			return x < y
		case token.LEQ:
			return x <= y
		case token.GTR:
			return x > y
		case token.GEQ:
			return x >= y
		case token.ADD:
			return wrap(t, x+y)
		case token.SUB:
			return wrap(t, x-y)
		case token.MUL:
			return wrap(t, x*y)
		case token.QUO, token.REM:
			if y == 0 {
				r.fail(pos, "integer divide by zero")
			}
			if isUnsigned(t) {
				ux, uy := uint64(x), uint64(y)
				if op == token.QUO {
					return wrap(t, int64(ux/uy))
				}
				return wrap(t, int64(ux%uy))
			}
			if op == token.QUO {
				return wrap(t, x/y)
			}
			return wrap(t, x%y)
		case token.AND:
			return wrap(t, x&y)
		case token.OR:
			return wrap(t, x|y)
		case token.XOR:
			return wrap(t, x^y)
		case token.AND_NOT:
			return wrap(t, x&^y)
		case token.SHL, token.SHR:
			if y < 0 {
				r.fail(pos, "negative shift amount")
			}
			if op == token.SHL {
				if y >= 64 {
					return int64(0)
				}
				return wrap(t, x<<uint(y))
			}
			if isUnsigned(t) {
				if y >= 64 {
					return int64(0)
				}
				return wrap(t, int64(uint64(x)>>uint(y)))
			}
			if y >= 64 {
				y = 63
			}
			return wrap(t, x>>uint(y))
		}
	case string:
		y := y.(string)
		switch op {
		case token.EQL:
			return x == y
		case token.NEQ:
			return x != y
		case token.LSS:
			return x < y
		case token.LEQ:
			return x <= y
		case token.GTR:
			return x > y
		case token.GEQ:
			return x >= y
		case token.ADD:
			r.use(pos, int64(len(x))+int64(len(y)))
			return x + y
		}
	case bool:
		y := y.(bool)
		switch op {
		case token.EQL:
			return x == y
		case token.NEQ:
			return x != y
		}
	case []value, *closure, nil:
		// Only a comparison with nil is allowed for slices and
		// functions.
		isNil := func(v value) bool {
			switch v := v.(type) {
			case []value:
				return v == nil
			case *closure:
				return v == nil
			}
			return v == nil
		}
		switch op {
		case token.EQL:
			return isNil(x) == isNil(y)
		case token.NEQ:
			return isNil(x) != isNil(y)
		}
	}
	r.fail(pos, "the operator %s is outside the subset here", op)
	return nil
}

func isUnsigned(t types.Type) bool {
	b, ok := t.Underlying().(*types.Basic)
	return ok && b.Info()&types.IsUnsigned != 0
}

// wrap gives v the range of the integer type t: int is 64 bits, rune 32
// and byte 8 without a sign.
func wrap(t types.Type, v int64) int64 {
	if b, ok := t.Underlying().(*types.Basic); ok {
		switch b.Kind() {
		case types.Int32, types.UntypedRune:
			return int64(int32(v))
		case types.Uint8:
			return int64(uint8(v))
		}
	}
	return v
}

// zero is the zero value of t.
func zero(t types.Type) value {
	switch u := t.Underlying().(type) {
	case *types.Basic:
		switch {
		case u.Info()&types.IsBoolean != 0:
			return false
		case u.Info()&types.IsString != 0:
			return ""
		case u.Info()&types.IsInteger != 0:
			return int64(0)
		}
	case *types.Slice:
		return []value(nil)
	case *types.Signature:
		return (*closure)(nil)
	}
	return nil
}

// constValue turns a constant of the type checker into a value of type t.
func constValue(c constant.Value, t types.Type) value {
	switch c.Kind() {
	case constant.Bool:
		return constant.BoolVal(c)
	case constant.String:
		return constant.StringVal(c)
	case constant.Int, constant.Float:
		i, _ := constant.Int64Val(constant.ToInt(c))
		return wrap(t, i)
	}
	return nil
}
