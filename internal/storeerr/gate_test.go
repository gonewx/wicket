// Copyright 2026 Decker.
// Licensed under the Apache License, Version 2.0.

package storeerr_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/importer"
	"go/parser"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The storage error redaction gate (DW-614) keeps the text of a storage port
// error away from exported functions and methods, HTTP responses and wicket
// log records. A store may repeat in its own error the handle, session id or
// user code it was given, so the error is redacted where the port is called,
// through package storeerr; once redacted it may travel anywhere.
//
// Ports: every interface type declared in package storage (the generic
// MessageStore[T] is recognised by its origin), session.Store,
// keymgmt.RecordStore and dynamicscheme.ProviderStore. A port call is a
// method call whose method belongs to one of these interfaces, reached
// through a value of the interface type, of an interface embedding it, or of
// a type parameter constrained by it, or through a method expression, and
// whose last result is error. A port method value or method expression that
// is not called on the spot is reported: its error would escape the gate.
//
// Scope: the non-test GoFiles of every module package, function bodies and
// package-level declarations (such as var f = func() {...}) alike, except
//   - the conformance suites storage/storagetest, session/sessiontest,
//     keymgmt/keymgmttest and replay/replaytest, which hand every error to
//     testing.T and never to a host;
//   - the test/ and tests/ trees, which hold test hosts and helpers that do
//     not ship with the library.
// go list runs under the default build tags for the host GOOS and GOARCH, so
// files excluded by build tags or platform constraints are not checked.
// A port is recognised by the static type it is called through: a port
// value assigned to some other interface type (one declared in the calling
// package with a subset of the port's methods, say) is not a port any more
// and its calls are not checked; no such narrowing exists in the module.
//
// Rule: the error result of a port call is reported when it is returned
// directly, handed directly to another call, or assigned to something other
// than a local variable or _. When it is assigned to a variable, the uses
// that may see it must each be a comparison with nil, the first argument of
// errors.Is or errors.As, or an argument of storeerr.Type, storeerr.Attr,
// storeerr.Level, or
// storeerr.Wrap or storeerr.Fixed whose first argument is a constant
// expression (so that the operation text cannot carry a handle); any other
// use is reported, and so is a bare return while the variable is a named
// result. The uses that may see it are, within the body of the function
// declaring the variable:
//   - every use, when the port call sits in another function (a closure
//     assigning a captured variable);
//   - otherwise the uses from the assigning statement up to the end of the
//     next assignment to the variable that sits directly in a block
//     enclosing that statement (its right-hand side still reads the
//     variable; an assignment in a nested block may be skipped at run time),
//     and, when a break or continue written between them leaves a loop,
//     switch or select that holds that assignment, also the uses from the
//     end of that statement up to the end of the next such assignment (a
//     goto or labeled branch written between them makes every use of the
//     body count);
//   - when the statement sits in a loop, also the uses from the start of the
//     outermost such loop up to the end of the first such assignment before
//     the statement, which the next iteration reaches;
//   - every use inside a closure, wherever it is written.
// An error assigned to _, or a call whose results are all discarded, is not
// reported.
//
// Exemptions: a call is exempt when it sits in a method named like the
// called port method whose receiver (T or *T) implements the port, and its
// error leaves the method unchanged by return with no other use than a nil
// comparison or errors.Is / errors.As: a forwarding decorator such as the
// lazy stores of package di. Any other exemption is a
// //storeerr:allow <reason> comment on the reported line, the line above it,
// the port call's line or the line above that; an allow comment without a
// reason is itself reported.
//
// Entries: an exported function or method (whatever its receiver) is an
// entry when its body, or that of an unexported function or method of the
// same package it calls or refers to (as a function or method value, such
// as s.validate handed to a helper; transitively), holds a port call. A
// package-level variable initialised with a function literal counts as a
// function here: referring to it reaches the literal's port calls, and it is
// an entry itself when its name is exported. Every
// entry is registered in testdata/entries.txt with a test function of its
// package, declared in a _test.go file that imports test/storeerrecho, that
// drives it through a failing echo store, or with "excluded: <reason>"; a
// missing, stale or dangling registration fails the gate.
//
// STOREERR_INVENTORY=1 prints every port call with its verdict, and
// STOREERR_ENTRIES=1 prints the computed entries in registry form.

const (
	gateModulePath   = "github.com/gonewx/wicket"
	storeerrPkgPath  = gateModulePath + "/internal/storeerr"
	storagePkgPath   = gateModulePath + "/storage"
	allowDirective   = "//storeerr:allow"
	registryFileName = "entries.txt"
	echoPkgPath      = gateModulePath + "/test/storeerrecho"
)

// namedPorts are the port interfaces declared outside package storage.
var namedPorts = map[string]bool{
	gateModulePath + "/session.Store":               true,
	gateModulePath + "/keymgmt.RecordStore":         true,
	gateModulePath + "/dynamicscheme.ProviderStore": true,
}

// suitePackages are the conformance suites left out of the scope.
var suitePackages = map[string]bool{
	gateModulePath + "/storage/storagetest": true,
	gateModulePath + "/session/sessiontest": true,
	gateModulePath + "/keymgmt/keymgmttest": true,
	gateModulePath + "/replay/replaytest":   true,
}

// Verdicts of a port call.
const (
	verdictRedacted  = "已脱敏"
	verdictCompared  = "仅比较"
	verdictDecorator = "装饰器"
	verdictAllowed   = "豁免"
	verdictIgnored   = "忽略"
	verdictViolation = "违规"
)

// portCall is one port call and what the gate made of it.
type portCall struct {
	Pos     token.Position
	Method  string
	Verdict string
	Reason  string
}

// violation is one reported use of a port error.
type violation struct {
	Pos    token.Position
	Method string
	Detail string
}

func (v violation) String() string {
	return fmt.Sprintf("%s:%d: %s: %s", v.Pos.Filename, v.Pos.Line, v.Method, v.Detail)
}

// gateResult is what the gate found in a set of packages.
type gateResult struct {
	Calls      []portCall
	Violations []violation
	// Entries maps a package path to its entries.
	Entries map[string][]string
}

// isPortInterface reports whether named is a port interface.
func isPortInterface(named *types.Named) bool {
	named = named.Origin()
	obj := named.Obj()
	if obj.Pkg() == nil {
		return false
	}
	if _, ok := named.Underlying().(*types.Interface); !ok {
		return false
	}
	if obj.Pkg().Path() == storagePkgPath {
		return true
	}
	return namedPorts[obj.Pkg().Path()+"."+obj.Name()]
}

// portSelection returns the port method sel selects (as a method value or a
// method expression), its interface, and the static port type it is selected
// through, or nil.
func portSelection(sel *ast.SelectorExpr, info *types.Info) (*types.Func, *types.Named, types.Type) {
	selection := info.Selections[sel]
	if selection == nil || (selection.Kind() != types.MethodVal && selection.Kind() != types.MethodExpr) {
		return nil, nil, nil
	}
	fn, ok := selection.Obj().(*types.Func)
	if !ok {
		return nil, nil, nil
	}
	fn = fn.Origin()
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Recv() == nil {
		return nil, nil, nil
	}
	recv := types.Unalias(sig.Recv().Type())
	if pointer, ok := recv.(*types.Pointer); ok {
		recv = types.Unalias(pointer.Elem())
	}
	named, ok := recv.(*types.Named)
	if !ok || !isPortInterface(named) {
		return nil, nil, nil
	}
	results := sig.Results()
	if results.Len() == 0 || !types.Identical(results.At(results.Len()-1).Type(), types.Universe.Lookup("error").Type()) {
		return nil, nil, nil
	}
	iface := named.Origin()
	return fn, iface, portStaticType(selection.Recv(), iface)
}

// portStaticType returns the instance of iface the receiver type recv
// selects it through: recv itself, the constraint of a type parameter, or
// iface when neither names it.
func portStaticType(recv types.Type, iface *types.Named) types.Type {
	t := types.Unalias(recv)
	if pointer, ok := t.(*types.Pointer); ok {
		t = types.Unalias(pointer.Elem())
	}
	switch x := t.(type) {
	case *types.Named:
		if x.Origin() == iface {
			return x
		}
	case *types.TypeParam:
		if constraint, ok := types.Unalias(x.Constraint()).(*types.Named); ok && constraint.Origin() == iface {
			return constraint
		}
	}
	return iface
}

// portMethod returns the port method call invokes, its interface and the
// static port type, or nil.
func portMethod(call *ast.CallExpr, info *types.Info) (*types.Func, *types.Named, types.Type) {
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return nil, nil, nil
	}
	return portSelection(sel, info)
}

// calleeFunc returns the function or method call invokes statically, or nil.
func calleeFunc(call *ast.CallExpr, info *types.Info) *types.Func {
	var ident *ast.Ident
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		ident = fun
	case *ast.SelectorExpr:
		ident = fun.Sel
	case *ast.IndexExpr:
		return calleeFunc(&ast.CallExpr{Fun: fun.X}, info)
	case *ast.IndexListExpr:
		return calleeFunc(&ast.CallExpr{Fun: fun.X}, info)
	default:
		return nil
	}
	fn, ok := info.Uses[ident].(*types.Func)
	if !ok {
		return nil
	}
	return fn.Origin()
}

// redactsArgument reports whether call is a package storeerr function that
// redacts its error argument: Type, Attr, and Wrap or Fixed whose first
// argument (the operation or the fixed text) is a constant expression, so
// that it cannot carry a handle.
func redactsArgument(call *ast.CallExpr, info *types.Info) bool {
	fn := calleeFunc(call, info)
	if fn == nil || fn.Pkg() == nil || fn.Pkg().Path() != storeerrPkgPath {
		return false
	}
	switch fn.Name() {
	case "Type", "Attr", "Level":
		return true
	case "Wrap", "Fixed":
		return len(call.Args) == 2 && info.Types[call.Args[0]].Value != nil
	}
	return false
}

// isErrorsIsAs reports whether call is errors.Is or errors.As.
func isErrorsIsAs(call *ast.CallExpr, info *types.Info) bool {
	fn := calleeFunc(call, info)
	return fn != nil && fn.Pkg() != nil && fn.Pkg().Path() == "errors" && (fn.Name() == "Is" || fn.Name() == "As")
}

// isNil reports whether e is the predeclared nil.
func isNil(e ast.Expr, info *types.Info) bool {
	ident, ok := ast.Unparen(e).(*ast.Ident)
	if !ok {
		return false
	}
	_, isNil := info.Uses[ident].(*types.Nil)
	return isNil
}

// useKind classifies how expr, holding a port error, is used by parent.
// It returns verdictRedacted, verdictCompared or "" for any other use.
func useKind(expr ast.Expr, parent ast.Node, info *types.Info) string {
	switch p := parent.(type) {
	case *ast.BinaryExpr:
		if p.Op == token.EQL || p.Op == token.NEQ {
			other := p.Y
			if ast.Unparen(p.Y) == expr {
				other = p.X
			}
			if isNil(other, info) {
				return verdictCompared
			}
		}
	case *ast.CallExpr:
		for i, arg := range p.Args {
			if ast.Unparen(arg) != expr {
				continue
			}
			if redactsArgument(p, info) {
				return verdictRedacted
			}
			if i == 0 && isErrorsIsAs(p, info) {
				return verdictCompared
			}
		}
	}
	return ""
}

// funcScope is a function body with its signature.
type funcScope struct {
	body    *ast.BlockStmt
	sigType *ast.FuncType
}

// fileWalker carries the state of one file's analysis.
type fileWalker struct {
	fset     *token.FileSet
	info     *types.Info
	file     *ast.File
	allows   map[int]string // line -> reason ("" when the reason is missing)
	result   *gateResult
	rootRel  func(string) string
	parents  map[ast.Node]ast.Node
	lhsIdent map[*ast.Ident]bool
	defIdent map[types.Object]*ast.Ident
}

func newFileWalker(fset *token.FileSet, info *types.Info, file *ast.File, result *gateResult, rootRel func(string) string) *fileWalker {
	w := &fileWalker{
		fset:     fset,
		info:     info,
		file:     file,
		allows:   make(map[int]string),
		result:   result,
		rootRel:  rootRel,
		parents:  make(map[ast.Node]ast.Node),
		lhsIdent: make(map[*ast.Ident]bool),
		defIdent: make(map[types.Object]*ast.Ident),
	}
	for _, group := range file.Comments {
		for _, comment := range group.List {
			if rest, ok := strings.CutPrefix(comment.Text, allowDirective); ok && (rest == "" || rest[0] == ' ' || rest[0] == '\t') {
				w.allows[fset.Position(comment.Pos()).Line] = strings.TrimSpace(rest)
			}
		}
	}
	var stack []ast.Node
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		if len(stack) > 0 {
			w.parents[n] = stack[len(stack)-1]
		}
		stack = append(stack, n)
		switch s := n.(type) {
		case *ast.Ident:
			if obj := info.Defs[s]; obj != nil {
				w.defIdent[obj] = s
			}
		case *ast.AssignStmt:
			for _, lhs := range s.Lhs {
				if ident, ok := ast.Unparen(lhs).(*ast.Ident); ok {
					w.lhsIdent[ident] = true
				}
			}
		case *ast.RangeStmt:
			if s.Tok == token.ASSIGN {
				for _, e := range []ast.Expr{s.Key, s.Value} {
					if ident, ok := e.(*ast.Ident); ok {
						w.lhsIdent[ident] = true
					}
				}
			}
		}
		return true
	})
	return w
}

// parent returns the parent of n with parentheses skipped.
func (w *fileWalker) parent(n ast.Node) ast.Node {
	p := w.parents[n]
	for {
		paren, ok := p.(*ast.ParenExpr)
		if !ok {
			return p
		}
		p = w.parents[paren]
	}
}

// innermost returns the innermost function (FuncLit or FuncDecl) around n.
func (w *fileWalker) innermost(n ast.Node) (funcScope, ast.Node) {
	for p := w.parents[n]; p != nil; p = w.parents[p] {
		switch f := p.(type) {
		case *ast.FuncLit:
			return funcScope{body: f.Body, sigType: f.Type}, f
		case *ast.FuncDecl:
			return funcScope{body: f.Body, sigType: f.Type}, f
		}
	}
	return funcScope{}, nil
}

// enclosingDecl returns the declaration n belongs to, or nil.
func (w *fileWalker) enclosingDecl(n ast.Node) *ast.FuncDecl {
	for p := w.parents[n]; p != nil; p = w.parents[p] {
		if f, ok := p.(*ast.FuncDecl); ok {
			return f
		}
	}
	return nil
}

// allowAt returns the allow reason covering line, and whether one exists.
func (w *fileWalker) allowAt(line int) (string, bool) {
	if reason, ok := w.allows[line]; ok {
		return reason, true
	}
	reason, ok := w.allows[line-1]
	return reason, ok
}

// isDecoratorMethod reports whether decl is a method named like the port
// method fn whose receiver (T or *T) implements the port type static.
func (w *fileWalker) isDecoratorMethod(decl *ast.FuncDecl, fn *types.Func, static types.Type) bool {
	if decl == nil || decl.Recv == nil || decl.Name.Name != fn.Name() {
		return false
	}
	obj, ok := w.info.Defs[decl.Name].(*types.Func)
	if !ok {
		return false
	}
	recv := obj.Type().(*types.Signature).Recv()
	if recv == nil {
		return false
	}
	iface, ok := static.Underlying().(*types.Interface)
	if !ok {
		return false
	}
	recvType := recv.Type()
	if types.Implements(recvType, iface) {
		return true
	}
	if _, isPointer := types.Unalias(recvType).(*types.Pointer); !isPointer {
		return types.Implements(types.NewPointer(recvType), iface)
	}
	return false
}

// position returns the position of pos relative to the project root.
func (w *fileWalker) position(pos token.Pos) token.Position {
	p := w.fset.Position(pos)
	p.Filename = w.rootRel(p.Filename)
	return p
}

// badUse is one use of a port error outside the allowed ones.
type badUse struct {
	pos    token.Position
	detail string
	// returned marks a return of the error, unchanged, from the method
	// holding the port call.
	returned bool
}

// settle records the verdict of a port call from its bad uses and kinds.
func (w *fileWalker) settle(record portCall, bad []badUse, kinds map[string]bool) {
	if len(bad) != 0 {
		callReason, callAllowed := w.allowAt(record.Pos.Line)
		var remaining []badUse
		reasons := make(map[string]bool)
		for _, b := range bad {
			reason, allowed := w.allowAt(b.pos.Line)
			if !allowed {
				reason, allowed = callReason, callAllowed
			}
			switch {
			case !allowed:
				remaining = append(remaining, b)
			case reason == "":
				remaining = append(remaining, badUse{pos: b.pos, detail: b.detail + " (storeerr:allow without a reason)"})
			default:
				reasons[reason] = true
			}
		}
		if len(remaining) != 0 {
			record.Verdict = verdictViolation
			for _, r := range remaining {
				w.result.Violations = append(w.result.Violations, violation{Pos: r.pos, Method: record.Method, Detail: r.detail})
			}
		} else {
			record.Verdict = verdictAllowed
			list := make([]string, 0, len(reasons))
			for r := range reasons {
				list = append(list, r)
			}
			sort.Strings(list)
			record.Reason = strings.Join(list, "; ")
		}
		w.result.Calls = append(w.result.Calls, record)
		return
	}
	switch {
	case kinds[verdictRedacted]:
		record.Verdict = verdictRedacted
	case kinds[verdictCompared]:
		record.Verdict = verdictCompared
	default:
		record.Verdict = verdictIgnored
	}
	w.result.Calls = append(w.result.Calls, record)
}

// checkMethodValue reports a port method value or method expression that
// is not called on the spot: its error escapes the gate.
func (w *fileWalker) checkMethodValue(sel *ast.SelectorExpr, fn *types.Func, iface *types.Named) {
	if call, ok := w.parent(sel).(*ast.CallExpr); ok && ast.Unparen(call.Fun) == sel {
		return
	}
	pos := w.position(sel.Pos())
	record := portCall{Pos: pos, Method: iface.Obj().Name() + "." + fn.Name()}
	w.settle(record, []badUse{{pos: pos, detail: "port method value or method expression not called on the spot"}}, nil)
}

// checkCall judges one port call.
func (w *fileWalker) checkCall(call *ast.CallExpr, fn *types.Func, iface *types.Named, static types.Type) {
	method := iface.Obj().Name() + "." + fn.Name()
	callPos := w.position(call.Pos())
	record := portCall{Pos: callPos, Method: method}
	callScope, _ := w.innermost(call)
	decl := w.enclosingDecl(call)
	decorator := w.isDecoratorMethod(decl, fn, static)

	var bad []badUse
	kinds := make(map[string]bool)
	// returnedHere reports whether the return statement ret returns from
	// the declaration holding the port call itself.
	returnedHere := func(ret ast.Node) bool {
		scope, _ := w.innermost(ret)
		return decl != nil && scope.body == decl.Body
	}
	judge := func(expr ast.Expr, parent ast.Node, detail string) {
		if kind := useKind(expr, parent, w.info); kind != "" {
			kinds[kind] = true
			return
		}
		_, isReturn := parent.(*ast.ReturnStmt)
		bad = append(bad, badUse{pos: w.position(expr.Pos()), detail: detail, returned: isReturn && returnedHere(parent)})
	}

	resultCount := 1
	if tuple, ok := w.info.TypeOf(call).(*types.Tuple); ok {
		resultCount = tuple.Len()
	}

	var target ast.Expr
	var stmt ast.Node
	switch p := w.parent(call).(type) {
	case *ast.ExprStmt, *ast.GoStmt, *ast.DeferStmt:
		kinds[verdictIgnored] = true
	case *ast.AssignStmt:
		stmt = p
		if len(p.Rhs) == 1 && len(p.Lhs) == resultCount {
			target = p.Lhs[len(p.Lhs)-1]
		} else {
			for i, rhs := range p.Rhs {
				if ast.Unparen(rhs) == call && i < len(p.Lhs) {
					target = p.Lhs[i]
				}
			}
		}
	case *ast.ValueSpec:
		stmt = p
		if decl, ok := w.parents[p].(*ast.GenDecl); ok {
			if declStmt, ok := w.parents[decl].(*ast.DeclStmt); ok {
				stmt = declStmt
			}
		}
		if len(p.Values) == 1 && len(p.Names) == resultCount {
			target = p.Names[len(p.Names)-1]
		} else {
			for i, value := range p.Values {
				if ast.Unparen(value) == call && i < len(p.Names) {
					target = p.Names[i]
				}
			}
		}
	case *ast.ReturnStmt:
		bad = append(bad, badUse{pos: callPos, detail: "port error returned directly", returned: returnedHere(p)})
	default:
		judge(call, p, "port error used directly")
	}

	if target != nil {
		ident, isIdent := ast.Unparen(target).(*ast.Ident)
		switch {
		case !isIdent:
			bad = append(bad, badUse{pos: w.position(target.Pos()), detail: "port error assigned to a non-variable"})
		case ident.Name == "_":
			kinds[verdictIgnored] = true
		default:
			w.trackVariable(w.info.ObjectOf(ident), call, stmt, callScope, judge, func(pos token.Pos, detail string, ret ast.Node) {
				bad = append(bad, badUse{pos: w.position(pos), detail: detail, returned: ret != nil && returnedHere(ret)})
			})
		}
	}

	if decorator {
		// A forwarding decorator returns the port error unchanged and
		// otherwise only compares it; a method that redacts it is judged
		// as any other.
		forwards := len(bad) != 0
		for _, b := range bad {
			if !b.returned {
				forwards = false
			}
		}
		if forwards {
			record.Verdict = verdictDecorator
			w.result.Calls = append(w.result.Calls, record)
			return
		}
	}
	w.settle(record, bad, kinds)
}

// home returns the function whose body declares obj, or false when obj is
// not declared in a function of this file.
func (w *fileWalker) home(obj types.Object) (funcScope, bool) {
	ident := w.defIdent[obj]
	if ident == nil {
		return funcScope{}, false
	}
	scope, fn := w.innermost(ident)
	return scope, fn != nil && scope.body != nil
}

// isStmtList reports whether n holds a statement list.
func isStmtList(n ast.Node) bool {
	switch n.(type) {
	case *ast.BlockStmt, *ast.CaseClause, *ast.CommClause:
		return true
	}
	return false
}

// trackVariable judges the uses of obj that may see the port error the
// statement stmt (holding call) assigns to it.
//
//   - The variable is tracked in the body of the function declaring it.
//   - When the call sits in another function (a closure assigning a
//     captured variable), every use in that body is judged.
//   - Otherwise uses from stmt on are judged, up to the end of the next
//     assignment to the variable that sits directly in a block enclosing
//     stmt (an assignment in a nested block may be skipped at run time).
//   - When stmt sits in a loop, uses from the outermost such loop's start up
//     to the end of the first such assignment before stmt are judged too
//     (the next iteration reaches them).
//   - Every use inside a closure of the body is judged wherever it is.
//   - A bare return while the variable is a named result is a use.
func (w *fileWalker) trackVariable(obj types.Object, call *ast.CallExpr, stmt ast.Node, callScope funcScope, judge func(ast.Expr, ast.Node, string), report func(token.Pos, string, ast.Node)) {
	if obj == nil || stmt == nil {
		return
	}
	home, ok := w.home(obj)
	if !ok {
		report(call.Pos(), "port error assigned to a package-level variable", nil)
		return
	}

	type span struct{ from, to token.Pos }
	var spans []span
	if callScope.body != home.body {
		spans = append(spans, span{home.body.Pos(), home.body.End()})
	} else {
		enclosingBlocks := make(map[ast.Node]bool)
		var loop ast.Node
		for p := w.parents[stmt]; p != nil && p != home.body; p = w.parents[p] {
			if isStmtList(p) {
				enclosingBlocks[p] = true
			}
			switch p.(type) {
			case *ast.ForStmt, *ast.RangeStmt:
				loop = p
			}
		}
		enclosingBlocks[home.body] = true

		// kills lists the ends of the assignments to obj that sit directly
		// in a block enclosing stmt, in source order.
		var kills []span
		ast.Inspect(home.body, func(n ast.Node) bool {
			if _, isLit := n.(*ast.FuncLit); isLit {
				return false
			}
			var lhs []ast.Expr
			var cut token.Pos
			switch s := n.(type) {
			case *ast.AssignStmt:
				lhs, cut = s.Lhs, s.End()
			case *ast.RangeStmt:
				if s.Tok == token.ASSIGN {
					lhs, cut = []ast.Expr{s.Key, s.Value}, s.X.End()
				}
			default:
				return true
			}
			if n == stmt || !enclosingBlocks[w.parents[n]] {
				return true
			}
			for _, e := range lhs {
				if ident, ok := e.(*ast.Ident); ok && w.info.ObjectOf(ident) == obj {
					kills = append(kills, span{n.Pos(), cut})
					break
				}
			}
			return true
		})

		// branches lists the break, continue and goto statements of the
		// body outside closures, with the statement an unlabeled break or
		// continue leaves (nil for goto and labeled branches, which may land
		// anywhere).
		type branch struct {
			pos    token.Pos
			target ast.Node
		}
		var branches []branch
		ast.Inspect(home.body, func(n ast.Node) bool {
			if _, isLit := n.(*ast.FuncLit); isLit {
				return false
			}
			b, ok := n.(*ast.BranchStmt)
			if !ok || b.Tok == token.FALLTHROUGH {
				return true
			}
			var target ast.Node
			if b.Label == nil {
			search:
				for p := w.parents[b]; p != nil && p != home.body; p = w.parents[p] {
					switch p.(type) {
					case *ast.ForStmt, *ast.RangeStmt:
						target = p
						break search
					case *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt:
						if b.Tok == token.BREAK {
							target = p
							break search
						}
					}
				}
			}
			branches = append(branches, branch{b.Pos(), target})
			return true
		})
		// nextKill returns the end of the first kill starting at or after
		// pos, or the end of the body.
		nextKill := func(pos token.Pos) token.Pos {
			end := home.body.End()
			for _, k := range kills {
				if k.from >= pos && k.to < end {
					end = k.to
				}
			}
			return end
		}

		end := nextKill(stmt.End())
		spans = append(spans, span{stmt.Pos(), end})
		// A branch written between stmt and that kill may jump past the
		// kill: a break or continue leaving a statement that holds it lands
		// after that statement, where the uses up to the next kill see the
		// error too; a goto or labeled branch may land anywhere.
		for _, b := range branches {
			if b.pos <= stmt.End() || b.pos >= end {
				continue
			}
			if b.target == nil {
				spans = append(spans, span{home.body.Pos(), home.body.End()})
				continue
			}
			if land := b.target.End(); land > end {
				spans = append(spans, span{land, nextKill(land)})
			}
		}
		if loop != nil {
			wrapEnd := stmt.Pos()
			for _, k := range kills {
				if k.from >= loop.Pos() && k.from < stmt.Pos() && k.to < wrapEnd {
					wrapEnd = k.to
				}
			}
			spans = append(spans, span{loop.Pos(), wrapEnd})
		}
	}
	inSpans := func(pos token.Pos) bool {
		for _, s := range spans {
			if pos >= s.from && pos < s.to {
				return true
			}
		}
		return false
	}

	namedResult := false
	if home.sigType.Results != nil {
		for _, field := range home.sigType.Results.List {
			for _, name := range field.Names {
				if w.info.Defs[name] == obj {
					namedResult = true
				}
			}
		}
	}

	var walk func(n ast.Node, inClosure bool)
	walk = func(root ast.Node, inClosure bool) {
		ast.Inspect(root, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.FuncLit:
				if x != root {
					walk(x.Body, true)
					return false
				}
			case *ast.Ident:
				if w.lhsIdent[x] || w.info.Uses[x] != obj {
					return true
				}
				if inClosure || inSpans(x.Pos()) {
					judge(x, w.parent(x), "port error variable "+x.Name+" used")
				}
			case *ast.ReturnStmt:
				if namedResult && !inClosure && len(x.Results) == 0 && inSpans(x.Pos()) {
					report(x.Pos(), "port error returned through a named result", x)
				}
			}
			return true
		})
	}
	walk(home.body, false)
}

// analyzePackage runs the gate over one type-checked package.
func analyzePackage(fset *token.FileSet, pkgPath string, files []*ast.File, info *types.Info, result *gateResult, rootRel func(string) string) {
	type funcInfo struct {
		name     string
		exported bool
		port     bool
		callees  map[types.Object]bool
	}
	funcs := make(map[types.Object]*funcInfo)
	var order []types.Object

	for _, file := range files {
		w := newFileWalker(fset, info, file, result, rootRel)
		// scan judges every port call and port method value under root and
		// collects into fi, when given, the same-package unexported
		// functions and methods, and the package-level variables, that root
		// calls or refers to (a function or method value handed to a helper
		// runs as well).
		scan := func(root ast.Node, fi *funcInfo) {
			ast.Inspect(root, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.SelectorExpr:
					if fn, iface, _ := portSelection(x, info); fn != nil {
						w.checkMethodValue(x, fn, iface)
					}
				case *ast.CallExpr:
					if fn, iface, static := portMethod(x, info); fn != nil {
						if fi != nil {
							fi.port = true
						}
						w.checkCall(x, fn, iface, static)
					}
				case *ast.Ident:
					if fi == nil {
						return true
					}
					switch obj := info.Uses[x].(type) {
					case *types.Func:
						callee := obj.Origin()
						if callee.Pkg() == nil || callee.Pkg().Path() != pkgPath || callee.Exported() {
							return true
						}
						if sig, ok := callee.Type().(*types.Signature); ok && sig.Recv() != nil {
							if _, isIface := sig.Recv().Type().Underlying().(*types.Interface); isIface {
								return true
							}
						}
						fi.callees[callee] = true
					case *types.Var:
						if obj.Pkg() != nil && obj.Pkg().Path() == pkgPath && obj.Parent() == obj.Pkg().Scope() {
							fi.callees[obj] = true
						}
					}
				}
				return true
			})
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				// Package-level values, such as var f = func() {...}: a
				// function literal bound to a name is a function of the
				// graph, anything else is only judged.
				for _, spec := range d.Specs {
					vs, ok := spec.(*ast.ValueSpec)
					if !ok {
						scan(spec, nil)
						continue
					}
					for i, value := range vs.Values {
						lit, isLit := ast.Unparen(value).(*ast.FuncLit)
						var obj types.Object
						if isLit && len(vs.Names) == len(vs.Values) {
							obj = info.Defs[vs.Names[i]]
						}
						if obj == nil {
							scan(value, nil)
							continue
						}
						fi := &funcInfo{name: vs.Names[i].Name, exported: vs.Names[i].IsExported(), callees: make(map[types.Object]bool)}
						funcs[obj] = fi
						order = append(order, obj)
						scan(lit, fi)
					}
				}
			case *ast.FuncDecl:
				if d.Body == nil {
					continue
				}
				obj, _ := info.Defs[d.Name].(*types.Func)
				if obj == nil {
					continue
				}
				fi := &funcInfo{name: funcDeclName(d), exported: d.Name.IsExported(), callees: make(map[types.Object]bool)}
				funcs[obj] = fi
				order = append(order, obj)
				scan(d.Body, fi)
			}
		}
	}

	var visit func(fn types.Object, seen map[types.Object]bool) bool
	visit = func(fn types.Object, seen map[types.Object]bool) bool {
		fi := funcs[fn]
		if fi == nil || seen[fn] {
			return false
		}
		seen[fn] = true
		if fi.port {
			return true
		}
		for callee := range fi.callees {
			if visit(callee, seen) {
				return true
			}
		}
		return false
	}
	for _, fn := range order {
		fi := funcs[fn]
		if fi.exported && visit(fn, make(map[types.Object]bool)) {
			result.Entries[pkgPath] = append(result.Entries[pkgPath], fi.name)
		}
	}
	sort.Strings(result.Entries[pkgPath])
}

// funcDeclName returns Func or Recv.Method for a declaration.
func funcDeclName(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return fd.Name.Name
	}
	t := fd.Recv.List[0].Type
	for {
		switch x := t.(type) {
		case *ast.StarExpr:
			t = x.X
			continue
		case *ast.IndexExpr:
			t = x.X
			continue
		case *ast.IndexListExpr:
			t = x.X
			continue
		case *ast.ParenExpr:
			t = x.X
			continue
		}
		break
	}
	if ident, ok := t.(*ast.Ident); ok {
		return ident.Name + "." + fd.Name.Name
	}
	return fd.Name.Name
}

// registryLine is one registration of an entry.
type registryLine struct {
	Line     int
	Package  string // relative to the module, "." for the root package
	Entry    string
	Test     string
	Excluded string
}

// parseRegistry reads registry lines: "<package> <entry> <TestFunc>" or
// "<package> <entry> excluded: <reason>". Blank lines and # comments are
// skipped.
func parseRegistry(data []byte) ([]registryLine, []string) {
	var lines []registryLine
	var problems []string
	scanner := bufio.NewScanner(bytes.NewReader(data))
	number := 0
	for scanner.Scan() {
		number++
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		fields := strings.Fields(text)
		if len(fields) < 3 {
			problems = append(problems, fmt.Sprintf("%s:%d: want \"<package> <entry> <test>|excluded: <reason>\"", registryFileName, number))
			continue
		}
		line := registryLine{Line: number, Package: fields[0], Entry: fields[1]}
		if fields[2] == "excluded:" {
			line.Excluded = strings.TrimSpace(strings.Join(fields[3:], " "))
			if line.Excluded == "" {
				problems = append(problems, fmt.Sprintf("%s:%d: %s %s excluded without a reason", registryFileName, number, line.Package, line.Entry))
			}
		} else if len(fields) == 3 {
			line.Test = fields[2]
		} else {
			problems = append(problems, fmt.Sprintf("%s:%d: unexpected text after the test name", registryFileName, number))
			continue
		}
		lines = append(lines, line)
	}
	return lines, problems
}

// relPackage returns pkgPath relative to the module.
func relPackage(pkgPath string) string {
	if pkgPath == gateModulePath {
		return "."
	}
	return strings.TrimPrefix(pkgPath, gateModulePath+"/")
}

// reconcile compares computed entries with the registry. testFuncs maps a
// package path to the Test functions of its _test.go files, each mapped to
// whether its file imports test/storeerrecho.
func reconcile(entries map[string][]string, registry []registryLine, testFuncs map[string]map[string]bool) []string {
	var problems []string
	registered := make(map[string]registryLine)
	for _, line := range registry {
		key := line.Package + " " + line.Entry
		if previous, dup := registered[key]; dup {
			problems = append(problems, fmt.Sprintf("%s:%d: %s registered again (first at line %d)", registryFileName, line.Line, key, previous.Line))
			continue
		}
		registered[key] = line
	}
	computed := make(map[string]bool)
	for pkgPath, names := range entries {
		for _, name := range names {
			key := relPackage(pkgPath) + " " + name
			computed[key] = true
			line, ok := registered[key]
			if !ok {
				problems = append(problems, fmt.Sprintf("entry %s reaches a storage port and is not registered in %s", key, registryFileName))
				continue
			}
			if line.Test == "" {
				continue
			}
			importsEcho, declared := testFuncs[pkgPath][line.Test]
			switch {
			case !declared:
				problems = append(problems, fmt.Sprintf("%s:%d: %s names test %s, which no _test.go file of %s declares", registryFileName, line.Line, key, line.Test, relPackage(pkgPath)))
			case !importsEcho:
				problems = append(problems, fmt.Sprintf("%s:%d: %s names test %s, whose file does not import %s", registryFileName, line.Line, key, line.Test, echoPkgPath))
			}
		}
	}
	for key, line := range registered {
		if !computed[key] {
			problems = append(problems, fmt.Sprintf("%s:%d: %s is registered but is no longer an entry", registryFileName, line.Line, key))
		}
	}
	sort.Strings(problems)
	return problems
}

// --- loading ---

// gateListPackage is the part of go list -json output the gate reads.
type gateListPackage struct {
	ImportPath     string
	Dir            string
	Export         string
	GoFiles        []string
	CgoFiles       []string
	TestGoFiles    []string
	XTestGoFiles   []string
	IgnoredGoFiles []string
	ImportMap      map[string]string
	DepOnly        bool
	Incomplete     bool
	Error          *struct{ Err string }
	DepsErrors     []*struct{ Err string }
}

func gateProjectRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("get working directory: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(wd, "go.mod")); err == nil {
			return wd
		}
		parent := filepath.Dir(wd)
		if parent == wd {
			t.Fatal("could not find the module root")
		}
		wd = parent
	}
}

// gateGoList runs go list -e -deps -export -json for patterns in root.
func gateGoList(t *testing.T, root string, patterns ...string) []*gateListPackage {
	t.Helper()
	args := append([]string{"list", "-e", "-deps", "-export", "-json"}, patterns...)
	cmd := exec.Command("go", args...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOWORK=off")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list failed: %v\n%s", err, stderr.String())
	}
	var packages []*gateListPackage
	decoder := json.NewDecoder(bytes.NewReader(output))
	for {
		pkg := &gateListPackage{}
		if err := decoder.Decode(pkg); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("decode go list output: %v", err)
		}
		packages = append(packages, pkg)
	}
	return packages
}

func gateImporter(fset *token.FileSet, packages []*gateListPackage) types.Importer {
	exports := make(map[string]string)
	for _, pkg := range packages {
		if pkg.Export != "" {
			exports[pkg.ImportPath] = pkg.Export
		}
	}
	return importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		export, ok := exports[path]
		if !ok {
			return nil, fmt.Errorf("no export data for %s", path)
		}
		return os.Open(export)
	})
}

type gateMappedImporter struct {
	base      types.Importer
	importMap map[string]string
}

func (m gateMappedImporter) Import(path string) (*types.Package, error) {
	if mapped, ok := m.importMap[path]; ok {
		path = mapped
	}
	return m.base.Import(path)
}

func gateTypeCheck(fset *token.FileSet, imp types.Importer, path string, files []*ast.File) (*types.Info, []error) {
	info := &types.Info{
		Types:      make(map[ast.Expr]types.TypeAndValue),
		Defs:       make(map[*ast.Ident]types.Object),
		Uses:       make(map[*ast.Ident]types.Object),
		Selections: make(map[*ast.SelectorExpr]*types.Selection),
	}
	var typeErrors []error
	config := &types.Config{
		Importer: imp,
		Error:    func(err error) { typeErrors = append(typeErrors, err) },
	}
	_, _ = config.Check(path, fset, files, info)
	return info, typeErrors
}

// inScope reports whether a module package is checked by the gate.
func inScope(importPath string) bool {
	if importPath != gateModulePath && !strings.HasPrefix(importPath, gateModulePath+"/") {
		return false
	}
	rel := relPackage(importPath)
	if rel == "test" || rel == "tests" || strings.HasPrefix(rel, "test/") || strings.HasPrefix(rel, "tests/") {
		return false
	}
	return !suitePackages[importPath]
}

// scopePatterns lists go list patterns covering the module outside test/ and
// tests/, so that scratch packages the protocol and e2e tests create and
// remove are never loaded.
func scopePatterns(t *testing.T, root string) []string {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("read module root: %v", err)
	}
	patterns := []string{"."}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || name == "test" || name == "tests" || name == "testdata" ||
			strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
			continue
		}
		if _, err := os.Stat(filepath.Join(root, name, "go.mod")); err == nil {
			continue
		}
		patterns = append(patterns, "./"+name+"/...")
	}
	return patterns
}

// testFunctions returns the Test functions the package's _test.go files
// declare, each mapped to whether its file imports test/storeerrecho.
func testFunctions(t *testing.T, fset *token.FileSet, pkg *gateListPackage) map[string]bool {
	t.Helper()
	names := make(map[string]bool)
	for _, name := range append(append([]string(nil), pkg.TestGoFiles...), pkg.XTestGoFiles...) {
		file, err := parser.ParseFile(fset, filepath.Join(pkg.Dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Errorf("parse %s: %v", name, err)
			continue
		}
		importsEcho := false
		for _, spec := range file.Imports {
			if spec.Path.Value == `"`+echoPkgPath+`"` {
				importsEcho = true
			}
		}
		for _, decl := range file.Decls {
			if fd, ok := decl.(*ast.FuncDecl); ok && fd.Recv == nil && strings.HasPrefix(fd.Name.Name, "Test") {
				names[fd.Name.Name] = importsEcho
			}
		}
	}
	return names
}

// runRepositoryGate loads the module and runs the gate over its scope.
func runRepositoryGate(t *testing.T) (*gateResult, map[string]map[string]bool) {
	t.Helper()
	root := gateProjectRoot(t)
	packages := gateGoList(t, root, scopePatterns(t, root)...)
	fset := token.NewFileSet()
	imp := gateImporter(fset, packages)
	rootRel := func(name string) string {
		if rel, err := filepath.Rel(root, name); err == nil {
			return filepath.ToSlash(rel)
		}
		return name
	}

	result := &gateResult{Entries: make(map[string][]string)}
	testFuncs := make(map[string]map[string]bool)
	checked := 0
	for _, pkg := range packages {
		if pkg.DepOnly || !inScope(pkg.ImportPath) {
			continue
		}
		if pkg.Error != nil && strings.Contains(pkg.Error.Err, "build constraints exclude all Go files") && len(pkg.GoFiles) == 0 {
			continue
		}
		if pkg.Error != nil || pkg.Incomplete || len(pkg.DepsErrors) != 0 {
			t.Errorf("load %s: error %v, dependency errors %d, incomplete %v", pkg.ImportPath, pkg.Error, len(pkg.DepsErrors), pkg.Incomplete)
			continue
		}
		if len(pkg.GoFiles) == 0 {
			continue
		}
		var files []*ast.File
		for _, name := range pkg.GoFiles {
			file, err := parser.ParseFile(fset, filepath.Join(pkg.Dir, name), nil, parser.ParseComments|parser.SkipObjectResolution)
			if err != nil {
				t.Errorf("parse %s: %v", name, err)
				continue
			}
			files = append(files, file)
		}
		info, typeErrors := gateTypeCheck(fset, gateMappedImporter{base: imp, importMap: pkg.ImportMap}, pkg.ImportPath, files)
		for _, err := range typeErrors {
			t.Errorf("type-check %s: %v", pkg.ImportPath, err)
		}
		checked++
		analyzePackage(fset, pkg.ImportPath, files, info, result, rootRel)
		testFuncs[pkg.ImportPath] = testFunctions(t, fset, pkg)
	}
	if checked == 0 {
		t.Fatal("no package was type-checked")
	}
	return result, testFuncs
}

func TestStorageErrorRedactionGate(t *testing.T) {
	t.Parallel()

	result, testFuncs := runRepositoryGate(t)

	if os.Getenv("STOREERR_INVENTORY") == "1" {
		calls := append([]portCall(nil), result.Calls...)
		sort.Slice(calls, func(i, j int) bool {
			if calls[i].Pos.Filename != calls[j].Pos.Filename {
				return calls[i].Pos.Filename < calls[j].Pos.Filename
			}
			return calls[i].Pos.Line < calls[j].Pos.Line
		})
		var b strings.Builder
		for _, c := range calls {
			verdict := c.Verdict
			if c.Reason != "" {
				verdict += "（" + c.Reason + "）"
			}
			fmt.Fprintf(&b, "%s:%d %s %s\n", c.Pos.Filename, c.Pos.Line, c.Method, verdict)
		}
		t.Logf("port calls (%d):\n%s", len(calls), b.String())
	}
	if os.Getenv("STOREERR_ENTRIES") == "1" {
		var lines []string
		for pkgPath, names := range result.Entries {
			for _, name := range names {
				lines = append(lines, relPackage(pkgPath)+" "+name)
			}
		}
		sort.Strings(lines)
		t.Logf("entries (%d):\n%s", len(lines), strings.Join(lines, "\n"))
	}

	if len(result.Calls) == 0 {
		t.Fatal("the gate found no storage port call")
	}
	known := map[string]bool{
		"services/impl/session_grant_revocation.go RefreshTokenStore.RemoveOnlineRefreshTokensBySession": false,
		"services/impl/core_device_flow_services.go DeviceFlowStore.FindByUserCode":                      false,
		"services/impl/core_device_flow_services.go DeviceFlowStore.UpdateByUserCode":                    false,
	}
	for _, c := range result.Calls {
		key := c.Pos.Filename + " " + c.Method
		if _, ok := known[key]; ok {
			known[key] = true
		}
		if c.Verdict == "" {
			t.Errorf("%s:%d %s has no verdict", c.Pos.Filename, c.Pos.Line, c.Method)
		}
	}
	for key, found := range known {
		if !found {
			t.Errorf("the gate does not see the known port call %s", key)
		}
	}

	if len(result.Violations) != 0 {
		sort.Slice(result.Violations, func(i, j int) bool { return result.Violations[i].String() < result.Violations[j].String() })
		lines := make([]string, 0, len(result.Violations))
		for _, v := range result.Violations {
			lines = append(lines, v.String())
		}
		t.Errorf("storage port errors reach callers unredacted; wrap them with storeerr.Wrap or storeerr.Fixed and log storeerr.Attr, or add //storeerr:allow <reason>:\n%s", strings.Join(lines, "\n"))
	}

	data, err := os.ReadFile(filepath.Join("testdata", registryFileName))
	if err != nil {
		t.Fatalf("read registry: %v", err)
	}
	registry, problems := parseRegistry(data)
	problems = append(problems, reconcile(result.Entries, registry, testFuncs)...)
	if len(problems) != 0 {
		t.Errorf("entry registry out of step:\n%s", strings.Join(problems, "\n"))
	}
}

// --- fixture ---

// The fixture in testdata/fixture/fixture.go exercises the gate. A line
// carrying "// violation" must yield exactly one violation; a port call line
// carrying "// verdict: <v>" must be judged <v>; no other line may yield a
// violation.

func loadFixture(t *testing.T) (*gateResult, *token.FileSet, string) {
	t.Helper()
	root := gateProjectRoot(t)
	packages := gateGoList(t, root,
		"context", "errors", "fmt", "log/slog",
		storagePkgPath,
		storagePkgPath+"/models",
		gateModulePath+"/session",
		gateModulePath+"/dynamicscheme",
		storeerrPkgPath,
	)
	for _, pkg := range packages {
		if !pkg.DepOnly && (pkg.Error != nil || pkg.Export == "") {
			t.Fatalf("load %s: error %v, export %q", pkg.ImportPath, pkg.Error, pkg.Export)
		}
	}
	fset := token.NewFileSet()
	name, err := filepath.Abs(filepath.Join("testdata", "fixture", "fixture.go"))
	if err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	file, err := parser.ParseFile(fset, name, source, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	info, typeErrors := gateTypeCheck(fset, gateImporter(fset, packages), "example.com/fixture", []*ast.File{file})
	for _, err := range typeErrors {
		t.Errorf("type-check fixture: %v", err)
	}
	if len(typeErrors) != 0 {
		t.FailNow()
	}
	result := &gateResult{Entries: make(map[string][]string)}
	analyzePackage(fset, "example.com/fixture", []*ast.File{file}, info, result, func(string) string { return "fixture.go" })
	return result, fset, string(source)
}

func TestStorageErrorRedactionGateFixture(t *testing.T) {
	t.Parallel()

	result, _, source := loadFixture(t)

	wantViolations := make(map[int]bool)
	wantVerdicts := make(map[int]string)
	for i, line := range strings.Split(source, "\n") {
		if strings.Contains(line, "// violation") {
			wantViolations[i+1] = true
		}
		if _, verdict, ok := strings.Cut(line, "// verdict: "); ok {
			verdict, _, _ = strings.Cut(verdict, " //")
			wantVerdicts[i+1] = strings.TrimSpace(verdict)
		}
	}
	if len(wantViolations) < 8 {
		t.Fatalf("fixture declares %d violations, want at least 8", len(wantViolations))
	}

	gotViolations := make(map[int]int)
	for _, v := range result.Violations {
		gotViolations[v.Pos.Line]++
		if !wantViolations[v.Pos.Line] {
			t.Errorf("unexpected violation %s", v)
		}
	}
	for line := range wantViolations {
		if gotViolations[line] != 1 {
			t.Errorf("line %d: %d violations, want 1", line, gotViolations[line])
		}
	}

	gotVerdicts := make(map[int]string)
	for _, c := range result.Calls {
		gotVerdicts[c.Pos.Line] = c.Verdict
	}
	for line, want := range wantVerdicts {
		if got := gotVerdicts[line]; got != want {
			t.Errorf("line %d: verdict %q, want %q", line, got, want)
		}
	}
	for line := range gotVerdicts {
		if _, ok := wantVerdicts[line]; !ok {
			t.Errorf("line %d: port call without a declared verdict", line)
		}
	}

	wantEntries := []string{"Decorator.FindClientById", "Entry", "EntryThroughFunctionValue", "EntryThroughFunctionVariable", "EntryThroughHelper", "ExportedFunctionVariable", "LoggingDecorator.FindClientById", "NotADecorator.FindClientById", "RedactingStore.FindClientById", "Service.Run", "Service.RunThroughMethodValue"}
	if got := result.Entries["example.com/fixture"]; strings.Join(got, ",") != strings.Join(wantEntries, ",") {
		t.Errorf("entries = %v, want %v", got, wantEntries)
	}
}

func TestStorageErrorRedactionGateReconciliation(t *testing.T) {
	t.Parallel()

	entries := map[string][]string{gateModulePath + "/services/impl": {"Covered", "Excluded", "Unregistered"}}
	testFuncs := map[string]map[string]bool{gateModulePath + "/services/impl": {"TestCovered": true, "TestWithoutEcho": false}}
	registry, problems := parseRegistry([]byte(strings.Join([]string{
		"# comment",
		"services/impl Covered TestCovered",
		"services/impl Excluded excluded: forwarded only",
		"services/impl Stale TestCovered",
		"services/impl Dangling TestMissing",
		"services/impl NoReason excluded:",
		"services/impl NoEcho TestWithoutEcho",
	}, "\n")))
	entries[gateModulePath+"/services/impl"] = append(entries[gateModulePath+"/services/impl"], "Dangling", "NoEcho")
	problems = append(problems, reconcile(entries, registry, testFuncs)...)
	joined := strings.Join(problems, "\n")
	for _, want := range []string{
		"services/impl Unregistered reaches a storage port and is not registered",
		"services/impl Stale is registered but is no longer an entry",
		"services/impl Dangling names test TestMissing",
		"services/impl NoReason excluded without a reason",
		"services/impl NoEcho names test TestWithoutEcho, whose file does not import " + echoPkgPath,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("problems lack %q:\n%s", want, joined)
		}
	}
	for _, unwanted := range []string{"services/impl Covered", "services/impl Excluded "} {
		if strings.Contains(joined, unwanted) {
			t.Errorf("problems mention %q:\n%s", unwanted, joined)
		}
	}
}

// TestStorageErrorRedactionEchoStoresCoverEveryPort checks that the echo
// stores of test/storeerrecho implement every port interface.
func TestStorageErrorRedactionEchoStoresCoverEveryPort(t *testing.T) {
	t.Parallel()

	root := gateProjectRoot(t)
	const echoPath = echoPkgPath
	packages := gateGoList(t, root, "./storage", "./session", "./keymgmt", "./dynamicscheme", "./test/storeerrecho")
	fset := token.NewFileSet()
	imp := gateImporter(fset, packages)
	echoPkg, err := imp.Import(echoPath)
	if err != nil {
		t.Fatalf("import %s: %v", echoPath, err)
	}
	var echoTypes []types.Type
	for _, name := range echoPkg.Scope().Names() {
		if tn, ok := echoPkg.Scope().Lookup(name).(*types.TypeName); ok {
			echoTypes = append(echoTypes, tn.Type())
		}
	}

	var ports []*types.Named
	storagePkg, err := imp.Import(storagePkgPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range storagePkg.Scope().Names() {
		if tn, ok := storagePkg.Scope().Lookup(name).(*types.TypeName); ok {
			if named, ok := tn.Type().(*types.Named); ok && isPortInterface(named) {
				ports = append(ports, named)
			}
		}
	}
	for qualified := range namedPorts {
		path, name := qualified[:strings.LastIndex(qualified, ".")], qualified[strings.LastIndex(qualified, ".")+1:]
		pkg, err := imp.Import(path)
		if err != nil {
			t.Fatal(err)
		}
		ports = append(ports, pkg.Scope().Lookup(name).Type().(*types.Named))
	}
	if len(ports) < 20 {
		t.Fatalf("found %d ports, want at least 20", len(ports))
	}

	stringType := types.Typ[types.String]
	for _, port := range ports {
		var iface *types.Interface
		if port.TypeParams().Len() > 0 {
			args := make([]types.Type, port.TypeParams().Len())
			for i := range args {
				args[i] = stringType
			}
			inst, err := types.Instantiate(nil, port, args, true)
			if err != nil {
				t.Fatal(err)
			}
			iface = inst.Underlying().(*types.Interface)
		} else {
			iface = port.Underlying().(*types.Interface)
		}
		covered := false
		for _, echoType := range echoTypes {
			candidate := echoType
			if named, ok := echoType.(*types.Named); ok && named.TypeParams().Len() > 0 {
				args := make([]types.Type, named.TypeParams().Len())
				for i := range args {
					args[i] = stringType
				}
				inst, err := types.Instantiate(nil, named, args, true)
				if err != nil {
					continue
				}
				candidate = inst
			}
			if types.Implements(types.NewPointer(candidate), iface) {
				covered = true
				break
			}
		}
		if !covered {
			t.Errorf("no echo store in test/storeerrecho implements %s", types.TypeString(port, nil))
		}
	}
}
