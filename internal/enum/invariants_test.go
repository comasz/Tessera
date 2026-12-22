package enum

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The package is safe because of what it cannot reach. These tests read its own
// source, so an edit that gives it a way onto the network, a second way to ask
// the prober, or a way to retry has to change them and be looked at.

func parseSource(t *testing.T) map[string]*ast.File {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	files := map[string]*ast.File{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Clean(name), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = f
	}
	if len(files) == 0 {
		t.Fatal("no source files found")
	}
	return files
}

func TestThePackageImportsNothingThatReachesANetwork(t *testing.T) {
	allowed := map[string]bool{
		"context": true, "errors": true, "fmt": true, "net/netip": true, "slices": true, "strconv": true,
		"strings": true, "sync": true, "sync/atomic": true, "time": true, "unicode": true,
		"github.com/comasz/tessera/internal/authz":     true,
		"github.com/comasz/tessera/internal/discovery": true,
		"github.com/comasz/tessera/internal/settings":  true,
		"github.com/comasz/tessera/internal/transport": true,
	}
	for name, f := range parseSource(t) {
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if !allowed[path] {
				t.Errorf("%s imports %s, which is not on the list this package may use (net, net/http, crypto/tls, os, os/exec, syscall and unsafe are the ones that matter)", name, path)
			}
			if imp.Name != nil {
				t.Errorf("%s imports %s under the name %s: a renamed import hides what is used", name, path, imp.Name.Name)
			}
		}
	}
}

// used lists the names a package qualifier selects, such as transport.Banner.
func used(t *testing.T, qualifier string) []string {
	t.Helper()
	seen := map[string]bool{}
	for _, f := range parseSource(t) {
		ast.Inspect(f, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == qualifier {
					seen[sel.Sel.Name] = true
				}
			}
			return true
		})
	}
	var out []string
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func TestOfTheTransportOnlyTheProberAndItsAnswersAreUsed(t *testing.T) {
	// No Layer, no Check, no Client, no Sources: the package cannot build a
	// prober, choose a tier or an approval, or make a request of its own.
	want := "Banner,ErrInvalidRequest,ErrNoSuchHost,ErrRateLimited,ErrRefused,Prober,Resolution"
	if got := strings.Join(used(t, "transport"), ","); got != want {
		t.Errorf("uses transport.{%s}, want transport.{%s}", got, want)
	}
}

func TestOfTheEngineOnlyTwoReasonsAndTheScopeTypeAreUsed(t *testing.T) {
	// Reading the reason a refusal gave is all the package does with authz. It
	// never builds a warrant, an engine, a request or an approval.
	want := "ErrAddressNotPermitted,ErrOutOfScope,Scope"
	if got := strings.Join(used(t, "authz"), ","); got != want {
		t.Errorf("uses authz.{%s}, want authz.{%s}", got, want)
	}
}

func TestOfTimeOnlyTheClockIsUsed(t *testing.T) {
	// No sleeping, no timers, no deadlines: a run waits for nothing but the
	// transport, which has its own limits.
	if got := strings.Join(used(t, "time"), ","); got != "Now,Time" {
		t.Errorf("uses time.{%s}, want time.{Now,Time}", got)
	}
}

func TestTheProberInterfaceHoldsTwoMethodsAndNoMore(t *testing.T) {
	var methods []string
	for _, f := range parseSource(t) {
		ast.Inspect(f, func(n ast.Node) bool {
			ts, ok := n.(*ast.TypeSpec)
			if !ok || ts.Name.Name != "Prober" {
				return true
			}
			it, ok := ts.Type.(*ast.InterfaceType)
			if !ok {
				t.Fatal("Prober is not an interface")
			}
			for _, m := range it.Methods.List {
				if len(m.Names) != 1 {
					t.Fatalf("Prober embeds or lists something unexpected: %+v", m)
				}
				methods = append(methods, m.Names[0].Name)
			}
			return true
		})
	}
	sort.Strings(methods)
	if got := strings.Join(methods, ","); got != "Banner,Resolve" {
		t.Errorf("Prober has methods %s: a way to look a name up and a way to listen at a port, and nothing that sends", got)
	}
}

// callsTo returns where a method with this name is called, as "function" names,
// together with the call itself and the loops that enclose it.
type site struct {
	fn    string
	call  *ast.CallExpr
	loops []*ast.RangeStmt
	fors  int
}

func callsTo(t *testing.T, method string) []site {
	t.Helper()
	var out []site
	for _, f := range parseSource(t) {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			var stack []ast.Node
			ast.Inspect(fn, func(n ast.Node) bool {
				if n == nil {
					stack = stack[:len(stack)-1]
					return true
				}
				stack = append(stack, n)
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == method {
					s := site{fn: fn.Name.Name, call: call}
					for _, anc := range stack {
						switch a := anc.(type) {
						case *ast.RangeStmt:
							s.loops = append(s.loops, a)
						case *ast.ForStmt:
							s.fors++
						}
					}
					out = append(out, s)
				}
				return true
			})
		}
	}
	return out
}

func TestEachKindOfAskIsMadeInOnePlace(t *testing.T) {
	for method, fn := range map[string]string{"Resolve": "lookup", "Banner": "contact"} {
		sites := callsTo(t, method)
		if len(sites) != 1 || sites[0].fn != fn {
			t.Errorf("%s is called at %d places %v, want exactly one, in %s", method, len(sites), funcs(sites), fn)
		}
	}
}

func funcs(ss []site) []string {
	var out []string
	for _, s := range ss {
		out = append(out, s.fn)
	}
	return out
}

func TestEveryContactIsForTheNameItWasGivenNotForAnAddress(t *testing.T) {
	// The one call of Banner passes the parameter called name through, and what a
	// lookup reported (an Addrs field, or the Addr of a banner) appears nowhere in
	// its arguments.
	s := callsTo(t, "Banner")[0]
	if len(s.call.Args) != 3 {
		t.Fatalf("Banner is called with %d arguments", len(s.call.Args))
	}
	if id, ok := s.call.Args[1].(*ast.Ident); !ok || id.Name != "name" {
		t.Errorf("the host passed to Banner is not the parameter called name")
	}
	for _, f := range parseSource(t) {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "contact" {
				continue
			}
			for _, p := range fn.Type.Params.List {
				for _, n := range p.Names {
					if n.Name == "name" {
						if id, ok := p.Type.(*ast.Ident); !ok || id.Name != "string" {
							t.Errorf("name is not a string")
						}
						return
					}
				}
			}
			t.Fatal("contact has no parameter called name")
		}
	}
	t.Fatal("contact not found")
}

func TestAContactIsOnlyEverMadeInsideTheLoopOverThePorts(t *testing.T) {
	// One attempt per port, in order, and no other loop around it: that is what
	// keeps a name from being retried or swept.
	s := callsToChecker(t, "contact")
	if len(s) != 1 || s[0].fn != "look" {
		t.Fatalf("contact is called from %v, want only look", funcs(s))
	}
	if s[0].fors != 0 || len(s[0].loops) != 1 || exprString(s[0].loops[0].X) != "c.cfg.Ports" {
		t.Errorf("the call of contact is inside %d range loops (%s) and %d for loops, want exactly one range over c.cfg.Ports", len(s[0].loops), loopOver(s[0].loops), s[0].fors)
	}
	l := callsToChecker(t, "lookup")
	if len(l) != 1 || l[0].fn != "look" || l[0].fors != 0 || len(l[0].loops) != 0 {
		t.Errorf("lookup is called from %v inside loops %d: a name is looked up once", funcs(l), len(l[0].loops))
	}
}

func loopOver(ls []*ast.RangeStmt) string {
	var out []string
	for _, l := range ls {
		out = append(out, exprString(l.X))
	}
	return strings.Join(out, ", ")
}

// callsToChecker finds calls of a method of the checker, by selector name.
func callsToChecker(t *testing.T, method string) []site { return callsTo(t, method) }

func exprString(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return exprString(x.X) + "." + x.Sel.Name
	}
	return "?"
}

func TestThereIsOnePoolOfWorkersAndNothingElseRunsInTheBackground(t *testing.T) {
	n := 0
	for _, f := range parseSource(t) {
		ast.Inspect(f, func(node ast.Node) bool {
			if _, ok := node.(*ast.GoStmt); ok {
				n++
			}
			return true
		})
	}
	if n != 1 {
		t.Errorf("%d go statements, want exactly the one that starts the workers", n)
	}
}

func TestNothingInThePackageBuildsAWarrantOrReadsAResolvedAddressAsAPermit(t *testing.T) {
	// A report of addresses is stored and never passed on: the only uses of the
	// Addrs field are the copy into the host and the length check before contact.
	var uses []string
	for name, f := range parseSource(t) {
		ast.Inspect(f, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "Addrs" {
				uses = append(uses, name+":"+exprString(sel.X))
			}
			return true
		})
	}
	sort.Strings(uses)
	// liveness.go: res.Addrs (cloned into the host), h.Addrs (assigned, length-checked);
	// host.go and plan.go declare or mention none beyond the field itself.
	if got := strings.Join(uses, ","); got != "liveness.go:h,liveness.go:h,liveness.go:res" {
		t.Errorf("Addrs is used at %s: a reported address must not feed a decision or a contact", got)
	}
}
