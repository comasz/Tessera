package transport

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The chokepoint only holds if nothing in this package opens a route around it.
// These checks read the package's own source, so a later edit that adds a
// second way onto the network fails here and has to be looked at.

func parsePackage(t *testing.T) map[string]*ast.File {
	t.Helper()
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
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

func TestNoRouteAroundTheEnforcer(t *testing.T) {
	// Package-level ways of reaching a network that skip the enforced client and
	// the guarded dialler. None may appear anywhere in this package.
	banned := map[string]map[string]bool{
		"http": {"DefaultClient": true, "DefaultTransport": true, "Get": true, "Head": true, "Post": true,
			"PostForm": true, "ProxyFromEnvironment": true, "ProxyURL": true},
		"net": {"Dial": true, "DialTimeout": true, "DialTCP": true, "DialUDP": true, "DialIP": true,
			"DialUnix": true, "ListenPacket": true},
		"tls": {"Dial": true, "DialWithDialer": true, "Dialer": true},
	}
	for name, f := range parsePackage(t) {
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && banned[id.Name][sel.Sel.Name] {
				t.Errorf("%s uses %s.%s, which is a way onto the network that skips the enforcer", name, id.Name, sel.Sel.Name)
			}
			return true
		})
	}
}

func TestThereIsOneTransportAndOneDialler(t *testing.T) {
	// Every connection comes from the one net.Dialer in dial.go, wrapped by the
	// guard, and every request from the one http.Transport built in newTransport.
	count := map[string][]string{}
	dialCalls := map[string]int{}
	for name, f := range parsePackage(t) {
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CompositeLit:
				if sel, ok := x.Type.(*ast.SelectorExpr); ok {
					if id, ok := sel.X.(*ast.Ident); ok {
						switch id.Name + "." + sel.Sel.Name {
						case "http.Transport", "net.Dialer", "http.Client", "tls.Dialer":
							count[id.Name+"."+sel.Sel.Name] = append(count[id.Name+"."+sel.Sel.Name], name)
						}
					}
				}
			case *ast.CallExpr:
				// A call of a DialContext method, as opposed to naming it as a value.
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "DialContext" {
					dialCalls[name]++
				}
			}
			return true
		})
	}
	for lit, want := range map[string]string{
		"http.Transport": "http.go", "net.Dialer": "dial.go", "http.Client": "http.go",
	} {
		if got := count[lit]; len(got) != 1 || got[0] != want {
			t.Errorf("%s is built in %v, want exactly once in %s", lit, got, want)
		}
	}
	if len(count["tls.Dialer"]) != 0 {
		t.Error("a tls.Dialer is built: connections must come from the guarded dialler")
	}
	if len(dialCalls) != 1 || dialCalls["dial.go"] != 1 {
		t.Errorf("DialContext is called in %v, want exactly one call, in dial.go", dialCalls)
	}
}

func TestEveryNetworkSendIsBehindADecision(t *testing.T) {
	// The only place a request is handed to the network transport is the
	// enforcer, and it comes after the call to Decide.
	for name, f := range parsePackage(t) {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			var sends, decides []token.Pos
			ast.Inspect(fn, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
					switch {
					case sel.Sel.Name == "RoundTrip" && isInner(sel.X):
						sends = append(sends, call.Pos())
					case sel.Sel.Name == "Decide":
						decides = append(decides, call.Pos())
					}
				}
				return true
			})
			if len(sends) == 0 {
				continue
			}
			if name != "http.go" || fn.Name.Name != "RoundTrip" {
				t.Errorf("%s: %s hands a request to the network transport; only the enforcer's RoundTrip may", name, fn.Name.Name)
				continue
			}
			if len(sends) != 1 || len(decides) != 1 || decides[0] > sends[0] {
				t.Errorf("RoundTrip must decide exactly once, before it sends exactly once")
			}
		}
	}
}

// isInner reports whether x is the enforcer's inner transport (e.inner).
func isInner(x ast.Expr) bool {
	sel, ok := x.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "inner"
}

func TestEveryRequestWaitsForTheRateLimitBeforeItIsDecided(t *testing.T) {
	// The enforcer takes its slot under the rate limits exactly once, ahead of
	// the decision, so the decision is made right before the send and a wait
	// cannot carry a request past the end of its warrant.
	for name, f := range parsePackage(t) {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || name != "http.go" || fn.Name.Name != "RoundTrip" {
				continue
			}
			var waits, decides []token.Pos
			ast.Inspect(fn, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
						switch {
						case sel.Sel.Name == "wait" && isLimiter(sel.X):
							waits = append(waits, call.Pos())
						case sel.Sel.Name == "Decide":
							decides = append(decides, call.Pos())
						}
					}
				}
				return true
			})
			if len(waits) != 1 || len(decides) != 1 || waits[0] > decides[0] {
				t.Errorf("RoundTrip must wait for the rate limit exactly once, before it decides")
			}
			return
		}
	}
	t.Error("the enforcer's RoundTrip was not found")
}

// isLimiter reports whether x is the layer's limiter (c.layer.limiter).
func isLimiter(x ast.Expr) bool {
	sel, ok := x.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "limiter"
}
