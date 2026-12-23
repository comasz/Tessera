package transport

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"reflect"
	"sort"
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
	// enforcer, and it comes after the call to decide, the client's one way of
	// asking the engine (see TestTheEngineIsAskedInOnePlaceForEachKindOfRequest).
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
					case sel.Sel.Name == "decide":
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
						case sel.Sel.Name == "decide":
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

// callSites returns, for every call of a method or function with the given
// name, the file and the function it is called in ("dial.go DialContext").
func callSites(t *testing.T, name string) []string {
	t.Helper()
	var sites []string
	for file, f := range parsePackage(t) {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == name {
						sites = append(sites, file+" "+fn.Name.Name)
					}
				}
				return true
			})
		}
	}
	return sites
}

// calledIn returns, for the named function of the named file, the position of
// each call it makes of each method or function in names, by name. A call of a
// function of this package and a call of a method both count.
func calledIn(t *testing.T, file, fn string, names ...string) map[string][]token.Pos {
	t.Helper()
	files := parsePackage(t)
	f, ok := files[file]
	if !ok {
		t.Fatalf("%s was not found", file)
	}
	pos := map[string][]token.Pos{}
	found := false
	for _, d := range f.Decls {
		decl, ok := d.(*ast.FuncDecl)
		if !ok || decl.Name.Name != fn {
			continue
		}
		found = true
		ast.Inspect(decl, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			var called string
			var onLimiter bool
			switch fun := call.Fun.(type) {
			case *ast.SelectorExpr: // a method, or a function of another package
				called, onLimiter = fun.Sel.Name, isLimiter(fun.X)
			case *ast.Ident: // a function of this package
				called = fun.Name
			default:
				return true
			}
			for _, name := range names {
				switch {
				case called != name:
				case name == "wait" && !onLimiter:
				default:
					pos[name] = append(pos[name], call.Pos())
				}
			}
			return true
		})
	}
	if !found {
		t.Fatalf("%s has no function %s", file, fn)
	}
	return pos
}

// inOrder fails unless every step is called exactly once in fn, in the order
// given.
func inOrder(t *testing.T, file, fn string, steps ...string) {
	t.Helper()
	pos := calledIn(t, file, fn, steps...)
	for _, step := range steps {
		if len(pos[step]) != 1 {
			t.Fatalf("%s must call %s exactly once, found %d", fn, step, len(pos[step]))
		}
	}
	for i := 1; i < len(steps); i++ {
		if pos[steps[i-1]][0] > pos[steps[i]][0] {
			t.Fatalf("%s must call %s before %s", fn, steps[i-1], steps[i])
		}
	}
}

func TestEveryRawConnectionIsCheckedBegunThenDialled(t *testing.T) {
	// The one function that makes a raw connection checks the target, begins
	// (budget, rate limit slot, the engine's decision), and only then opens the
	// connection, each exactly once and in that order.
	inOrder(t, "probe.go", "probe", "checkProbeTarget", "begin", "open")
}

func TestEveryRawOperationBeginsByWaitingForTheRateLimitAndThenDeciding(t *testing.T) {
	// begin is the start of every operation of a prober. It takes its slot under
	// the rate limits once and has the engine decide once, in that order, so a
	// wait can never carry an operation past the end of its warrant.
	inOrder(t, "probe.go", "begin", "wait", "Decide")
}

func TestConnectionsAreOnlyOpenedFromTheTwoGuardedPaths(t *testing.T) {
	// dialer.open is the one way a connection is made. The HTTP transport reaches
	// it through DialContext, behind the enforcer's wait and decision, and a raw
	// probe through probe, behind its own. Nothing else may call it, and the
	// connect beneath it is only reached through it. The lookup and the check of
	// its answer (verified) are reached through open, and by a name lookup, which
	// makes no connection and has its own test below.
	want := map[string][]string{
		"open":     {"dial.go DialContext", "probe.go probe"},
		"verified": {"dial.go open", "resolve.go Resolve"},
		"connect":  {"dial.go open"},
	}
	for name, sites := range want {
		got := callSites(t, name)
		if len(got) != len(sites) {
			t.Errorf("%s is called from %v, want only %v", name, got, sites)
			continue
		}
		for _, w := range sites {
			found := false
			for _, g := range got {
				found = found || g == w
			}
			if !found {
				t.Errorf("%s is called from %v, want only %v", name, got, sites)
			}
		}
	}
}

func TestANameLookupChecksItsHostBeginsAndOnlyThenLooksUp(t *testing.T) {
	// A lookup of a name in scope is held to the order a connection is: the host
	// is checked, the operation begins (budget, rate limit slot, decision and
	// record), and only then is the name looked up and its answer judged. It
	// makes no connection of its own.
	inOrder(t, "resolve.go", "Resolve", "checkProbeHost", "begin", "verified")
	pos := calledIn(t, "resolve.go", "Resolve", "open", "connect", "dialTCP", "DialContext", "LookupNetIP")
	for name, at := range pos {
		if len(at) != 0 {
			t.Errorf("Resolve calls %s, which is for connecting or for looking up a name outside the answer check", name)
		}
	}
}

func TestNamesAreLookedUpInOnePlace(t *testing.T) {
	// The resolver is asked only in verified, which judges the whole answer
	// before it returns it. A second place that looked a name up would hand a
	// scanner addresses nobody had checked.
	got := callSites(t, "LookupNetIP")
	if len(got) != 1 || got[0] != "dial.go verified" {
		t.Errorf("LookupNetIP is called from %v, want only dial.go verified", got)
	}
}

func TestNothingHandsAScannerAConnectionItCouldWriteTo(t *testing.T) {
	// A prober answers with data about what a server showed. If any exported
	// function took or returned a connection, a writer or a callback over one,
	// a scanner could send bytes of its own choosing to a target.
	writable := map[string]bool{
		"net.Conn": true, "net.TCPConn": true, "tls.Conn": true, "net.Dialer": true,
		"io.Writer": true, "io.ReadWriter": true, "io.ReadWriteCloser": true, "io.WriteCloser": true,
	}
	mentions := func(n ast.Node) (found string) {
		ast.Inspect(n, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok && writable[id.Name+"."+sel.Sel.Name] {
					found = id.Name + "." + sel.Sel.Name
				}
			}
			return found == ""
		})
		return found
	}
	exportedRecv := func(fn *ast.FuncDecl) bool {
		if fn.Recv == nil || len(fn.Recv.List) == 0 {
			return true
		}
		t := fn.Recv.List[0].Type
		if star, ok := t.(*ast.StarExpr); ok {
			t = star.X
		}
		id, ok := t.(*ast.Ident)
		return ok && id.IsExported()
	}
	for file, f := range parsePackage(t) {
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if d.Name.IsExported() && exportedRecv(d) {
					if m := mentions(d.Type); m != "" {
						t.Errorf("%s: exported %s mentions %s", file, d.Name.Name, m)
					}
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					ts, ok := spec.(*ast.TypeSpec)
					if !ok || !ts.Name.IsExported() {
						continue
					}
					if st, ok := ts.Type.(*ast.StructType); ok {
						for _, fld := range st.Fields.List {
							for _, name := range fld.Names {
								if name.IsExported() {
									if m := mentions(fld.Type); m != "" {
										t.Errorf("%s: exported field %s.%s mentions %s", file, ts.Name.Name, name.Name, m)
									}
								}
							}
						}
					}
					if it, ok := ts.Type.(*ast.InterfaceType); ok {
						if m := mentions(it); m != "" {
							t.Errorf("%s: exported interface %s mentions %s", file, ts.Name.Name, m)
						}
					}
				}
			}
		}
	}
}

func TestTLSIsOnlyLaidOverTheGuardedConnectionAndVerificationIsOnlySkippedOnce(t *testing.T) {
	// tls.Client wraps a connection that already came from the guarded dialer;
	// it is called in one place, and tls.Server never. Skipping certificate
	// verification is what a handshake probe does so it can read any
	// certificate; it is set in one place and never on the HTTP side.
	var tlsCalls, skips []string
	for file, f := range parsePackage(t) {
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
					if id, ok := sel.X.(*ast.Ident); ok && id.Name == "tls" && (sel.Sel.Name == "Client" || sel.Sel.Name == "Server") {
						tlsCalls = append(tlsCalls, file+" tls."+sel.Sel.Name)
					}
				}
			case *ast.Ident:
				if x.Name == "InsecureSkipVerify" {
					skips = append(skips, file)
				}
			}
			return true
		})
	}
	if len(tlsCalls) != 1 || tlsCalls[0] != "probe.go tls.Client" {
		t.Errorf("tls.Client or tls.Server is called from %v, want only tls.Client in probe.go", tlsCalls)
	}
	if len(skips) != 1 || skips[0] != "probe.go" {
		t.Errorf("InsecureSkipVerify appears in %v, want once, in probe.go", skips)
	}
}

func TestTheEngineIsAskedInOnePlaceForEachKindOfRequest(t *testing.T) {
	// Each way of asking the engine has one call site, so a new route onto the
	// network cannot decide (or skip deciding) by a path nobody reads. A request
	// to a target is decided in the client's decide and in a prober's begin; a passive
	// lookup at a source only in the client's decide; and the address check for
	// either kind only in checkAnswer, which verified and control both use.
	want := map[string][]string{
		"decide":            {"http.go RoundTrip"},
		"Decide":            {"http.go decide", "probe.go begin"},
		"DecideSource":      {"http.go decide"},
		"CheckResolved":     {"dial.go checkAnswer"},
		"CheckSourceAnswer": {"dial.go checkAnswer"},
		"checkAnswer":       {"dial.go verified", "dial.go control"},
		"admit":             {"http.go RoundTrip"},
		"dialTCP":           {"dial.go connect"},
	}
	for name, sites := range want {
		got := callSites(t, name)
		sort.Strings(got)
		sort.Strings(sites)
		if strings.Join(got, ",") != strings.Join(sites, ",") {
			t.Errorf("%s is called from %v, want only %v", name, got, sites)
		}
	}
}

func TestASourceRequestIsAdmittedBeforeItTakesASlotAndIsDecided(t *testing.T) {
	for name, f := range parsePackage(t) {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || name != "http.go" || fn.Name.Name != "RoundTrip" {
				continue
			}
			var admits, waits []token.Pos
			ast.Inspect(fn, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
						switch {
						case sel.Sel.Name == "admit":
							admits = append(admits, call.Pos())
						case sel.Sel.Name == "wait" && isLimiter(sel.X):
							waits = append(waits, call.Pos())
						}
					}
				}
				return true
			})
			if len(admits) != 1 || len(waits) != 1 || admits[0] > waits[0] {
				t.Error("RoundTrip must admit a source request exactly once, before it waits for a slot")
			}
			return
		}
	}
	t.Error("the enforcer's RoundTrip was not found")
}

func TestWhichRulesJudgeAnAddressDependsOnlyOnTheDialersBinding(t *testing.T) {
	// checkAnswer is where a connection's address is judged. It chooses the rules
	// for a source by the dialer's own binding, never by anything a request says.
	for name, f := range parsePackage(t) {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || name != "dial.go" || fn.Name.Name != "checkAnswer" {
				continue
			}
			read := map[string]bool{}
			ast.Inspect(fn, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok {
					if id, ok := sel.X.(*ast.Ident); ok && id.Name == "d" {
						read[sel.Sel.Name] = true
					}
				}
				return true
			})
			for _, field := range []string{"layer", "check", "source", "request"} {
				delete(read, field)
			}
			if len(read) != 0 {
				t.Errorf("checkAnswer reads %v of the dialer besides its binding", read)
			}
			return
		}
	}
	t.Error("checkAnswer was not found")
}

func TestTheDialSeamIsNeverSetByProductionCode(t *testing.T) {
	// Layer.dial replaces how a checked address is connected to. It is for tests,
	// which cannot let a real connection go to a documentation address. Nothing
	// outside a test file may assign it, in a literal or otherwise, and the only
	// place that reads it is dialTCP.
	for name, f := range parsePackage(t) {
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.AssignStmt:
				for _, lhs := range x.Lhs {
					if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "dial" {
						t.Errorf("%s assigns a field named dial; only tests may set the dial seam", name)
					}
				}
			case *ast.KeyValueExpr:
				if id, ok := x.Key.(*ast.Ident); ok && id.Name == "dial" {
					t.Errorf("%s sets a field named dial in a literal; only tests may set the dial seam", name)
				}
			case *ast.SelectorExpr:
				if x.Sel.Name == "dial" && name != "dial.go" && name != "layer.go" {
					t.Errorf("%s reads a field named dial; only dialTCP does", name)
				}
			}
			return true
		})
	}
}

func TestNothingLetsACallerChooseWhereASourceIsAsked(t *testing.T) {
	// The caller names a warrant, a run and a subject, and picks a source by
	// name. If the API took a URL, a path, a header or a host, a lookup at a
	// source could be pointed anywhere.
	check := reflect.TypeOf(PassiveCheck{})
	var fields []string
	for i := range check.NumField() {
		fields = append(fields, check.Field(i).Name)
	}
	if strings.Join(fields, ",") != "WarrantID,RunID,Subject" {
		t.Errorf("PassiveCheck has the fields %v; any new one must be reviewed as a way to steer a lookup", fields)
	}
	for _, c := range []struct {
		recv reflect.Type
		name string
		in   []reflect.Kind
	}{
		{reflect.TypeOf(&Sources{}), "Fetch", []reflect.Kind{reflect.Interface, reflect.String}},
		{reflect.TypeOf(&Sources{}), "Names", nil},
		{reflect.TypeOf(&Sources{}), "Subject", nil},
		{reflect.TypeOf(&Layer{}), "Sources", []reflect.Kind{reflect.Struct}},
	} {
		m, ok := c.recv.MethodByName(c.name)
		if !ok {
			t.Errorf("%v has no method %s", c.recv, c.name)
			continue
		}
		var in []reflect.Kind
		for i := 1; i < m.Type.NumIn(); i++ { // the receiver is first
			in = append(in, m.Type.In(i).Kind())
		}
		if fmt.Sprint(in) != fmt.Sprint(c.in) {
			t.Errorf("%v.%s takes %v, want %v", c.recv, c.name, in, c.in)
		}
	}
	var exported []string
	st := reflect.TypeOf(&Sources{})
	for i := range st.NumMethod() {
		exported = append(exported, st.Method(i).Name)
	}
	if strings.Join(exported, ",") != "Fetch,Names,Subject" {
		t.Errorf("Sources has the methods %v, want only Fetch, Names and Subject (which only reads)", exported)
	}
}

// funcCallSites is callSites for a function of this package as well as a method:
// it matches a call by name whether or not it is written with a receiver.
func funcCallSites(t *testing.T, name string) []string {
	t.Helper()
	var sites []string
	for file, f := range parsePackage(t) {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					switch fun := call.Fun.(type) {
					case *ast.Ident:
						if fun.Name == name {
							sites = append(sites, file+" "+fn.Name.Name)
						}
					case *ast.SelectorExpr:
						if fun.Sel.Name == name {
							sites = append(sites, file+" "+fn.Name.Name)
						}
					}
				}
				return true
			})
		}
	}
	return sites
}

func TestAFrontPageIsAskedForInOnePlaceAndInTheOrderOfEveryOtherDoor(t *testing.T) {
	// Page checks the host and port the way a probe does, and only then asks the
	// page client, which waits for its slot, is decided and is address-checked in
	// the enforcer like every request. The URL is built in Page and nowhere else,
	// from the host, the port and the scheme the caller chose and a path that is
	// written in the function.
	inOrder(t, "web.go", "Page", "checkProbeTarget", "pageURL", "Do")
	if got := funcCallSites(t, "pageURL"); len(got) != 1 || got[0] != "web.go Page" {
		t.Errorf("pageURL is called from %v, want only web.go Page", got)
	}
	got := callSites(t, "Do")
	sort.Strings(got)
	if want := "http.go Do,http.go Get,http.go Head,source.go Fetch,web.go Page"; strings.Join(got, ",") != want {
		t.Errorf("Do is called from %v, want %s: a new way to make a request has to be looked at", got, want)
	}
}

func TestEachKindOfClientIsBuiltInOnePlaceWithItsOwnBinding(t *testing.T) {
	got := funcCallSites(t, "newClient")
	sort.Strings(got)
	if want := "layer.go Client,probe.go Prober,source.go Sources"; strings.Join(got, ",") != want {
		t.Errorf("newClient is called from %v, want %s", got, want)
	}
	var built []string
	for name, f := range parsePackage(t) {
		ast.Inspect(f, func(n ast.Node) bool {
			if lit, ok := n.(*ast.CompositeLit); ok {
				if id, ok := lit.Type.(*ast.Ident); ok && id.Name == "webBinding" {
					built = append(built, name)
				}
			}
			return true
		})
	}
	if len(built) != 1 || built[0] != "probe.go" {
		t.Errorf("a webBinding is built in %v, want once, in probe.go", built)
	}
}

func TestAFrontPageClientIsTheOnlyOneThatSkipsHTTPClientAndItsBodyIsNeverRead(t *testing.T) {
	// A request reaches the enforcer through http.Client for every client but the
	// front page one, which calls the enforcer itself (Transport.RoundTrip), once,
	// in Do. Where the body of a response is read is also one place, and it is
	// not reached when the client has a web binding.
	got := callSites(t, "RoundTrip")
	sort.Strings(got)
	if want := "http.go Do,http.go RoundTrip"; strings.Join(got, ",") != want {
		t.Errorf("RoundTrip is called from %v, want %s", got, want)
	}
	if got := funcCallSites(t, "readCapped"); len(got) != 1 || got[0] != "http.go Do" {
		t.Errorf("readCapped is called from %v, want only http.go Do", got)
	}
	for _, f := range parsePackage(t) {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "Do" || fn.Recv == nil {
				continue
			}
			// The read is inside an if whose condition is c.web == nil.
			guarded := false
			ast.Inspect(fn, func(n ast.Node) bool {
				is, ok := n.(*ast.IfStmt)
				if !ok || types.ExprString(is.Cond) != "c.web == nil" {
					return true
				}
				ast.Inspect(is.Body, func(m ast.Node) bool {
					if call, ok := m.(*ast.CallExpr); ok {
						if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "readCapped" {
							guarded = true
						}
					}
					return true
				})
				return true
			})
			if !guarded {
				t.Error("readCapped in Do is not behind the check that the client has no web binding")
			}
			return
		}
	}
	t.Error("Client.Do was not found")
}

func TestNothingLetsACallerChooseWhatAFrontPageRequestSays(t *testing.T) {
	// The caller gives a host, a port and whether to use TLS. If Page took a URL,
	// a path, a header or a method, the request could be made to say anything.
	m, ok := reflect.TypeOf(&Prober{}).MethodByName("Page")
	if !ok {
		t.Fatal("Prober has no method Page")
	}
	var in []reflect.Kind
	for i := 1; i < m.Type.NumIn(); i++ {
		in = append(in, m.Type.In(i).Kind())
	}
	if want := []reflect.Kind{reflect.Interface, reflect.String, reflect.Int, reflect.Bool}; fmt.Sprint(in) != fmt.Sprint(want) {
		t.Errorf("Page takes %v, want %v", in, want)
	}
	// What comes back holds only numbers, text and a map of text: nothing that can be written to.
	var fields []string
	pt := reflect.TypeOf(Page{})
	for i := range pt.NumField() {
		fields = append(fields, pt.Field(i).Name+" "+pt.Field(i).Type.String())
	}
	want := "Port int,Secure bool,Status int,Proto string,Header map[string][]string,Redirect *transport.Redirect"
	if got := strings.Join(fields, ","); got != want {
		t.Errorf("Page has the fields %s, want %s: any new one has to be looked at", got, want)
	}
}
