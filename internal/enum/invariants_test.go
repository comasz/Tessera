package enum

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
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
		// The stored form of a run is read and written here, from and to bytes: it
		// is the store, in another package, that touches a file.
		"bytes": true, "encoding/json": true, "io": true, "math": true, "unicode/utf8": true,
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
	// prober, choose a tier or an approval, or make a request of its own. The
	// Action names are the labels the audit log uses, read to count its records,
	// and Binding is how a prober says which warrant and run it was bound to. The
	// four answers are the ones a server gives an offer, and OfferResult is the
	// answer that holds one.
	want := "ActionBanner,ActionGet,ActionHandshake,ActionOffer,ActionResolve,AnswerAccepted,AnswerDeclinedByAlert,AnswerDeclinedByClose,AnswerDeclinedByVersion,Banner,Binding,ErrInvalidRequest,ErrNoConnection,ErrNoSuchHost,ErrRateLimited,ErrRefused,Handshake,HandshakeOptions,OfferResult,Page,Prober,Redirect,Resolution"
	if got := strings.Join(used(t, "transport"), ","); got != want {
		t.Errorf("uses transport.{%s}, want transport.{%s}", got, want)
	}
}

func TestOfTheEngineOnlyTheReasonsTheTierAndTheReadsOfTheLogAreUsed(t *testing.T) {
	// Reading the reason a refusal gave, the tier a prober was bound to and how
	// many records the log holds for a run is all the package does with authz. It
	// never builds a warrant, an engine, a request or an approval, and it holds the
	// log only as something to read a tally from: nothing here can append to it.
	// Tier and TierActiveSafe: the record check says a run is made at active-safe
	// or above, and never reads a tier from anywhere but the prober.
	want := "ActionDNSRecheck,AuditLog,ErrAddressNotPermitted,ErrAuditWrite,ErrOutOfScope,RunTally,Scope,Tier,TierActiveSafe"
	if got := strings.Join(used(t, "authz"), ","); got != want {
		t.Errorf("uses authz.{%s}, want authz.{%s}", got, want)
	}
}

func TestOfTimeOnlyTheClockIsUsed(t *testing.T) {
	// No sleeping, no timers, no deadlines: a run waits for nothing but the
	// transport, which has its own limits. Date, January, December and UTC are
	// the first and last moment a record can write, and the zone its times are in.
	if got := strings.Join(used(t, "time"), ","); got != "Date,December,January,Now,Time,UTC" {
		t.Errorf("uses time.{%s}, want time.{Date,December,January,Now,Time,UTC}", got)
	}
}

func interfaceMethods(t *testing.T, typeName string) string {
	t.Helper()
	var methods []string
	found := false
	for _, f := range parseSource(t) {
		ast.Inspect(f, func(n ast.Node) bool {
			ts, ok := n.(*ast.TypeSpec)
			if !ok || ts.Name.Name != typeName {
				return true
			}
			found = true
			it, ok := ts.Type.(*ast.InterfaceType)
			if !ok {
				t.Fatalf("%s is not an interface", typeName)
			}
			for _, m := range it.Methods.List {
				if len(m.Names) != 1 {
					t.Fatalf("%s embeds or lists something unexpected: %+v", typeName, m)
				}
				methods = append(methods, m.Names[0].Name)
			}
			return true
		})
	}
	if !found {
		t.Fatalf("no type %s", typeName)
	}
	sort.Strings(methods)
	return strings.Join(methods, ",")
}

func TestTheProberInterfacesHoldTwoMethodsEachAndNothingThatSends(t *testing.T) {
	if got := interfaceMethods(t, "Prober"); got != "Banner,Resolve" {
		t.Errorf("Prober has methods %s: a way to look a name up and a way to listen at a port, and nothing that sends", got)
	}
	if got := interfaceMethods(t, "ServiceProber"); got != "Banner,Handshake" {
		t.Errorf("ServiceProber has methods %s: a way to listen at a port and a way to shake hands, and no lookup", got)
	}
	if got := interfaceMethods(t, "WebProber"); got != "Page" {
		t.Errorf("WebProber has methods %s: one way to ask for a front page, and no lookup, no banner and no handshake", got)
	}
	if got := interfaceMethods(t, "OfferProber"); got != "Offer" {
		t.Errorf("OfferProber has methods %s: one way to put a named offer, and no lookup, no banner and no handshake of its own", got)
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
	for name, f := range parseSource(t) {
		if name == "run.go" {
			// The run's ledger passes each call through to the prober under the
			// same name. It has tests of its own (see the ones about run.go), and
			// counting its forwarding as a place a step asks would blur the ones
			// that pin where each step asks.
			continue
		}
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
	// A lookup in the liveness check's lookup; a banner in the liveness check's
	// contact and the service run's readBanner; a handshake in shakeHands. Nothing
	// else in the package calls them.
	for method, want := range map[string]string{
		"Resolve":   "lookup",
		"Banner":    "contact,readBanner",
		"Handshake": "shakeHands",
		"Page":      "fetchPage",
		"Offer":     "putOffer",
	} {
		sites := callsTo(t, method)
		got := funcs(sites)
		sort.Strings(got)
		if strings.Join(got, ",") != want {
			t.Errorf("%s is called from %v, want exactly %s", method, got, want)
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

func TestEveryAskIsForTheNameItWasGivenNotForAnAddress(t *testing.T) {
	// Each call passes the parameter called name through as the host, and what a
	// lookup reported (an Addrs field, or the Addr of an answer) appears nowhere in
	// its arguments. The function that makes the call takes name as a string.
	for _, c := range []struct {
		method, fn string
		args       int
	}{{"Banner", "contact", 3}, {"Banner", "readBanner", 3}, {"Handshake", "shakeHands", 4}, {"Page", "fetchPage", 4}, {"Offer", "putOffer", 4}} {
		var s *site
		for _, x := range callsTo(t, c.method) {
			if x.fn == c.fn {
				s = &x
			}
		}
		if s == nil {
			t.Fatalf("no call of %s in %s", c.method, c.fn)
		}
		if len(s.call.Args) != c.args {
			t.Fatalf("%s is called with %d arguments in %s, want %d", c.method, len(s.call.Args), c.fn, c.args)
		}
		if id, ok := s.call.Args[1].(*ast.Ident); !ok || id.Name != "name" {
			t.Errorf("the host passed to %s in %s is not the parameter called name", c.method, c.fn)
		}
		if !hasStringParam(t, c.fn, "name") {
			t.Errorf("%s has no parameter name of type string", c.fn)
		}
	}
}

func hasStringParam(t *testing.T, fnName, param string) bool {
	t.Helper()
	for _, f := range parseSource(t) {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Name.Name != fnName {
				continue
			}
			for _, p := range fn.Type.Params.List {
				for _, n := range p.Names {
					if n.Name == param {
						id, ok := p.Type.(*ast.Ident)
						return ok && id.Name == "string"
					}
				}
			}
		}
	}
	return false
}

func TestAHandshakeIsAlwaysTheDefaultOneAndAskedForAfterASilentBanner(t *testing.T) {
	var s *site
	for _, x := range callsTo(t, "Handshake") {
		s = &x
	}
	if s == nil || s.fn != "shakeHands" {
		t.Fatalf("the handshake is asked for from %+v, want shakeHands", s)
	}
	// The options are an empty literal: no version range, no server name of the
	// caller's choosing. What a handshake offers is the transport's default.
	lit, ok := s.call.Args[3].(*ast.CompositeLit)
	if !ok || len(lit.Elts) != 0 || exprString(lit.Type) != "transport.HandshakeOptions" {
		t.Errorf("the options of the handshake are not the empty transport.HandshakeOptions{}")
	}

	// In scanPort, the handshake comes after a top-level check that returns when
	// the server said anything: a server that spoke is never asked for one.
	for _, f := range parseSource(t) {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "scanPort" {
				continue
			}
			guard, call := -1, -1
			for i, st := range fn.Body.List {
				if is, ok := st.(*ast.IfStmt); ok && types.ExprString(is.Cond) == "len(b.Data) > 0" && guard < 0 {
					if len(is.Body.List) == 0 {
						t.Fatal("the guard is empty")
					}
					if _, ok := is.Body.List[len(is.Body.List)-1].(*ast.ReturnStmt); !ok {
						t.Error("the guard does not end in a return")
					}
					guard = i
				}
				ast.Inspect(st, func(n ast.Node) bool {
					if c, ok := n.(*ast.CallExpr); ok {
						if sel, ok := c.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "shakeHands" && call < 0 {
							call = i
						}
					}
					return true
				})
			}
			if guard < 0 || call < 0 || guard > call {
				t.Fatalf("in scanPort the guard on what the server said is at statement %d and the handshake at %d", guard, call)
			}
			return
		}
	}
	t.Fatal("scanPort not found")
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

func TestAServiceRunReadsOnePortAtATimeInOrderAndNeverRetries(t *testing.T) {
	// scanPort is called from scanHost, once, inside one range loop over the
	// configured ports and no other loop; the ask for a banner and the ask for a
	// handshake are each made once in scanPort and not inside any loop. That is
	// what keeps a port from being asked twice and a name from being swept.
	for _, c := range []struct{ method, from string }{{"scanPort", "scanHost"}, {"readBanner", "scanPort"}, {"shakeHands", "scanPort"}} {
		sites := callsTo(t, c.method)
		if len(sites) != 1 || sites[0].fn != c.from {
			t.Fatalf("%s is called from %v, want only %s", c.method, funcs(sites), c.from)
		}
		wantLoops := 0
		if c.method == "scanPort" {
			wantLoops = 1
		}
		if sites[0].fors != 0 || len(sites[0].loops) != wantLoops {
			t.Errorf("the call of %s is inside %d range loops (%s) and %d for loops, want %d range loops and no for loop", c.method, len(sites[0].loops), loopOver(sites[0].loops), sites[0].fors, wantLoops)
		}
		if wantLoops == 1 && exprString(sites[0].loops[0].X) != "d.cfg.Ports" {
			t.Errorf("scanPort is called inside a loop over %s, want d.cfg.Ports", loopOver(sites[0].loops))
		}
	}
	if got := callsTo(t, "scanHost"); len(got) != 1 || got[0].fn != "DetectServices" {
		t.Errorf("scanHost is called from %v, want only DetectServices", funcs(got))
	}
}

func TestAServiceRunReadsNothingFromALivenessResultButTheNameStateOriginAndSources(t *testing.T) {
	// A liveness result also holds the addresses a lookup reported, the port that
	// answered and the ports tried. None of them may steer a service run: the ports
	// are the settings' and the contact is by name.
	for _, f := range parseSource(t) {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "selectLive" {
				continue
			}
			seen := map[string]bool{}
			ast.Inspect(fn, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok {
					if id, ok := sel.X.(*ast.Ident); ok && id.Name == "h" {
						seen[sel.Sel.Name] = true
					}
				}
				return true
			})
			var got []string
			for name := range seen {
				got = append(got, name)
			}
			sort.Strings(got)
			if strings.Join(got, ",") != "Name,Origin,Sources,State" {
				t.Errorf("selectLive reads %v of a host, want Name,Origin,Sources,State", got)
			}
			return
		}
	}
	t.Fatal("selectLive not found")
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
	// A report of addresses is stored and never passed on. The uses of the Addrs
	// field are the copy into the host and the length check before contact, in the
	// liveness check, the check of a stored record's shape, which only looks at
	// what is there, and the copy of a run, which only duplicates the list. Each
	// is named by the function it is in, so a new one has to change this list.
	var uses []string
	for name, f := range parseSource(t) {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(fd, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "Addrs" {
					uses = append(uses, name+":"+fd.Name.Name+":"+exprString(sel.X))
				}
				return true
			})
		}
	}
	sort.Strings(uses)
	// liveness.go: res.Addrs (copied into the host), h.Addrs (assigned, length-checked);
	// record.go: h.Addrs, in the check of a stored host, which counts and parses them;
	// clone.go: h.Addrs, twice, once to read the list and once to put the copy in place.
	want := "clone.go:clone:h,clone.go:clone:h,liveness.go:look:h,liveness.go:look:h,liveness.go:look:res,record.go:liveHost:h,record.go:liveHost:h,record.go:liveHost:h"
	if got := strings.Join(uses, ","); got != want {
		t.Errorf("Addrs is used at %s, want %s: a reported address must not feed a decision or a contact", got, want)
	}
}

func TestAWebRunAsksForOnePageAtATimeInOrderAndNeverRetries(t *testing.T) {
	// askEndpoint is called from askHost, once, inside one range loop over the
	// configured endpoints and no other loop; the page is asked for once in
	// fetchPage and fetchPage once in askEndpoint, neither inside any loop. That is
	// what keeps a port from being asked twice and a name from being swept.
	for _, c := range []struct{ method, from string }{{"askEndpoint", "askHost"}, {"fetchPage", "askEndpoint"}, {"Page", "fetchPage"}} {
		sites := callsTo(t, c.method)
		if len(sites) != 1 || sites[0].fn != c.from {
			t.Fatalf("%s is called from %v, want only %s", c.method, funcs(sites), c.from)
		}
		wantLoops := 0
		if c.method == "askEndpoint" {
			wantLoops = 1
		}
		if sites[0].fors != 0 || len(sites[0].loops) != wantLoops {
			t.Errorf("the call of %s is inside %d range loops (%s) and %d for loops, want %d range loops and no for loop", c.method, len(sites[0].loops), loopOver(sites[0].loops), sites[0].fors, wantLoops)
		}
		if wantLoops == 1 && exprString(sites[0].loops[0].X) != "w.cfg.Endpoints" {
			t.Errorf("askEndpoint is called inside a loop over %s, want w.cfg.Endpoints", loopOver(sites[0].loops))
		}
	}
	if got := callsTo(t, "askHost"); len(got) != 1 || got[0].fn != "ReadWeb" {
		t.Errorf("askHost is called from %v, want only ReadWeb", funcs(got))
	}
}

func TestAPageIsAskedForOnTheEndpointsPortAndSchemeAndNothingElse(t *testing.T) {
	// The port and the scheme come from the settings through the endpoint, and the
	// host is the name: nothing a liveness run or a server said reaches the call.
	var s *site
	for _, x := range callsTo(t, "fetchPage") {
		s = &x
	}
	if s == nil || s.fn != "askEndpoint" || len(s.call.Args) != 4 {
		t.Fatalf("fetchPage is not called from askEndpoint with four arguments: %+v", s)
	}
	for i, want := range []string{"ctx", "name", "ep.Port", "ep.Secure"} {
		if got := exprString(s.call.Args[i]); got != want {
			t.Errorf("argument %d of fetchPage is %s, want %s", i, got, want)
		}
	}
}

func TestOnlyThePageFactsReadTheHeadersOfAnAnswerAndOnlyThroughTheList(t *testing.T) {
	// A response header is read in one place, one range over the whole block,
	// whose body keeps a header only if its name is in the fixed list. Nothing
	// else in the package touches the headers of a page.
	var reads []string
	for name, f := range parseSource(t) {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "Header" {
					if id, ok := sel.X.(*ast.Ident); ok && id.Name == "pg" {
						reads = append(reads, name+" "+fn.Name.Name)
					}
				}
				return true
			})
		}
	}
	if len(reads) != 1 || reads[0] != "web.go pageFacts" {
		t.Fatalf("the headers of a page are read in %v, want once, in web.go pageFacts", reads)
	}
	for _, f := range parseSource(t) {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "pageFacts" {
				continue
			}
			var guarded bool
			ast.Inspect(fn, func(n ast.Node) bool {
				rs, ok := n.(*ast.RangeStmt)
				if !ok || exprString(rs.X) != "pg.Header" {
					return true
				}
				ast.Inspect(rs.Body, func(m ast.Node) bool {
					if is, ok := m.(*ast.IfStmt); ok && strings.Contains(types.ExprString(is.Cond), "webHeaderSet[") {
						guarded = true
					}
					return true
				})
				return true
			})
			if !guarded {
				t.Error("the range over the headers does not keep a header only when it is in webHeaderSet")
			}
			return
		}
	}
	t.Fatal("pageFacts not found")
}

// runSource is the parsed run.go, which holds the orchestration and the ledger.
func runSource(t *testing.T) *ast.File {
	t.Helper()
	f, ok := parseSource(t)["run.go"]
	if !ok {
		t.Fatal("no run.go")
	}
	return f
}

func funcDecl(t *testing.T, f *ast.File, recv, name string) *ast.FuncDecl {
	t.Helper()
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != name {
			continue
		}
		got := ""
		if fn.Recv != nil && len(fn.Recv.List) == 1 {
			got = types.ExprString(fn.Recv.List[0].Type)
		}
		if got == recv {
			return fn
		}
	}
	t.Fatalf("no function %s (receiver %q) in run.go", name, recv)
	return nil
}

func TestTheLedgerPassesEveryCallThroughWithTheArgumentsItWasGiven(t *testing.T) {
	// The ledger counts what a step asks at the prober's door and must not change
	// it. Each of its five methods makes one call, to the method of the same name
	// on the prober it wraps, with its own parameters in the order it received
	// them, and returns what came back. Nothing else in run.go calls the prober.
	f := runSource(t)
	for _, name := range []string{"Resolve", "Banner", "Handshake", "Page", "Offer"} {
		fn := funcDecl(t, f, "*ledger", name)
		var params []string
		for _, p := range fn.Type.Params.List {
			for _, n := range p.Names {
				params = append(params, n.Name)
			}
		}
		var calls []*ast.CallExpr
		ast.Inspect(fn, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok {
				if sel, ok := c.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == name {
					calls = append(calls, c)
				}
			}
			return true
		})
		if len(calls) != 1 {
			t.Fatalf("ledger.%s makes %d calls to %s, want exactly 1", name, len(calls), name)
		}
		if got := exprString(calls[0].Fun.(*ast.SelectorExpr).X); got != "l.p" {
			t.Errorf("ledger.%s calls %s.%s, want the prober it wraps (l.p)", name, got, name)
		}
		var args []string
		for _, a := range calls[0].Args {
			args = append(args, exprString(a))
		}
		if strings.Join(args, ",") != strings.Join(params, ",") {
			t.Errorf("ledger.%s passes (%s) on, want its own parameters (%s)", name, strings.Join(args, ", "), strings.Join(params, ", "))
		}
	}
	// And nowhere else in run.go is any of the five called.
	ast.Inspect(f, func(n ast.Node) bool {
		fn, ok := n.(*ast.FuncDecl)
		if !ok {
			return true
		}
		isLedgerMethod := fn.Recv != nil && types.ExprString(fn.Recv.List[0].Type) == "*ledger"
		ast.Inspect(fn, func(m ast.Node) bool {
			if c, ok := m.(*ast.CallExpr); ok {
				if sel, ok := c.Fun.(*ast.SelectorExpr); ok {
					switch sel.Sel.Name {
					case "Resolve", "Banner", "Handshake", "Page", "Offer":
						if !isLedgerMethod || fn.Name.Name != sel.Sel.Name {
							t.Errorf("%s calls %s outside the ledger's own method", fn.Name.Name, sel.Sel.Name)
						}
					}
				}
			}
			return true
		})
		return false
	})
}

func TestTheRunCallsEachStepOnceInOrderAndHandsOnTheLivenessResultWhole(t *testing.T) {
	// The steps are called from Enumerate, once each, in the order liveness,
	// services, web, tls; the two after liveness are given the liveness result as
	// it is and the last the services result as it is, and each the ledger in
	// place of the prober.
	fn := funcDecl(t, runSource(t), "", "Enumerate")
	want := []struct {
		fn   string
		args string
	}{
		{"CheckLiveness", "ctx,d,plan,cfg.Liveness"},
		{"DetectServices", "ctx,d,run.Liveness.Result,cfg.Services"},
		{"ReadWeb", "ctx,d,run.Liveness.Result,cfg.Web"},
		{"PutOffers", "ctx,d,run.Services.Result,cfg.TLS"},
	}
	var seen []string
	pos := map[string]token.Pos{}
	ast.Inspect(fn, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if id, ok := c.Fun.(*ast.Ident); ok {
			for _, w := range want {
				if id.Name != w.fn {
					continue
				}
				var args []string
				for _, a := range c.Args {
					args = append(args, exprString(a))
				}
				seen = append(seen, id.Name)
				pos[id.Name] = c.Pos()
				if strings.Join(args, ",") != w.args {
					t.Errorf("%s is called with (%s), want (%s)", id.Name, strings.Join(args, ","), w.args)
				}
			}
		}
		return true
	})
	if len(seen) != 4 {
		t.Fatalf("Enumerate calls the steps %v, want each exactly once", seen)
	}
	if pos["CheckLiveness"] >= pos["DetectServices"] || pos["DetectServices"] >= pos["ReadWeb"] || pos["ReadWeb"] >= pos["PutOffers"] {
		t.Error("the steps are not written in the order liveness, services, web, tls")
	}
}

func TestTheRunNeverOpensAnythingALivenessResultSaysAboutAHost(t *testing.T) {
	// The run holds the results and counts. It reads the counters of a result and
	// nothing inside the list of hosts, so no address or port of a host can steer
	// what it does. (What the later steps read of a host is pinned where
	// they read it.)
	forbidden := map[string]bool{"Hosts": true, "Addrs": true, "Addr": true, "Tried": true, "Port": true}
	ast.Inspect(runSource(t), func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok && forbidden[sel.Sel.Name] {
			t.Errorf("run.go reads .%s of %s", sel.Sel.Name, exprString(sel.X))
		}
		return true
	})
}

func TestTheRunAndItsLedgerStartNoGoroutineAndKeepNoTimer(t *testing.T) {
	ast.Inspect(runSource(t), func(n ast.Node) bool {
		if _, ok := n.(*ast.GoStmt); ok {
			t.Error("run.go starts a goroutine: the steps are sequential, and each owns its own pool")
		}
		return true
	})
}
