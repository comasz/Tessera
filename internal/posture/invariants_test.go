package posture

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
// source, so an edit that gives a check a way onto the network, a file, a clock or
// a background task, a second way to be called, or a way to be called without a
// decision, has to change them and be looked at.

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

func TestThePackageImportsNothingThatReachesANetworkAFileOrAnotherProgram(t *testing.T) {
	allowed := map[string]bool{
		"cmp": true, "context": true, "errors": true, "fmt": true, "slices": true, "strconv": true, "strings": true, "time": true,
		// net/netip is a value type for an address: it reads no socket and sends nothing.
		// The certificate check uses it to tell an address from a name.
		"net/netip": true,
		"github.com/comasz/tessera/internal/authz":    true,
		"github.com/comasz/tessera/internal/enum":     true,
		"github.com/comasz/tessera/internal/settings": true,
	}
	for name, f := range parseSource(t) {
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if !allowed[path] {
				t.Errorf("%s imports %s, which is not on the list this package may use (net, net/http, crypto/tls, os, os/exec, syscall, reflect, unsafe and the transport are the ones that matter)", name, path)
			}
			if imp.Name != nil {
				t.Errorf("%s imports %s under the name %s: a renamed import hides what is used", name, path, imp.Name.Name)
			}
		}
	}
}

// used lists the names a package qualifier selects, such as authz.Tier.
func used(t *testing.T, qualifier string) string {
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
	return strings.Join(out, ",")
}

func TestOfTheEngineOnlyTheCheckRequestTheTierAndTheReasonsAreUsed(t *testing.T) {
	// No Warrant, Gate, Store, Approval, Request or NewEngine: the package cannot
	// build a warrant, widen a scope, give an approval or decide anything itself. It
	// holds the engine only as something to ask about a check (the Decider), and
	// reads the reason of a refusal to tell one about a single check from one about
	// the whole run. TierIntrusive is read to refuse it.
	want := "CheckRequest,Engine,ErrInvalidTier,ErrNeedsApproval,ErrTierTooHigh,Tier,TierActiveSafe,TierIntrusive"
	if got := used(t, "authz"); got != want {
		t.Errorf("uses authz.{%s}, want authz.{%s}", got, want)
	}
}

func TestOfTheRunOnlyItsTypesAndStatesAreUsedAndNothingThatAsksOrStores(t *testing.T) {
	// The types a check reads and the states of a step. No Enumerate, no Decode or
	// Encode, no prober: a check reads a record and nothing more. The TLS protocols
	// check reads the offers step (HostOffers, PortOffers, OfferResult and the four
	// answers a server can give), and asks the one pure rule that tells which weak
	// family a cipher suite belongs to (SuiteInFamily).
	want := "CertInfo,EndpointResult,HeaderFact,HostOffers,OfferAccepted,OfferDeclinedByAlert,OfferDeclinedByClose,OfferDeclinedByVersion,OfferResult,OffersResult,PortOffers,PortOpen,Result,Run,ServiceResult,Step,StepDone,StepInfo,StepLiveness,StepName,StepOff,StepServices,StepStopped,StepTLS,StepWeb,SuiteInFamily,TLSInfo,WebAnswered,WebPage,WebResult"
	if got := used(t, "enum"); got != want {
		t.Errorf("uses enum.{%s}, want enum.{%s}", got, want)
	}
}

func TestOfTheSettingsOnlyThePostureLimitsTheCheckThresholdsAndTheCeilingsAreRead(t *testing.T) {
	// The eight TLSOffer names are constants: the checks find an offer by the name the
	// settings give it, and never build one. The last, the offer of the hybrid group,
	// is the one the post-quantum key exchange check reads.
	want := "CheckSettings,EnumCeilings,MaxCertWarnDays,PostureSettings,TLSOffer10,TLSOffer11,TLSOffer12,TLSOffer13,TLSOffer3DES,TLSOfferRC4,TLSOfferRSAKex,TLSOfferX25519MLKEM768"
	if got := used(t, "settings"); got != want {
		t.Errorf("uses settings.{%s}, want settings.{%s}", got, want)
	}
}

func TestOfTimeOnlyTheClockTheTypesAndTheUnitsAreUsed(t *testing.T) {
	// No sleeping, no timers, no deadlines: a check is plain computing on a copy of
	// a record, and the registry reads the clock to say when it began and to give
	// the engine the time of its decision. The types, the hour and the layout of a
	// date are for the certificate check, which measures from times the record holds.
	if got := used(t, "time"); got != "Duration,Hour,Now,RFC3339,Time" {
		t.Errorf("uses time.{%s}, want time.{Duration,Hour,Now,RFC3339,Time}", got)
	}
}

func TestTheClockIsReadInOnePlaceAndNoCheckHasAccessToIt(t *testing.T) {
	// A check judges a date against a time in the record. time.Now is read by the
	// registry alone, so a check's answer never depends on the day it runs.
	for name, f := range parseSource(t) {
		ast.Inspect(f, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "Now" {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == "time" && name != "registry.go" {
					t.Errorf("%s reads the clock", name)
				}
			}
			return true
		})
	}
}

func TestNothingInThePackageRunsInTheBackgroundOrWaitsOnAnything(t *testing.T) {
	for name, f := range parseSource(t) {
		ast.Inspect(f, func(n ast.Node) bool {
			switch n.(type) {
			case *ast.GoStmt:
				t.Errorf("%s starts a goroutine: a check that runs on after it returns could change what it returned", name)
			case *ast.SelectStmt, *ast.SendStmt, *ast.ChanType:
				t.Errorf("%s uses a channel: nothing here waits for anything but the checks it calls in turn", name)
			}
			return true
		})
	}
}

// funcs returns every function and method of the package by "Recv.Name" or "Name".
func funcs(t *testing.T) map[string]*ast.FuncDecl {
	t.Helper()
	out := map[string]*ast.FuncDecl{}
	for _, f := range parseSource(t) {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			name := fd.Name.Name
			if fd.Recv != nil && len(fd.Recv.List) == 1 {
				switch rt := fd.Recv.List[0].Type.(type) {
				case *ast.StarExpr:
					if id, ok := rt.X.(*ast.Ident); ok {
						name = id.Name + "." + name
					}
				case *ast.Ident:
					name = rt.Name + "." + name
				}
			}
			out[name] = fd
		}
	}
	return out
}

// callsOf lists, by the function they are in, the calls of a method or function
// called name (a selector's last part or a plain name), with their positions.
func callsOf(t *testing.T, name string) map[string][]token.Pos {
	t.Helper()
	out := map[string][]token.Pos{}
	for fn, fd := range funcs(t) {
		ast.Inspect(fd, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch f := call.Fun.(type) {
			case *ast.SelectorExpr:
				if f.Sel.Name == name {
					out[fn] = append(out[fn], call.Pos())
				}
			case *ast.Ident:
				if f.Name == name {
					out[fn] = append(out[fn], call.Pos())
				}
			}
			return true
		})
	}
	return out
}

func where(m map[string][]token.Pos) string {
	var s []string
	for fn, ps := range m {
		s = append(s, fn+" x"+strconv.Itoa(len(ps)))
	}
	sort.Strings(s)
	return strings.Join(s, ",")
}

func TestACheckIsCalledInOnePlaceAndOnlyAfterTheEngineHasDecidedIt(t *testing.T) {
	// Examine is called by call alone, and call by runOne alone, after the call to
	// DecideCheck. DecideCheck is asked in runOne alone, once. So a check cannot be
	// called without a decision, and each decision is one audit record.
	if got := where(callsOf(t, "Examine")); got != "call x1" {
		t.Errorf("Examine is called at %s, want call x1", got)
	}
	if got := where(callsOf(t, "call")); got != "Registry.runOne x1" {
		t.Errorf("call is called at %s, want Registry.runOne x1", got)
	}
	decide := callsOf(t, "DecideCheck")
	if got := where(decide); got != "Registry.runOne x1" {
		t.Errorf("DecideCheck is called at %s, want Registry.runOne x1", got)
	}
	if d, c := decide["Registry.runOne"][0], callsOf(t, "call")["Registry.runOne"][0]; d >= c {
		t.Error("the check is called before the engine is asked")
	}
	if got := where(callsOf(t, "runOne")); got != "Registry.Run x1" {
		t.Errorf("runOne is called at %s, want Registry.Run x1", got)
	}
	// And the decision is only ever followed by a return when it is refused.
	fd := funcs(t)["Registry.runOne"]
	var refusalReturns int
	ast.Inspect(fd, func(n ast.Node) bool {
		if ifs, ok := n.(*ast.IfStmt); ok {
			if as, ok := ifs.Init.(*ast.AssignStmt); ok && len(as.Rhs) == 1 {
				if c, ok := as.Rhs[0].(*ast.CallExpr); ok {
					if sel, ok := c.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "DecideCheck" {
						ast.Inspect(ifs.Body, func(m ast.Node) bool {
							if _, ok := m.(*ast.ReturnStmt); ok {
								refusalReturns++
							}
							return true
						})
					}
				}
			}
		}
		return true
	})
	if refusalReturns != 2 {
		t.Errorf("a refused check returns in %d places, want the two (about this check, and about the whole run)", refusalReturns)
	}
}

func TestEachCheckIsGivenItsOwnCopyOfOnlyTheStepsItDeclared(t *testing.T) {
	// The view is made by viewOf from the run and the declared steps, and viewOf ends
	// in Clone. The value handed to call is that view and never the run itself.
	if got := where(callsOf(t, "viewOf")); got != "Registry.runOne x1" {
		t.Errorf("viewOf is called at %s", got)
	}
	// Clone of a run takes no argument; slices.Clone, which copies the lists this
	// package keeps, takes one.
	runClones := map[string][]token.Pos{}
	for fn, fd := range funcs(t) {
		ast.Inspect(fd, func(n ast.Node) bool {
			if c, ok := n.(*ast.CallExpr); ok && len(c.Args) == 0 {
				if sel, ok := c.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Clone" {
					runClones[fn] = append(runClones[fn], c.Pos())
				}
			}
			return true
		})
	}
	if got := where(runClones); got != "viewOf x1" {
		t.Errorf("a run is cloned at %s, want viewOf x1", got)
	}
	fd := funcs(t)["Registry.runOne"]
	var args []string
	ast.Inspect(fd, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok {
			if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "call" {
				for _, a := range c.Args {
					if id, ok := a.(*ast.Ident); ok {
						args = append(args, id.Name)
					}
				}
			}
		}
		return true
	})
	if strings.Join(args, ",") != "view" {
		t.Errorf("call is handed %v, want only the view", args)
	}
}

func TestAStoppedCheckIsCaughtInTwoPlacesAndNowhereElse(t *testing.T) {
	// recover is how a check that stops unexpectedly is reported as failed instead of
	// ending the program. It is in the two places a check's own code is called.
	if got := where(callsOf(t, "recover")); got != "call x1,declare x1" {
		t.Errorf("recover is called at %s", got)
	}
	if got := where(callsOf(t, "Declare")); got != "declare x1" {
		t.Errorf("Declare is called at %s, want declare x1", got)
	}
}

func TestTheCheckInterfaceHasTwoMethodsAndNothingThatSendsOrReadsAClock(t *testing.T) {
	var methods []string
	for _, f := range parseSource(t) {
		ast.Inspect(f, func(n ast.Node) bool {
			ts, ok := n.(*ast.TypeSpec)
			if !ok || ts.Name.Name != "Check" {
				return true
			}
			for _, m := range ts.Type.(*ast.InterfaceType).Methods.List {
				for _, id := range m.Names {
					methods = append(methods, id.Name)
				}
			}
			return true
		})
	}
	sort.Strings(methods)
	if strings.Join(methods, ",") != "Declare,Examine" {
		t.Errorf("Check has %v", methods)
	}
}

func TestThePackageKeepsNoStateOfItsOwn(t *testing.T) {
	// The registry is built once and shared, so nothing may be kept between calls in
	// a package variable. These are the only ones: the reasons it reports, the table
	// of what each step was asked at (read, never written) and the words for a check
	// that stopped.
	want := "ErrBadRun,ErrStopped,errPanicked,needTier"
	var vars []string
	for _, f := range parseSource(t) {
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.VAR {
				continue
			}
			for _, spec := range gd.Specs {
				for _, id := range spec.(*ast.ValueSpec).Names {
					if id.Name != "_" {
						vars = append(vars, id.Name)
					}
				}
			}
		}
	}
	sort.Strings(vars)
	if got := strings.Join(vars, ","); got != want {
		t.Errorf("package variables %s, want %s", got, want)
	}
	// needTier is only ever read.
	for name, f := range parseSource(t) {
		ast.Inspect(f, func(n ast.Node) bool {
			if as, ok := n.(*ast.AssignStmt); ok {
				for _, l := range as.Lhs {
					if ix, ok := l.(*ast.IndexExpr); ok {
						if id, ok := ix.X.(*ast.Ident); ok && id.Name == "needTier" {
							t.Errorf("%s writes to needTier", name)
						}
					}
				}
			}
			return true
		})
	}
}

func TestTheRegistryOffersTwoMethodsAndNoWayToChangeItself(t *testing.T) {
	var methods []string
	for name, fd := range funcs(t) {
		if strings.HasPrefix(name, "Registry.") && fd.Name.IsExported() {
			methods = append(methods, fd.Name.Name)
		}
	}
	sort.Strings(methods)
	if strings.Join(methods, ",") != "Declarations,Run" {
		t.Errorf("Registry has %v", methods)
	}
}
