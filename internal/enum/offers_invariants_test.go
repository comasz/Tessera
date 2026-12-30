package enum

import (
	"go/ast"
	"go/types"
	"sort"
	"strings"
	"testing"
)

// These tests read the source of the offers step, like the ones in
// invariants_test.go read the others. An edit that gives the step a second way
// to put an offer, a way to retry, a way to ask a port it was not given or a way
// to take an offer from anywhere but the settings has to change them.

func TestAnOffersRunPutsOneOfferAtATimeInOrderAndNeverRetries(t *testing.T) {
	// putOne is called from putPort once, inside one range loop over the configured
	// offers and no other loop; putPort from putHost once, inside one range loop
	// over the ports of the name; putHost from PutOffers once, in the function the
	// pool runs; and the offer is put once, in putOffer, which putOne calls and
	// which is inside no loop. That is what keeps an offer from being put twice and
	// a name or a port from being swept.
	for _, c := range []struct {
		method, from, loop string
	}{
		{"putOne", "putPort", "o.cfg.Offers"},
		{"putPort", "putHost", "t.ports"},
		{"putHost", "PutOffers", ""},
		{"putOffer", "putOne", ""},
		{"Offer", "putOffer", ""},
	} {
		sites := callsTo(t, c.method)
		if len(sites) != 1 || sites[0].fn != c.from {
			t.Fatalf("%s is called from %v, want only %s", c.method, funcs(sites), c.from)
		}
		wantLoops := 0
		if c.loop != "" {
			wantLoops = 1
		}
		if sites[0].fors != 0 || len(sites[0].loops) != wantLoops {
			t.Errorf("the call of %s is inside %d range loops (%s) and %d for loops, want %d range loops and no for loop", c.method, len(sites[0].loops), loopOver(sites[0].loops), sites[0].fors, wantLoops)
		}
		if wantLoops == 1 && exprString(sites[0].loops[0].X) != c.loop {
			t.Errorf("%s is called inside a loop over %s, want %s", c.method, loopOver(sites[0].loops), c.loop)
		}
	}
}

func TestAnOfferIsPutToTheNameTheServiceResultGaveOnThePortItGaveWithAnOfferFromTheSettings(t *testing.T) {
	// The arguments are passed on by name through every step: the name, the port of
	// the port being read and the offer of the loop over the settings' offers.
	for _, c := range []struct {
		method string
		args   []string
	}{
		{"putOne", []string{"ctx", "name", "p.port", "offer"}},
		{"putOffer", []string{"ctx", "name", "port", "offer"}},
		{"Offer", []string{"ctx", "name", "port", "offer"}},
	} {
		sites := callsTo(t, c.method)
		if len(sites) != 1 {
			t.Fatalf("%s is called %d times", c.method, len(sites))
		}
		if len(sites[0].call.Args) != len(c.args) {
			t.Fatalf("%s is called with %d arguments, want %d", c.method, len(sites[0].call.Args), len(c.args))
		}
		for i, want := range c.args {
			if got := exprString(sites[0].call.Args[i]); got != want {
				t.Errorf("argument %d of %s is %s, want %s", i, c.method, got, want)
			}
		}
	}
	if !hasStringParam(t, "putOffer", "name") || !hasStringParam(t, "putOffer", "offer") || !hasStringParam(t, "putOne", "name") {
		t.Error("putOffer or putOne has no string parameter called name or offer")
	}
}

// fieldsRead lists the fields that the function with this name reads from the
// variables with these names, written "variable.Field", and from a field of such
// a variable, written "variable.Field.Field".
func fieldsRead(t *testing.T, fnName string, vars ...string) string {
	t.Helper()
	for _, f := range parseSource(t) {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Name.Name != fnName {
				continue
			}
			seen := map[string]bool{}
			ast.Inspect(fn, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				switch x := sel.X.(type) {
				case *ast.Ident:
					for _, v := range vars {
						if x.Name == v {
							seen[v+"."+sel.Sel.Name] = true
						}
					}
				case *ast.SelectorExpr:
					if id, ok := x.X.(*ast.Ident); ok {
						for _, v := range vars {
							if id.Name == v {
								seen[v+"."+x.Sel.Name+"."+sel.Sel.Name] = true
							}
						}
					}
				}
				return true
			})
			var got []string
			for k := range seen {
				got = append(got, k)
			}
			sort.Strings(got)
			return strings.Join(got, ",")
		}
	}
	t.Fatalf("no function %s", fnName)
	return ""
}

func TestAnOffersRunReadsOfAServiceResultOnlyTheNamesPortsAndWhetherAServerSpokeOrShookHands(t *testing.T) {
	// A service result also holds the address each service run connected to, the
	// banner text, the certificate and the words of a failure. None of them may
	// steer an offers run: the ports and the names are what the service run found
	// and the contact is by name.
	const want = "h.Name,h.Origin,h.Ports,h.Sources," +
		"p.Port,p.Service,p.Service.Banner,p.Service.BannerBytes,p.Service.BannerCut,p.Service.TLS,p.State"
	if got := fieldsRead(t, "selectSilent", "h", "p"); got != want {
		t.Errorf("selectSilent reads %s, want %s", got, want)
	}
}

func TestAPortIsOnlyAskedAboutWhenItIsOpenAndItsServerSaidNothing(t *testing.T) {
	// One condition in selectSilent leaves out every port that is not open and
	// every server that spoke first, and it ends in a continue: a server that
	// greeted a client is never sent a hello.
	for _, f := range parseSource(t) {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "selectSilent" {
				continue
			}
			found := false
			ast.Inspect(fn, func(n ast.Node) bool {
				is, ok := n.(*ast.IfStmt)
				if !ok || types.ExprString(is.Cond) != `p.State != PortOpen || p.Service == nil || p.Service.BannerBytes != 0 || p.Service.Banner != "" || p.Service.BannerCut` {
					return true
				}
				found = true
				if len(is.Body.List) == 0 {
					t.Error("the guard is empty")
					return true
				}
				br, ok := is.Body.List[len(is.Body.List)-1].(*ast.BranchStmt)
				if !ok || br.Tok.String() != "continue" {
					t.Error("the guard does not end in a continue")
				}
				return true
			})
			if !found {
				t.Error("the guard on open silent ports is not in selectSilent as it is pinned")
			}
			return
		}
	}
	t.Fatal("selectSilent not found")
}

func TestOnlyAnAcceptedOfferAnAlertOrANamedVersionShowsAServerThatTheServiceRunDidNotSeeToBeTLS(t *testing.T) {
	// A port stops being asked after its first offer unless the server is shown to
	// speak TLS: the one assignment that sets confirmed is under the condition that
	// the offer shows TLS (accepted, answered with an alert, or answered by naming a
	// version, which is what showsTLS says), and the port is left after an offer when
	// it is still not confirmed. The stored record is held to the same rule by the
	// same function, so that the two cannot come apart.
	foundPut := false
	for _, f := range parseSource(t) {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Name.Name != "putPort" {
				continue
			}
			foundPut = true
			var assigns []string
			var conds []string
			ast.Inspect(fn, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.AssignStmt:
					for _, l := range x.Lhs {
						if id, ok := l.(*ast.Ident); ok && id.Name == "confirmed" {
							assigns = append(assigns, types.ExprString(x.Rhs[0]))
						}
					}
				case *ast.IfStmt:
					conds = append(conds, types.ExprString(x.Cond))
				case *ast.CaseClause:
					for _, e := range x.List {
						conds = append(conds, "case "+types.ExprString(e))
					}
				}
				return true
			})
			if strings.Join(assigns, ";") != "p.tlsSeen;true" {
				t.Errorf("confirmed is set to %v, want p.tlsSeen and then true", assigns)
			}
			joined := strings.Join(conds, "\n")
			for _, want := range []string{"showsTLS(res.State)", "case !confirmed", "case r == reachPort"} {
				if !strings.Contains(joined, want) {
					t.Errorf("putPort has no condition %q", want)
				}
			}
		}
	}
	if !foundPut {
		t.Fatal("putPort not found")
	}
	// The record asks the same function whether the first offer of a silent port
	// shows TLS, and nothing says it otherwise.
	found := false
	for _, f := range parseSource(t) {
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.Name == "portOffers" {
				ast.Inspect(fn, func(n ast.Node) bool {
					if is, ok := n.(*ast.IfStmt); ok && types.ExprString(is.Cond) == "k == 0 && !pr.TLSSeen && !showsTLS(o.State)" {
						found = true
					}
					return true
				})
			}
		}
	}
	if !found {
		t.Error("the record does not decide which offer ends a silent port by showsTLS")
	}
}

func TestAnOffersRunReadsOfATransportAnswerOnlyWhatItAskedWhatItSaidAndWhereItWasMade(t *testing.T) {
	// The numbers of a version and a suite are never read: the words come from the
	// transport's own methods, so this package needs nothing that names a TLS
	// constant.
	const want = "a.Addr,a.Answer,a.CipherSuiteName,a.NamedVersionName,a.Offer,a.VersionName"
	if got := fieldsRead(t, "putOne", "a"); got != want {
		t.Errorf("putOne reads %s of an answer, want %s", got, want)
	}
}

func TestEveryOffersRunTextThatAServerCouldHaveShapedGoesThroughTheCleaner(t *testing.T) {
	// The only text in an offers result that is not written here is made from an
	// error, and from the words of a version and a suite. Each goes through plain or
	// plainN where it is put in.
	for _, f := range parseSource(t) {
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || (fn.Name.Name != "failed" && fn.Name.Name != "putOne") {
				continue
			}
			recv := ""
			if fn.Recv != nil && len(fn.Recv.List) == 1 {
				recv = types.ExprString(fn.Recv.List[0].Type)
			}
			if recv != "*offerer" {
				continue
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				as, ok := n.(*ast.AssignStmt)
				if !ok {
					return true
				}
				for i, l := range as.Lhs {
					name := types.ExprString(l)
					if name != "res.Why" && name != "res.Version" && name != "res.CipherSuite" {
						continue
					}
					if i >= len(as.Rhs) {
						continue // a tuple assignment: its parts are checked one by one below
					}
					r := types.ExprString(as.Rhs[i])
					if strings.Contains(r, "err.Error()") && !strings.HasPrefix(r, "plain(") {
						t.Errorf("in %s, %s is set from an error without going through plain: %s", fn.Name.Name, name, r)
					}
					if (name == "res.Version" || name == "res.CipherSuite") && !strings.HasPrefix(r, "plainN(") {
						t.Errorf("in %s, %s is set without going through plainN: %s", fn.Name.Name, name, r)
					}
				}
				return true
			})
		}
	}
}
