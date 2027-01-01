package transport

import (
	"crypto/tls"
	"go/ast"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/comasz/tessera/internal/settings"
)

// The tests in this file hold the offers to what they are said to be: a fixed
// list, owned by this package, that a scanner can name and cannot change.

func TestTheOffersAreTheOnesTheSettingsNameInTheSameOrder(t *testing.T) {
	var names []string
	for _, o := range offerSpecs() {
		names = append(names, o.name)
	}
	if !slices.Equal(names, settings.KnownTLSOffers()) {
		t.Fatalf("the transport's offers are %v, the settings name %v: add an offer in both places or in neither", names, settings.KnownTLSOffers())
	}
}

func TestEachOfferHoldsWhatItsNameSays(t *testing.T) {
	want := map[string]struct{ min, max uint16 }{
		settings.TLSOffer10:     {tls.VersionTLS10, tls.VersionTLS10},
		settings.TLSOffer11:     {tls.VersionTLS11, tls.VersionTLS11},
		settings.TLSOffer12:     {tls.VersionTLS12, tls.VersionTLS12},
		settings.TLSOffer13:     {tls.VersionTLS13, tls.VersionTLS13},
		settings.TLSOfferRC4:    {tls.VersionTLS10, tls.VersionTLS12},
		settings.TLSOffer3DES:   {tls.VersionTLS10, tls.VersionTLS12},
		settings.TLSOfferRSAKex: {tls.VersionTLS10, tls.VersionTLS12},

		settings.TLSOfferX25519MLKEM768: {tls.VersionTLS13, tls.VersionTLS13},
	}
	for _, o := range offerSpecs() {
		w, ok := want[o.name]
		if !ok || o.min != w.min || o.max != w.max {
			t.Errorf("%s offers versions %#x to %#x, want %+v", o.name, o.min, o.max, w)
		}
		// Only the offer that asks about a key exchange group names one, and it names
		// the hybrid of X25519 and ML-KEM-768 alone: the client holds a key share for
		// that group only, so a server that completed the handshake used it.
		if o.name == settings.TLSOfferX25519MLKEM768 {
			if !slices.Equal(o.curves, []tls.CurveID{tls.X25519MLKEM768}) || len(o.suites) != 0 {
				t.Errorf("%s offers the groups %v and the suites %#x, want the hybrid group alone and no suites", o.name, o.curves, o.suites)
			}
		} else if o.curves != nil {
			t.Errorf("%s offers the groups %v, want the client's usual ones", o.name, o.curves)
		}
		if o.what == "" || len(o.what) > 100 || strings.ContainsAny(o.what, "\r\n\t\x00") {
			t.Errorf("%s: the words for the audit record are %q", o.name, o.what)
		}
	}
	// A version offer carries every suite there is for the versions before 1.3,
	// and a TLS 1.3 offer carries none, since a TLS 1.3 client does not choose.
	// The ids of the TLS 1.3 suites are those of RFC 8446 and RFC 8998.
	tls13 := func(id uint16) bool { return id >= 0x1301 && id <= 0x1305 }
	var all []uint16
	for _, list := range [][]*tls.CipherSuite{tls.CipherSuites(), tls.InsecureCipherSuites()} {
		for _, s := range list {
			if !tls13(s.ID) {
				all = append(all, s.ID)
			}
		}
	}
	slices.Sort(all)
	for _, o := range offerSpecs() {
		got := slices.Clone(o.suites)
		slices.Sort(got)
		switch o.name {
		case settings.TLSOffer10, settings.TLSOffer11, settings.TLSOffer12:
			if !slices.Equal(got, all) {
				t.Errorf("%s carries suites %#x, want every suite before TLS 1.3: %#x", o.name, got, all)
			}
		case settings.TLSOffer13:
			if len(o.suites) != 0 {
				t.Errorf("%s carries suites %#x", o.name, o.suites)
			}
		}
	}
}

func TestEveryWeakSuiteTheTLSPackageListsIsInTheOfferForItsFamily(t *testing.T) {
	// Go's own list of suites with known problems is the reference: every suite
	// on it that uses RC4, Triple DES or RSA key exchange is offered by exactly
	// the offer for that family, and nothing else is in these offers.
	family := func(name string) string {
		switch {
		case strings.Contains(name, "RC4"):
			return settings.TLSOfferRC4
		case strings.Contains(name, "3DES"):
			return settings.TLSOffer3DES
		case strings.HasPrefix(name, "TLS_RSA_WITH_"):
			return settings.TLSOfferRSAKex
		}
		return ""
	}
	offers := map[string][]uint16{}
	for _, o := range offerSpecs() {
		switch o.name {
		case settings.TLSOfferRC4, settings.TLSOffer3DES, settings.TLSOfferRSAKex:
			offers[o.name] = o.suites
		}
	}
	if len(offers) != 3 {
		t.Fatalf("the weak offers are %v", offers)
	}
	known := map[uint16]string{}
	for _, s := range tls.InsecureCipherSuites() {
		known[s.ID] = s.Name
		fam := family(s.Name)
		for offer, ids := range offers {
			if got, want := slices.Contains(ids, s.ID), offer == fam; got != want {
				t.Errorf("%s: in the %s offer = %v, want %v", s.Name, offer, got, want)
			}
		}
	}
	for offer, ids := range offers {
		for _, id := range ids {
			name, ok := known[id]
			if !ok || family(name) != offer {
				t.Errorf("the %s offer holds %#x (%s), which is not one of its family on Go's list of weak suites", offer, id, tls.CipherSuiteName(id))
			}
		}
		if len(ids) == 0 || len(slices.Compact(slices.Sorted(slices.Values(ids)))) != len(ids) {
			t.Errorf("the %s offer holds %#x", offer, ids)
		}
	}
	// A suite on the package's secure list is never in a weak offer.
	for _, s := range tls.CipherSuites() {
		for offer, ids := range offers {
			if slices.Contains(ids, s.ID) {
				t.Errorf("%s is a secure suite and is in the %s offer", s.Name, offer)
			}
		}
	}
}

// What an offer is allowed to contain is read from the source, so a change that
// lets a scanner shape one has to change a test.

func TestAnOfferIsPutInOnePlaceAfterTheNameIsCheckedAndBeforeAnythingIsSent(t *testing.T) {
	inOrder(t, "offer.go", "Offer", "offerNamed", "tlsConfig", "probe")
	pos := calledIn(t, "offer.go", "Offer", "handshake", "open", "connect", "dialTCP", "DialContext", "begin", "Decide")
	if len(pos["handshake"]) != 1 {
		t.Errorf("Offer calls handshake %d times, want once", len(pos["handshake"]))
	}
	for _, n := range []string{"open", "connect", "dialTCP", "DialContext", "begin", "Decide"} {
		if len(pos[n]) != 0 {
			t.Errorf("Offer calls %s itself; connecting and deciding belong to probe", n)
		}
	}
	for name, sites := range map[string][]string{
		"offerNamed": {"offer.go Offer"},
		"tlsConfig":  {"offer.go Offer", "probe.go Handshake"},
		"handshake":  {"offer.go Offer", "probe.go Handshake"},
		"probe":      {"offer.go Offer", "probe.go Banner", "probe.go Handshake"},
	} {
		got := callSites(t, name)
		slices.Sort(got)
		if !slices.Equal(got, sites) {
			t.Errorf("%s is called from %v, want only %v", name, got, sites)
		}
	}
}

func TestNothingLetsACallerChooseWhatAnOfferHolds(t *testing.T) {
	// The way in is a name. The options of the general handshake stay what they
	// were: a server name and a version range, never a list of suites.
	var opts []string
	ot := reflect.TypeOf(HandshakeOptions{})
	for i := range ot.NumField() {
		opts = append(opts, ot.Field(i).Name)
	}
	if !slices.Equal(opts, []string{"ServerName", "MinVersion", "MaxVersion"}) {
		t.Errorf("HandshakeOptions has the fields %v: a caller must not be given a say in the suites", opts)
	}
	m, ok := reflect.TypeOf(&Prober{}).MethodByName("Offer")
	if !ok {
		t.Fatal("no Offer method")
	}
	var params []string
	for i := 1; i < m.Type.NumIn(); i++ {
		params = append(params, m.Type.In(i).String())
	}
	if !slices.Equal(params, []string{"context.Context", "string", "int", "string"}) {
		t.Errorf("Offer takes %v, want a context, a host, a port and the name of an offer", params)
	}

	// Of everything in a TLS configuration that could carry state, a key or a
	// client's identity, or that shapes the hello, none is set; and the suites
	// are set in one place, from the offer.
	banned := map[string]bool{
		"ClientSessionCache": true, "KeyLogWriter": true, "Certificates": true, "GetClientCertificate": true,
		"GetCertificate": true, "NextProtos": true, "Renegotiation": true, "VerifyConnection": true,
		"VerifyPeerCertificate": true, "SessionTicketsDisabled": true,
		"ClientAuth": true, "ClientCAs": true, "GetConfigForClient": true, "EncryptedClientHelloConfigList": true,
	}
	var suiteSets, groupSets []string
	for file, f := range parsePackage(t) {
		ast.Inspect(f, func(n ast.Node) bool {
			var name string
			switch x := n.(type) {
			case *ast.SelectorExpr:
				name = x.Sel.Name
			case *ast.KeyValueExpr:
				if id, ok := x.Key.(*ast.Ident); ok {
					name = id.Name
				}
			default:
				return true
			}
			if banned[name] {
				t.Errorf("%s uses %s, which a probe's TLS configuration must not set", file, name)
			}
			if name == "CipherSuites" {
				if _, isSel := n.(*ast.SelectorExpr); isSel {
					suiteSets = append(suiteSets, file)
				}
			}
			// The key exchange groups are held the same way: a field of the
			// configuration that only offer.go sets, and only once, from the offer.
			if name == "CurvePreferences" {
				groupSets = append(groupSets, file)
			}
			return true
		})
	}
	// tls.CipherSuites() is a function of the package, so it is a selector too:
	// offer.go reads the package's lists, and assigns the config's field once.
	if got := slices.DeleteFunc(slices.Clone(suiteSets), func(s string) bool { return s == "offer.go" }); len(got) != 0 {
		t.Errorf("CipherSuites is used in %v, want only offer.go", got)
	}
	if !slices.Equal(groupSets, []string{"offer.go"}) {
		t.Errorf("CurvePreferences is used in %v, want once, in offer.go", groupSets)
	}
}

func TestTheGroupsOfAnOfferAreSetFromTheOfferAloneAndNamedAsConstantsOfTheTLSPackage(t *testing.T) {
	f := parsePackage(t)["offer.go"]
	var assigned, listed int
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			for i, lhs := range x.Lhs {
				sel, ok := lhs.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "CurvePreferences" {
					continue
				}
				assigned++
				rhs, ok := x.Rhs[i].(*ast.SelectorExpr)
				if !ok {
					t.Errorf("CurvePreferences is set from something other than spec.curves")
					continue
				}
				if id, isID := rhs.X.(*ast.Ident); !isID || id.Name != "spec" || rhs.Sel.Name != "curves" {
					t.Errorf("CurvePreferences is set from something other than spec.curves")
				}
			}
		case *ast.CompositeLit:
			at, ok := x.Type.(*ast.ArrayType)
			if !ok {
				return true
			}
			if sel, ok := at.Elt.(*ast.SelectorExpr); !ok || sel.Sel.Name != "CurveID" {
				return true
			}
			for _, el := range x.Elts {
				c, ok := el.(*ast.SelectorExpr)
				if !ok {
					t.Errorf("offer.go holds a group that is not a named constant: %T", el)
					continue
				}
				if id, isID := c.X.(*ast.Ident); !isID || id.Name != "tls" || c.Sel.Name != "X25519MLKEM768" {
					t.Errorf("offer.go holds the group %s, want tls.X25519MLKEM768 alone", c.Sel.Name)
				}
				listed++
			}
		}
		return true
	})
	if assigned != 1 || listed != 1 {
		t.Errorf("offer.go sets CurvePreferences %d times and writes out %d groups, want once and one", assigned, listed)
	}
}

func TestTheSuitesOfAnOfferAreNamedConstantsOfTheTLSPackage(t *testing.T) {
	// No suite is written as a number, so what an offer holds can be read as
	// words and cannot be a value nobody can tell from its name.
	f := parsePackage(t)["offer.go"]
	checked := 0
	ast.Inspect(f, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		at, ok := cl.Type.(*ast.ArrayType)
		if !ok {
			return true
		}
		if id, ok := at.Elt.(*ast.Ident); !ok || id.Name != "uint16" {
			return true
		}
		for _, el := range cl.Elts {
			sel, ok := el.(*ast.SelectorExpr)
			if !ok {
				t.Errorf("offer.go holds a suite that is not a named constant: %T", el)
				continue
			}
			if id, ok := sel.X.(*ast.Ident); !ok || id.Name != "tls" || !strings.HasPrefix(sel.Sel.Name, "TLS_") {
				t.Errorf("offer.go holds %s, want a tls.TLS_ constant", sel.Sel.Name)
			}
			checked++
		}
		return true
	})
	if checked != 10 {
		t.Errorf("%d suites are written out, want 10 (3 RC4, 2 Triple DES, 5 RSA key exchange)", checked)
	}
}

func TestAnOfferNeverWritesAndImportsNothingNew(t *testing.T) {
	f := parsePackage(t)["offer.go"]
	var imports []string
	for _, im := range f.Imports {
		imports = append(imports, strings.Trim(im.Path.Value, `"`))
	}
	want := []string{
		"context", "crypto/tls", "errors", "fmt", "io", "net", "net/netip", "reflect", "strconv", "strings", "syscall",
		"github.com/comasz/tessera/internal/settings",
	}
	slices.Sort(imports)
	slices.Sort(want)
	if !slices.Equal(imports, want) {
		t.Errorf("offer.go imports %v, want %v: a new import is a change to review", imports, want)
	}
	ast.Inspect(f, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			switch sel.Sel.Name {
			case "Write", "WriteString", "WriteTo", "ReadFrom", "Copy", "CopyN", "SetDeadline", "Dial", "DialContext", "Listen":
				t.Errorf("offer.go uses %s: an offer reads what the handshake brings and sends nothing of its own", sel.Sel.Name)
			}
		}
		return true
	})
}
