package transport

import (
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
)

// withNAT64 declares NAT64 prefixes in the settings. newEnv builds the engine
// from the same settings, the way the wiring in production does.
func withNAT64(prefixes ...string) envOption {
	return withSettings(func(s *settings.Settings) { s.Network.NAT64Prefixes = prefixes })
}

// The prefixes the tests declare: a /96, and a /64 whose IPv4 address sits in
// the middle of the address.
var testNAT64 = []string{"2001:db8:64::/96", "2001:db8:222:344::/64"}

// Answers that lead through the operator's own gateway to somewhere the warrant
// does not reach. None of them is in a range the default checks refuse: without
// the declaration they look like ordinary global addresses.
var behindTheGateway = map[string]string{
	"private":                  "2001:db8:64::a00:1",
	"cloud metadata":           "2001:db8:64::a9fe:a9fe",
	"loopback":                 "2001:db8:64::7f00:1",
	"shared address space":     "2001:db8:64::6440:1",
	"private, in the /64":      "2001:db8:222:344:a:0:100:0",
	"loopback, in the /64":     "2001:db8:222:344:7f:0:100:0",
	"not a gateway's address":  "2001:db8:222:344:ff7f:0:100:0",
	"public then private":      "192.0.2.10 2001:db8:64::a00:1",
	"private then public":      "2001:db8:64::a00:1 192.0.2.10",
	"public, then one behind":  "2001:db8:64::c000:20a 2001:db8:64::a00:1",
	"mapped, then private /64": "::ffff:192.0.2.10 2001:db8:222:344:a:0:100:0",
}

func TestAnAnswerBehindADeclaredPrefixIsRefusedOverHTTP(t *testing.T) {
	for name, answer := range behindTheGateway {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe,
				withNAT64(testNAT64...), withDNS(map[string]string{"app.example.com": answer}))
			srv := e.serve(func(http.ResponseWriter, *http.Request) {})

			_, err := e.client(authz.TierActiveSafe).Get(t.Context(), srv.at("app.example.com", "/"))
			wantRefused(t, err, authz.ErrAddressNotPermitted)
			if srv.Hits() != 0 {
				t.Fatal("a name that led behind the gateway was contacted")
			}
			recs := e.records()
			if len(recs) != 2 || recs[0].Entry.Outcome != authz.OutcomeAllowed {
				t.Fatalf("records: %+v", recs)
			}
			refused := recs[1].Entry
			if refused.Action != authz.ActionDNSRecheck || refused.Outcome != authz.OutcomeRefused ||
				refused.WarrantID != "w-1" || !strings.Contains(refused.Reason, "NAT64") {
				t.Errorf("second record: %+v", refused)
			}
		})
	}
}

func TestAnAnswerBehindADeclaredPrefixIsNotProbed(t *testing.T) {
	for name, answer := range behindTheGateway {
		t.Run(name, func(t *testing.T) {
			eachKind(t, func(t *testing.T, k probeKind) {
				e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe,
					withNAT64(testNAT64...), withDNS(map[string]string{"app.example.com": answer}))
				srv := e.listenRaw(silent)

				err := k.run(e.prober(authz.TierActiveSafe), t.Context(), "app.example.com", srv.port)
				wantRefused(t, err, authz.ErrAddressNotPermitted)
				if srv.accepted.Load() != 0 {
					t.Fatal("a name that led behind the gateway was contacted")
				}
				recs := e.records()
				if len(recs) != 2 || recs[1].Entry.Action != authz.ActionDNSRecheck ||
					recs[1].Entry.Outcome != authz.OutcomeRefused || !strings.Contains(recs[1].Entry.Reason, "NAT64") {
					t.Fatalf("records: %+v", recs)
				}
			})
		})
	}
}

// Public addresses behind the gateway are fine: that is what a scanner on an
// IPv6-only network with DNS64 needs. They are not dialled here; the check is
// run on its own so no test ever connects to one.
func TestAPublicAddressBehindADeclaredPrefixIsPermitted(t *testing.T) {
	e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe, withNAT64(testNAT64...),
		withDNS(map[string]string{"app.example.com": "2001:db8:64::c000:20a 2001:db8:222:344:c0:2:2100:0 192.0.2.10"}))
	d := &dialer{layer: e.layer, check: Check{WarrantID: "w-1", RunID: "run-1", Tier: authz.TierActiveSafe}}

	got, err := d.verified(t.Context(), "app.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("addresses = %v", got)
	}
	if n := len(e.records()); n != 0 {
		t.Fatalf("an allowed check wrote %d records", n)
	}
}

// What the declaration changes, and nothing else: with none, an address under
// the network's prefix is an ordinary one.
func TestWithoutTheDeclarationThePrefixIsOrdinary(t *testing.T) {
	e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe,
		withDNS(map[string]string{"app.example.com": "2001:db8:64::a00:1"}))
	d := &dialer{layer: e.layer, check: Check{WarrantID: "w-1", RunID: "run-1", Tier: authz.TierActiveSafe}}
	if _, err := d.verified(t.Context(), "app.example.com"); err != nil {
		t.Fatal(err)
	}
}

func TestSocketLevelGuardJudgesDeclaredPrefixes(t *testing.T) {
	e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe, withNAT64(testNAT64...))
	d := &dialer{layer: e.layer, check: Check{WarrantID: "w-1", RunID: "run-1", Tier: authz.TierActiveSafe}}
	control := d.control("app.example.com")

	for _, addr := range []string{
		"[2001:db8:64::a00:1]:80", "[2001:db8:64::a9fe:a9fe]:80", "[2001:db8:64::7f00:1]:80",
		"[2001:db8:222:344:7f:0:100:0]:80", "[2001:db8:222:344:ff7f:0:100:0]:80",
	} {
		if err := control("tcp", addr, nil); !isRefusal(err, authz.ErrAddressNotPermitted) {
			t.Errorf("%s: got %v, want a refusal", addr, err)
		}
	}
	for _, addr := range []string{"[2001:db8:64::c000:20a]:443", "[2001:db8:222:344:c0:2:2100:0]:443", "[2001:db8::1]:443"} {
		if err := control("tcp", addr, nil); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
}

func isRefusal(err, reason error) bool {
	return errors.Is(err, ErrRefused) && errors.Is(err, reason)
}

// The transport is where the settings and the engine meet, so it is where a
// mismatch is caught: an engine that was never told about the prefixes would
// judge an address behind the gateway as an ordinary one.
func TestTheLayerRefusesAnEngineThatDisagreesWithTheSettings(t *testing.T) {
	plain := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe)
	withPrefix := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe, withNAT64("2001:db8:64::/96", "2001:db8:222:344::/64"))

	declares := func(prefixes ...string) settings.Settings {
		s := settings.Default()
		s.Network.NAT64Prefixes = prefixes
		return s
	}
	tests := []struct {
		name     string
		engine   *authz.Engine
		settings settings.Settings
		ok       bool
	}{
		{"neither declares anything", plain.engine, declares(), true},
		{"both declare the same", withPrefix.engine, declares("2001:db8:64::/96", "2001:db8:222:344::/64"), true},
		{"both declare the same, in another order", withPrefix.engine, declares("2001:db8:222:344::/64", "2001:db8:64::/96"), true},
		{"the settings declare more than the engine knows", plain.engine, declares("2001:db8:64::/96"), false},
		{"the engine knows more than the settings declare", withPrefix.engine, declares(), false},
		{"the engine misses one", withPrefix.engine, declares("2001:db8:64::/96"), false},
		{"the settings add one", withPrefix.engine, declares("2001:db8:64::/96", "2001:db8:222:344::/64", "2001:db8:300::/48"), false},
		{"a different prefix", withPrefix.engine, declares("2001:db8:65::/96", "2001:db8:222:344::/64"), false},
		{"a wider prefix around one of them", withPrefix.engine, declares("2001:db8:64::/96", "2001:db8:222::/48"), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(Config{Engine: tc.engine, Settings: tc.settings})
			if tc.ok {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil {
				t.Fatal("the layer was built on an engine that does not know the declared prefixes")
			}
			// The operator is told both lists and what to do about it.
			for _, want := range []string{"NAT64", "settings declare", "engine was built with", "WithNAT64Prefixes"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the error %q lacks %q", err, want)
				}
			}
		})
	}
}

func TestTheLayerNamesBothListsWhenTheyDisagree(t *testing.T) {
	e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe, withNAT64("2001:db8:64::/96"))
	s := settings.Default()
	s.Network.NAT64Prefixes = []string{"2001:db8:65::/96"}
	_, err := New(Config{Engine: e.engine, Settings: s})
	if err == nil || !strings.Contains(err.Error(), "2001:db8:65::/96") || !strings.Contains(err.Error(), "2001:db8:64::/96") {
		t.Fatalf("got %v", err)
	}
	s.Network.NAT64Prefixes = nil
	_, err = New(Config{Engine: e.engine, Settings: s})
	if err == nil || !strings.Contains(err.Error(), "none") || !strings.Contains(err.Error(), "2001:db8:64::/96") {
		t.Fatalf("got %v", err)
	}
}

func TestTheLayerRefusesBadDeclaredPrefixesInTheSettings(t *testing.T) {
	e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe)
	s := settings.Default()
	s.Network.NAT64Prefixes = []string{"fe80::/64"}
	if _, err := New(Config{Engine: e.engine, Settings: s}); err == nil {
		t.Fatal("the layer accepted a prefix the settings refuse")
	}
}

// Guard against the helper above going stale: the address the tests use for
// "behind the gateway" really does sit under the declared prefix.
func TestTheTestAddressesSitUnderTheDeclaredPrefixes(t *testing.T) {
	n, err := authz.ParseNAT64Prefixes(testNAT64)
	if err != nil {
		t.Fatal(err)
	}
	for name, answer := range behindTheGateway {
		var under bool
		for _, f := range strings.Fields(answer) {
			a := netip.MustParseAddr(f)
			for _, p := range n.Prefixes() {
				if p.Contains(a) {
					under = true
				}
			}
		}
		if !under {
			t.Errorf("%s: %s is under no declared prefix, so it tests nothing", name, answer)
		}
	}
}
