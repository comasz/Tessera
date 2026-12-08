package transport

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
)

// The name in a URL is in scope; what DNS says it points at is not the
// warrant's word. A server is running on loopback in each of these tests, so a
// guard that failed would show up as a hit.

func TestAHostnameResolvingToAnUnpermittedAddressIsNotContacted(t *testing.T) {
	answers := map[string]string{
		"loopback":                 "127.0.0.1",
		"IPv6 loopback":            "::1",
		"IPv4-mapped loopback":     "::ffff:127.0.0.1",
		"10/8":                     "10.1.2.3",
		"192.168/16":               "192.168.1.1",
		"172.16/12":                "172.16.0.9",
		"cloud metadata":           "169.254.169.254",
		"IPv6 link-local":          "fe80::1",
		"IPv6 unique local":        "fd00::1",
		"shared address space":     "100.64.0.1",
		"unspecified":              "0.0.0.0",
		"multicast":                "224.0.0.1",
		"public then loopback":     "192.0.2.10 127.0.0.1",
		"loopback then public":     "127.0.0.1 192.0.2.10",
		"public then metadata":     "2001:db8::1 169.254.169.254",
		"mapped private in a list": "192.0.2.10 ::ffff:10.0.0.5",

		// Special-purpose space, and addresses that lead into it.
		"this network":              "0.0.0.1",
		"IETF protocol assignments": "192.0.0.8",
		"benchmarking":              "198.18.0.1",
		"class E":                   "240.0.0.1",
		"IPv4-compatible loopback":  "::7f00:1",
		"unassigned IPv6 space":     "4000::1",
		"Teredo":                    "2001:0:c000:20a::1",
		"NAT64 loopback":            "64:ff9b::7f00:1",
		"NAT64 cloud metadata":      "64:ff9b::a9fe:a9fe",
		"6to4 private":              "2002:a00:1::1",
		"public then NAT64 private": "192.0.2.10 64:ff9b::a00:1",
	}
	for name, answer := range answers {
		t.Run(name, func(t *testing.T) {
			// The scope names the host and nothing else: no address.
			e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe,
				withDNS(map[string]string{"app.example.com": answer}))
			srv := e.serve(func(http.ResponseWriter, *http.Request) {})

			_, err := e.client(authz.TierActiveSafe).Get(t.Context(), srv.at("app.example.com", "/"))
			wantRefused(t, err, authz.ErrAddressNotPermitted)

			if srv.Hits() != 0 {
				t.Fatal("a name that resolved out of scope was contacted")
			}
			if calls := e.resolver.Calls(); len(calls) != 1 || calls[0] != "app.example.com" {
				t.Fatalf("lookups = %v, want exactly one", calls)
			}
			// The request was authorised by name, so it is on record; then the
			// address was refused, and that is on record too.
			recs := e.records()
			if len(recs) != 2 {
				t.Fatalf("records: %+v", recs)
			}
			if recs[0].Entry.Action != "http-get" || recs[0].Entry.Outcome != authz.OutcomeAllowed {
				t.Errorf("first record: %+v", recs[0].Entry)
			}
			refused := recs[1].Entry
			if refused.Action != authz.ActionDNSRecheck || refused.Outcome != authz.OutcomeRefused ||
				refused.Target != "app.example.com" || refused.WarrantID != "w-1" || refused.RunID != "run-1" ||
				!strings.Contains(refused.Reason, "resolved to") {
				t.Errorf("second record: %+v", refused)
			}
		})
	}
}

func TestAnAddressTheWarrantNamesIsPermitted(t *testing.T) {
	for _, scope := range [][]string{
		{"app.example.com", "127.0.0.1"},
		{"app.example.com", "127.0.0.0/8"},
	} {
		e := newEnv(t, scope, authz.TierActiveSafe, withDNS(map[string]string{"app.example.com": "127.0.0.1"}))
		srv := e.serve(func(http.ResponseWriter, *http.Request) {})

		if _, err := e.client(authz.TierActiveSafe).Get(t.Context(), srv.at("app.example.com", "/")); err != nil {
			t.Fatalf("scope %v: %v", scope, err)
		}
		// Permitted means one record, from the decision. The address check adds
		// nothing when it passes.
		if srv.Hits() != 1 || len(e.records()) != 1 {
			t.Fatalf("scope %v: hits=%d records=%d", scope, srv.Hits(), len(e.records()))
		}
	}
}

func TestRebindingIsCaughtOnTheNextRequest(t *testing.T) {
	// The first answer is acceptable, later ones point somewhere the warrant
	// does not reach. Nothing may be cached from the first.
	e := newEnv(t, []string{"app.example.com", "127.0.0.1"}, authz.TierActiveSafe)
	e.resolver.fn = func(_ string, n int) ([]netip.Addr, error) {
		if n == 1 {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
	}
	srv := e.serve(func(http.ResponseWriter, *http.Request) {})
	c := e.client(authz.TierActiveSafe)

	if _, err := c.Get(t.Context(), srv.at("app.example.com", "/")); err != nil {
		t.Fatalf("the first request: %v", err)
	}
	_, err := c.Get(t.Context(), srv.at("app.example.com", "/"))
	wantRefused(t, err, authz.ErrAddressNotPermitted)
	if srv.Hits() != 1 {
		t.Fatalf("hits = %d: the rebound answer was contacted", srv.Hits())
	}
	if n := len(e.resolver.Calls()); n != 2 {
		t.Fatalf("lookups = %d, want a fresh one per request", n)
	}
}

func TestTheCheckedAddressIsTheOneDialled(t *testing.T) {
	// Only the first lookup is good. If the dialler looked the name up again
	// (as dialling by name does), it would get the bad answer and the check
	// would have vouched for an address that was never used.
	e := newEnv(t, []string{"app.example.com", "127.0.0.1"}, authz.TierActiveSafe)
	e.resolver.fn = func(_ string, n int) ([]netip.Addr, error) {
		if n == 1 {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
	}
	srv := e.serve(func(http.ResponseWriter, *http.Request) {})

	if _, err := e.client(authz.TierActiveSafe).Get(t.Context(), srv.at("app.example.com", "/")); err != nil {
		t.Fatal(err)
	}
	if n := len(e.resolver.Calls()); n != 1 || srv.Hits() != 1 {
		t.Fatalf("lookups=%d hits=%d, want one of each", n, srv.Hits())
	}
}

func TestAnEmptyAnswerIsRefused(t *testing.T) {
	e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe)
	e.resolver.fn = func(string, int) ([]netip.Addr, error) { return nil, nil }
	srv := e.serve(func(http.ResponseWriter, *http.Request) {})

	_, err := e.client(authz.TierActiveSafe).Get(t.Context(), srv.at("app.example.com", "/"))
	wantRefused(t, err, authz.ErrAddressNotPermitted)
	if srv.Hits() != 0 {
		t.Fatal("contacted a host with no addresses")
	}
}

func TestALookupFailureIsAnErrorNotARefusal(t *testing.T) {
	e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe) // the resolver knows no names
	srv := e.serve(func(http.ResponseWriter, *http.Request) {})

	_, err := e.client(authz.TierActiveSafe).Get(t.Context(), srv.at("app.example.com", "/"))
	if err == nil || errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "could not look up app.example.com") {
		t.Fatalf("got %v", err)
	}
	// The request was authorised and recorded; nothing was refused after it.
	if recs := e.records(); len(recs) != 1 || recs[0].Entry.Outcome != authz.OutcomeAllowed {
		t.Fatalf("records: %+v", recs)
	}
}

func TestASlowLookupCannotHangTheScanner(t *testing.T) {
	e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe, withSettings(func(s *settings.Settings) {
		s.Timeouts.Dial = settings.Duration(100 * time.Millisecond)
	}))
	e.resolver.block = true

	start := time.Now()
	_, err := e.client(authz.TierActiveSafe).Get(t.Context(), "http://app.example.com/")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("the lookup outlived the dial timeout")
	}
}

func TestTheNextAddressIsTriedWhenOneFails(t *testing.T) {
	// The first address has nothing listening (or, without IPv6, no route); the
	// connection falls back to the second, which is permitted and reachable.
	e := newEnv(t, []string{"app.example.com", "::1", "127.0.0.1"}, authz.TierActiveSafe,
		withDNS(map[string]string{"app.example.com": "::1 127.0.0.1"}))
	srv := e.serve(func(http.ResponseWriter, *http.Request) {})

	if _, err := e.client(authz.TierActiveSafe).Get(t.Context(), srv.at("app.example.com", "/")); err != nil {
		t.Fatal(err)
	}
	if srv.Hits() != 1 {
		t.Fatalf("hits = %d", srv.Hits())
	}
}

func TestAnIPv6LiteralURL(t *testing.T) {
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback on this machine")
	}
	e := newEnv(t, []string{"::1"}, authz.TierActiveSafe)
	hit := make(chan struct{}, 1)
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler:           http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit <- struct{}{} }),
	}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })

	port := l.Addr().(*net.TCPAddr).Port
	url := "http://[::1]:" + itoa(port) + "/"
	if _, err := e.client(authz.TierActiveSafe).Get(t.Context(), url); err != nil {
		t.Fatal(err)
	}
	select {
	case <-hit:
	default:
		t.Fatal("the server was not reached")
	}
	if recs := e.records(); len(recs) != 1 || recs[0].Entry.Target != "::1" {
		t.Fatalf("records: %+v", recs)
	}
}

func TestSocketLevelGuardRefusesAnUnpermittedAddress(t *testing.T) {
	// The last line of defence: whatever led here, the address actually about to
	// be connected to is checked once more.
	e := newEnv(t, []string{"app.example.com", "10.9.0.0/30"}, authz.TierActiveSafe)
	d := &dialer{layer: e.layer, check: Check{WarrantID: "w-1", RunID: "run-1", Tier: authz.TierActiveSafe}}
	control := d.control("app.example.com")

	for _, addr := range []string{
		"127.0.0.1:80", "[::1]:80", "10.0.0.5:80", "169.254.169.254:80", "[fe80::1%eth0]:80",
		"[::ffff:10.0.0.5]:80", "[::ffff:127.0.0.1]:80", "not an address",
		// Reserved space and the wrapped forms of addresses that are refused.
		"0.0.0.1:80", "198.18.0.1:80", "240.0.0.1:80", "[::7f00:1]:80",
		"[64:ff9b::7f00:1]:80", "[64:ff9b::a9fe:a9fe]:80", "[2002:7f00:1::1]:80", "[2001:0:c000:20a::1]:80",
	} {
		if err := control("tcp", addr, nil); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: got %v, want a refusal", addr, err)
		}
	}
	for _, addr := range []string{"192.0.2.10:443", "[2001:db8::1]:443", "10.9.0.2:8080"} {
		if err := control("tcp", addr, nil); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
	for _, r := range e.records() {
		if r.Entry.Action != authz.ActionDNSRecheck || r.Entry.Outcome != authz.OutcomeRefused {
			t.Errorf("only refusals are recorded here: %+v", r.Entry)
		}
	}
}

func TestSocketLevelGuardRefusesAHostOutOfScope(t *testing.T) {
	// An address in scope does not make a name in scope.
	e := newEnv(t, []string{"app.example.com", "10.9.0.0/30"}, authz.TierActiveSafe)
	d := &dialer{layer: e.layer, check: Check{WarrantID: "w-1", RunID: "run-1", Tier: authz.TierActiveSafe}}
	err := d.control("evil.example.net")("tcp", "10.9.0.1:80", nil)
	if !errors.Is(err, authz.ErrOutOfScope) {
		t.Fatalf("got %v", err)
	}
}

func TestVerifiedAddressesOfAPublicName(t *testing.T) {
	// Public addresses are fine for a name in scope. They are not dialled here:
	// the check is tested on its own so no test ever connects to one.
	e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe,
		withDNS(map[string]string{"app.example.com": "192.0.2.10 2001:db8::1 ::ffff:192.0.2.11"}))
	d := &dialer{layer: e.layer, check: Check{WarrantID: "w-1", RunID: "run-1", Tier: authz.TierActiveSafe}}

	got, err := d.verified(t.Context(), "app.example.com")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.0.2.10", "2001:db8::1", "192.0.2.11"} // the mapped form is unmapped
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("address %d = %s, want %s", i, got[i], want[i])
		}
	}
	if n := len(e.records()); n != 0 {
		t.Fatalf("an allowed check wrote %d records", n)
	}
}

func TestDialRefusesWhatItCannotCheck(t *testing.T) {
	e := newEnv(t, []string{"127.0.0.1"}, authz.TierActiveSafe)
	d := &dialer{layer: e.layer, check: Check{WarrantID: "w-1", RunID: "run-1", Tier: authz.TierActiveSafe}}
	for _, tc := range []struct{ network, address string }{
		{"udp", "127.0.0.1:53"},
		{"unix", "/tmp/x"},
		{"tcp", "127.0.0.1"},   // no port
		{"tcp", "127.0.0.1:0"}, // port zero
		{"tcp", "127.0.0.1:99999"},
		{"tcp", "127.0.0.1:http"}, // a service name, not a number
		{"tcp", ""},
	} {
		if _, err := d.DialContext(t.Context(), tc.network, tc.address); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%s %q: got %v", tc.network, tc.address, err)
		}
	}
}

func TestShareOfDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	one, c1 := shareOfDeadline(ctx, 1)
	defer c1()
	if dl, _ := one.Deadline(); time.Until(dl) < 9*time.Second {
		t.Error("the last address must get all that is left")
	}
	two, c2 := shareOfDeadline(ctx, 2)
	defer c2()
	if dl, _ := two.Deadline(); time.Until(dl) > 6*time.Second {
		t.Error("with two to try, the first may use only half")
	}
	free, c3 := shareOfDeadline(t.Context(), 3)
	defer c3()
	if _, ok := free.Deadline(); ok {
		t.Error("a context with no deadline must stay without one")
	}
}

func TestOneBadAddressSpoilsTheWholeAnswerEvenIfTheGoodOneIsListening(t *testing.T) {
	// 127.0.0.1 is named by the warrant and has a server on it; 10.0.0.5 is not
	// named. A dialler that only vetted each address as it reached it would
	// connect to the first and refuse the second. The answer as a whole is
	// untrustworthy, so nothing is contacted at all.
	for _, answer := range []string{"127.0.0.1 10.0.0.5", "10.0.0.5 127.0.0.1"} {
		e := newEnv(t, []string{"app.example.com", "127.0.0.1"}, authz.TierActiveSafe,
			withDNS(map[string]string{"app.example.com": answer}))
		srv := e.serve(func(http.ResponseWriter, *http.Request) {})

		_, err := e.client(authz.TierActiveSafe).Get(t.Context(), srv.at("app.example.com", "/"))
		wantRefused(t, err, authz.ErrAddressNotPermitted)
		if srv.Hits() != 0 {
			t.Fatalf("answer %q: the listening address was contacted", answer)
		}
	}
}

func TestTheSocketGuardIsInstalledInTheDialPath(t *testing.T) {
	// connect is handed addresses that never went through the whole-answer
	// check, as if that check had a bug. The guard on the socket still has to
	// stop them: nothing may be connected to that the warrant does not permit,
	// and for the refused ones no connection is even attempted.
	e := newEnv(t, []string{"app.example.com", "127.0.0.1"}, authz.TierActiveSafe)
	srv := e.serve(func(http.ResponseWriter, *http.Request) {})
	d := &dialer{layer: e.layer, check: Check{WarrantID: "w-1", RunID: "run-1", Tier: authz.TierActiveSafe}}
	port := netip.MustParseAddrPort(srv.Listener.Addr().String()).Port()

	for _, bad := range []string{"10.0.0.5", "169.254.169.254", "::1", "192.168.1.1"} {
		conn, err := d.connect(t.Context(), "app.example.com", []netip.Addr{netip.MustParseAddr(bad)}, port)
		if conn != nil {
			_ = conn.Close()
		}
		if !errors.Is(err, ErrRefused) {
			t.Errorf("%s: got %v, want a refusal", bad, err)
		}
	}
	if srv.Hits() != 0 {
		t.Fatal("the server was reached through an address the warrant does not name")
	}

	// A named address passes the same guard and connects.
	conn, err := d.connect(t.Context(), "app.example.com", []netip.Addr{netip.MustParseAddr("127.0.0.1")}, port)
	if err != nil {
		t.Fatalf("a permitted address was refused: %v", err)
	}
	_ = conn.Close()
}
