package transport

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
)

// What a source client will and will not do when it is driven below the public
// API: the enforcer admits one request, and the dialer connects to one host,
// whatever it is asked.

func sourceParts(se *sourceEnv) (*Client, *sourceBinding) {
	c := se.sources().clients[srcName]
	return c, c.source
}

func TestTheEnforcerAdmitsTheOneRequestABindingAllows(t *testing.T) {
	se := newSourceEnv(t, authz.TierPassive, []string{"example.com"})
	c, b := sourceParts(se)
	enf := c.http.Transport.(*enforcer)
	rt := &recordingRT{}
	enf.inner = rt

	if status, err := send(enf, rawRequest(t, "GET", b.target)); err != nil || status != 200 {
		t.Fatalf("the allowed request: %v", err)
	}
	if n := len(rt.sent()); n != 1 || len(se.records()) != 1 {
		t.Fatalf("sent %d, recorded %d", n, len(se.records()))
	}
	se.clock.advance(time.Hour)
	slept := len(se.clock.slept())

	redirected := rawRequest(t, "GET", b.target)
	redirected.Response = &http.Response{StatusCode: 302, Request: rawRequest(t, "GET", b.target)}
	head := rawRequest(t, "HEAD", b.target)

	for name, req := range map[string]*http.Request{
		"another path":                 rawRequest(t, "GET", "https://"+srcHost+"/other?output=json&q=%25.example.com"),
		"another query":                rawRequest(t, "GET", b.target+"&x=1"),
		"another subject in the query": rawRequest(t, "GET", "https://"+srcHost+"/?output=json&q=%25.example.net"),
		"no query":                     rawRequest(t, "GET", "https://"+srcHost+"/"),
		"the subject's own host":       rawRequest(t, "GET", "https://www.example.com/"),
		"the subject itself":           rawRequest(t, "GET", "https://example.com/"),
		"a host below the source":      rawRequest(t, "GET", "https://x."+srcHost+"/?output=json&q=%25.example.com"),
		"the source in another case":   rawRequest(t, "GET", "https://CT.example.com/?output=json&q=%25.example.com"),
		"another port":                 rawRequest(t, "GET", "https://"+srcHost+":8443/?output=json&q=%25.example.com"),
		"port 443 written out":         rawRequest(t, "GET", "https://"+srcHost+":443/?output=json&q=%25.example.com"),
		"plain http":                   rawRequest(t, "GET", "http://"+srcHost+"/?output=json&q=%25.example.com"),
		"an address":                   rawRequest(t, "GET", "https://192.0.2.50/?output=json&q=%25.example.com"),
		"a fragment":                   rawRequest(t, "GET", b.target+"#x"),
		"a HEAD":                       head,
		"a redirect hop":               redirected,
	} {
		before := len(rt.sent())
		_, err := send(enf, req)
		if !errors.Is(err, ErrInvalidRequest) || errors.Is(err, ErrRefused) {
			t.Errorf("%s: error = %v, want an invalid request", name, err)
		}
		if len(rt.sent()) != before {
			t.Errorf("%s: the request was handed to the transport", name)
		}
	}
	if n := len(se.records()); n != 1 {
		t.Errorf("%d records: a request that was never admitted must not be recorded", n)
	}
	if calls := se.resolver.Calls(); len(calls) != 0 {
		t.Errorf("looked up %v", calls)
	}
	if got := len(se.clock.slept()); got != slept {
		t.Errorf("a request that was not admitted took a rate-limit slot")
	}
}

func TestAnythingElseAskedOfASourceClientIsRefusedThroughThePublicMethods(t *testing.T) {
	se := newSourceEnv(t, authz.TierPassive, []string{"example.com"})
	srv := se.serveTLS(new(seenLog).handler(200, "[]"))
	se.route(srv)
	c, _ := sourceParts(se)
	for name, call := range map[string]func() error{
		"Get of the subject": func() error { _, err := c.Get(t.Context(), "https://www.example.com/"); return err },
		"Head":               func() error { _, err := c.Head(t.Context(), "https://"+srcHost+"/"); return err },
		"Do with a header": func() error {
			_, err := c.Do(t.Context(), Request{URL: "https://" + srcHost + "/", Header: http.Header{"Cookie": {"a=b"}}})
			return err
		},
	} {
		if err := call(); err == nil {
			t.Errorf("%s was allowed", name)
		}
	}
	if srv.Hits() != 0 || len(se.dials()) != 0 || len(se.records()) != 0 {
		t.Fatal("a request outside the binding went further than the enforcer")
	}
}

func sourceDialerFor(se *sourceEnv) *dialer {
	c, b := sourceParts(se)
	return &dialer{layer: se.layer, check: c.check, source: b}
}

func TestASourceDialerConnectsToItsHostAndNothingElse(t *testing.T) {
	se := newSourceEnv(t, authz.TierPassive, []string{"example.com"},
		withDNS(map[string]string{srcHost: srcAddr, "example.com": "192.0.2.77", "www.example.com": "192.0.2.78"}))
	d := sourceDialerFor(se)
	for name, address := range map[string]string{
		"the subject":          "example.com:443",
		"a host of the scope":  "www.example.com:443",
		"another port":         srcHost + ":8443",
		"port 80":              srcHost + ":80",
		"the source's address": srcAddr + ":443",
	} {
		_, err := d.DialContext(t.Context(), "tcp", address)
		if !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%s: error = %v", name, err)
		}
	}
	if _, err := d.DialContext(t.Context(), "udp", srcHost+":443"); !errors.Is(err, ErrInvalidRequest) {
		t.Errorf("udp: %v", err)
	}
	if calls := se.resolver.Calls(); len(calls) != 0 {
		t.Errorf("a host that is not the source's was looked up: %v", calls)
	}
	if len(se.dials()) != 0 || len(se.records()) != 0 {
		t.Error("something was connected to or recorded")
	}
	// Reached below DialContext as well, since open is also the probe's way in.
	if _, err := d.open(t.Context(), "example.com", 443); !errors.Is(err, ErrInvalidRequest) {
		t.Errorf("open: %v", err)
	}
	if calls := se.resolver.Calls(); len(calls) != 0 {
		t.Errorf("open looked up %v", calls)
	}
}

func TestTheSocketLevelGuardOfASourceRefusesWhatTheAnswerCheckWould(t *testing.T) {
	se := newSourceEnv(t, authz.TierPassive, []string{"example.com", "203.0.113.0/24"})
	d := sourceDialerFor(se)
	control := d.control(srcHost)

	for _, addr := range []string{"192.0.2.50:443", "[2001:db8::1]:443", "198.51.100.9:443", "[64:ff9b::c633:6409]:443"} {
		if err := control("tcp", addr, nil); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
	for name, addr := range map[string]string{
		"loopback":                   "127.0.0.1:443",
		"IPv6 loopback":              "[::1]:443",
		"private":                    "10.9.0.2:443",
		"cloud metadata":             "169.254.169.254:443",
		"link-local IPv6":            "[fe80::1]:443",
		"metadata behind NAT64":      "[64:ff9b::a9fe:a9fe]:443",
		"an address the scope names": "203.0.113.9:443",
		"covered behind NAT64":       "[64:ff9b::cb00:7109]:443",
		"not an address":             "ct.example.com:443",
		"no port":                    "192.0.2.50",
	} {
		if err := control("tcp", addr, nil); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: error = %v, want a refusal", name, err)
		}
	}
	// Judged for what it is: the refusals are on record as refused re-checks.
	for _, r := range se.records() {
		if r.Entry.Action != authz.ActionDNSRecheck || r.Entry.Outcome != authz.OutcomeRefused || r.Entry.Target != srcHost {
			t.Errorf("record: %+v", r.Entry)
		}
	}
	// The host the guard was built for is the only one it will speak for.
	if err := d.control("example.com")("tcp", "192.0.2.50:443", nil); !errors.Is(err, ErrRefused) {
		t.Errorf("a source dialer vouched for another host: %v", err)
	}
}

func TestARealSocketToAnAddressASourceMayNotUseIsNeverOpened(t *testing.T) {
	// The real dialer, not the test's stand-in: a listener on loopback counts what
	// reaches it. The answer check is bypassed by calling connect directly, so
	// it is the check made on the socket itself that stops this.
	se := newSourceEnv(t, authz.TierPassive, []string{"example.com"})
	raw := se.listenRaw(func(c net.Conn, s *rawServer) { s.drain(c) })
	se.layer.dial = nil
	d := sourceDialerFor(se)

	_, err := d.connect(t.Context(), srcHost, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, portOfListener(raw))
	if !errors.Is(err, ErrRefused) || !errors.Is(err, authz.ErrAddressNotPermitted) {
		t.Fatalf("error = %v, want the socket-level refusal", err)
	}
	if n := raw.accepted.Load(); n != 0 {
		t.Fatalf("%d connections reached a loopback listener", n)
	}

	// The control: the same listener is reachable when it is a target and the
	// warrant names it, so a count of zero above means something.
	target := newEnv(t, []string{"app.example.com", "127.0.0.1"}, authz.TierActiveSafe)
	raw2 := target.listenRaw(func(c net.Conn, s *rawServer) { s.drain(c) })
	td := &dialer{layer: target.layer, check: Check{WarrantID: "w-1", RunID: "run-1", Tier: authz.TierActiveSafe}}
	conn, err := td.connect(t.Context(), "app.example.com", []netip.Addr{netip.MustParseAddr("127.0.0.1")}, portOfListener(raw2))
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	// The server counts a connection when its Accept returns, a moment after the
	// client's connect does.
	for range 400 {
		if raw2.accepted.Load() > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if n := raw2.accepted.Load(); n != 1 {
		t.Fatalf("the control listener saw %d connections, want 1", n)
	}
}

func TestTheDialSeamIsHonouredOnlyAfterTheAddressIsChecked(t *testing.T) {
	// The stand-in dial is reached only for an address the checks passed: the
	// answer check comes first, so a refused answer never gets as far as it.
	se := newSourceEnv(t, authz.TierPassive, []string{"example.com"}, withDNS(map[string]string{srcHost: "10.1.1.1"}))
	_, err := se.sources().Fetch(t.Context(), srcName)
	wantRefused(t, err, authz.ErrAddressNotPermitted)
	if len(se.dials()) != 0 {
		t.Fatalf("the dial seam was reached for a refused address: %v", se.dials())
	}
	if !strings.Contains(err.Error(), "private") {
		t.Errorf("the refusal does not say why: %v", err)
	}
}

// portOfListener is the port a raw test server listens on.
func portOfListener(s *rawServer) uint16 {
	return netip.MustParseAddrPort(s.ln.Addr().String()).Port()
}
