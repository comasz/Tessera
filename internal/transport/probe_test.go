package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
)

// rawServer is a loopback TCP server whose behaviour a test scripts. It counts
// the connections it accepts and every byte clients send it, so a test can
// prove a probe sent nothing, or that a refused probe never connected.
type rawServer struct {
	ln       net.Listener
	port     int
	accepted atomic.Int64
	received atomic.Int64
	finished atomic.Int64 // connections whose handler has returned
}

// listenRaw starts a server that runs handler for each connection and allows
// probes to its port. A connection that is still open after 10 seconds is cut,
// so a test that goes wrong cannot hang.
func (e *env) listenRaw(handler func(c net.Conn, s *rawServer)) *rawServer {
	e.t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(e.t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		e.t.Fatal(err)
	}
	s := &rawServer{ln: ln, port: ln.Addr().(*net.TCPAddr).Port}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.accepted.Add(1)
			go func() {
				defer s.finished.Add(1)
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				handler(c, s)
			}()
		}
	}()
	e.t.Cleanup(func() { _ = ln.Close() })
	e.layer.ports[s.port] = struct{}{}
	return s
}

// drain reads until the client goes away, counting what it sent.
func (s *rawServer) drain(c net.Conn) {
	buf := make([]byte, 512)
	for {
		n, err := c.Read(buf)
		s.received.Add(int64(n))
		if err != nil {
			return
		}
	}
}

// settle waits for every connection the server has accepted to finish, so the
// counts are final.
func (s *rawServer) settle(t *testing.T) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); s.finished.Load() < s.accepted.Load(); {
		if time.Now().After(deadline) {
			t.Fatal("the test server's connections did not finish")
		}
		time.Sleep(time.Millisecond)
	}
}

func (e *env) prober(tier authz.Tier) *Prober {
	e.t.Helper()
	p, err := e.layer.Prober(Check{WarrantID: "w-1", RunID: "run-1", Tier: tier})
	if err != nil {
		e.t.Fatal(err)
	}
	return p
}

// speaks is a handler that sends text, then waits for the client to leave.
func speaks(text string) func(net.Conn, *rawServer) {
	return func(c net.Conn, s *rawServer) {
		_, _ = c.Write([]byte(text))
		s.drain(c)
	}
}

func silent(c net.Conn, s *rawServer) { s.drain(c) }

// withBanner sets the banner limits.
func withBanner(max int, timeout time.Duration) envOption {
	return withSettings(func(s *settings.Settings) {
		s.TCP.MaxBannerBytes = max
		s.TCP.BannerTimeout = settings.Duration(timeout)
	})
}

var loopbackScope = []string{"127.0.0.1"}

func TestBannerIsReadDecidedAndRecorded(t *testing.T) {
	e := newEnv(t, loopbackScope, authz.TierActiveSafe)
	srv := e.listenRaw(speaks("SSH-2.0-example\r\n"))

	b, err := e.prober(authz.TierActiveSafe).Banner(t.Context(), "127.0.0.1", srv.port)
	if err != nil {
		t.Fatal(err)
	}
	if string(b.Data) != "SSH-2.0-example\r\n" || b.Truncated {
		t.Fatalf("banner = %q truncated=%v", b.Data, b.Truncated)
	}
	if b.Addr != netip.MustParseAddr("127.0.0.1") || int(b.Port) != srv.port {
		t.Fatalf("connected to %v:%d", b.Addr, b.Port)
	}
	srv.settle(t)
	if got := srv.received.Load(); got != 0 {
		t.Fatalf("the probe sent %d bytes: a banner read sends nothing", got)
	}

	recs := e.records()
	if len(recs) != 1 {
		t.Fatalf("records: %+v", recs)
	}
	r := recs[0].Entry
	if r.Action != "tcp-banner" || r.Outcome != authz.OutcomeAllowed || r.Target != "127.0.0.1" ||
		r.WarrantID != "w-1" || r.RunID != "run-1" || r.Tier != "active-safe" ||
		!strings.Contains(r.Detail, itoa(srv.port)) {
		t.Fatalf("record: %+v", r)
	}
}

func TestBannerByNameChecksTheAnswerAndConnectsByNumber(t *testing.T) {
	e := newEnv(t, []string{"app.example.com", "127.0.0.1"}, authz.TierActiveSafe,
		withDNS(map[string]string{"app.example.com": "127.0.0.1"}))
	srv := e.listenRaw(speaks("220 app ready\r\n"))

	b, err := e.prober(authz.TierActiveSafe).Banner(t.Context(), "app.example.com", srv.port)
	if err != nil || string(b.Data) != "220 app ready\r\n" {
		t.Fatalf("%v %v", err, b)
	}
	if calls := e.resolver.Calls(); len(calls) != 1 || calls[0] != "app.example.com" {
		t.Fatalf("lookups = %v, want exactly one", calls)
	}
	// An allowed address check adds no record: one probe, one record.
	if recs := e.records(); len(recs) != 1 || recs[0].Entry.Target != "app.example.com" {
		t.Fatalf("records: %+v", recs)
	}
}

func TestASilentServerGivesAnEmptyBannerNotAnError(t *testing.T) {
	e := newEnv(t, loopbackScope, authz.TierActiveSafe, withBanner(4096, 50*time.Millisecond))
	srv := e.listenRaw(silent)

	start := time.Now()
	b, err := e.prober(authz.TierActiveSafe).Banner(t.Context(), "127.0.0.1", srv.port)
	if err != nil || len(b.Data) != 0 || b.Truncated {
		t.Fatalf("banner = %+v err = %v", b, err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("the read outlived the banner timeout")
	}
}

func TestABannerIsCutAtTheLimit(t *testing.T) {
	long := strings.Repeat("A", 100) // no newline, so only the limit stops the read
	for name, tc := range map[string]struct {
		send      string
		wantLen   int
		truncated bool
	}{
		"more than the limit":  {long, 16, true},
		"exactly the limit":    {long[:16], 16, false},
		"under the limit":      {long[:5], 5, false},
		"a line then a lot":    {"hi\n" + long, 16, true},
		"a line within limits": {"hi\n", 3, false},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, loopbackScope, authz.TierActiveSafe, withBanner(16, 2*time.Second))
			srv := e.listenRaw(func(c net.Conn, s *rawServer) {
				_, _ = c.Write([]byte(tc.send))
				// "Exactly the limit" and "under" end by the server closing; a
				// server that stays open would be waited for until the timeout.
				if tc.truncated || strings.HasSuffix(tc.send, "\n") {
					s.drain(c)
				}
			})
			b, err := e.prober(authz.TierActiveSafe).Banner(t.Context(), "127.0.0.1", srv.port)
			if err != nil {
				t.Fatal(err)
			}
			if len(b.Data) != tc.wantLen || b.Truncated != tc.truncated {
				t.Fatalf("got %d bytes truncated=%v, want %d truncated=%v", len(b.Data), b.Truncated, tc.wantLen, tc.truncated)
			}
			if !bytes.HasPrefix([]byte(tc.send), b.Data) {
				t.Fatalf("the banner %q is not what the server sent", b.Data)
			}
		})
	}
}

func TestABannerReadStopsAtAFullLine(t *testing.T) {
	// The server says its line and then stays quiet. Reading to the end of the
	// timeout would make every port cost seconds.
	e := newEnv(t, loopbackScope, authz.TierActiveSafe, withBanner(4096, 30*time.Second))
	srv := e.listenRaw(speaks("220 ready\r\n"))

	start := time.Now()
	b, err := e.prober(authz.TierActiveSafe).Banner(t.Context(), "127.0.0.1", srv.port)
	if err != nil || string(b.Data) != "220 ready\r\n" {
		t.Fatalf("%v %+v", err, b)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("the read waited for the timeout although a full line had arrived")
	}
}

func TestADribblingServerCannotStretchTheBannerRead(t *testing.T) {
	// A byte at a time with no newline: a timeout per read would never fire.
	e := newEnv(t, loopbackScope, authz.TierActiveSafe, withBanner(4096, 150*time.Millisecond))
	srv := e.listenRaw(func(c net.Conn, _ *rawServer) {
		for range 500 {
			if _, err := c.Write([]byte("x")); err != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	start := time.Now()
	b, err := e.prober(authz.TierActiveSafe).Banner(t.Context(), "127.0.0.1", srv.port)
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("the read took %v: one deadline must cover it all", time.Since(start))
	}
	if len(b.Data) == 0 || len(b.Data) >= 400 {
		t.Fatalf("got %d bytes, want a partial banner", len(b.Data))
	}
}

func TestACancelledProbeStopsAtOnce(t *testing.T) {
	e := newEnv(t, loopbackScope, authz.TierActiveSafe, withBanner(4096, 30*time.Second))
	srv := e.listenRaw(silent)

	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	_, err := e.prober(authz.TierActiveSafe).Banner(ctx, "127.0.0.1", srv.port)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("a cancelled probe kept waiting")
	}
	srv.settle(t) // the connection was closed, so the server's side ends too
}

func TestAProbeWithACancelledContextSendsNothingAndRecordsNothing(t *testing.T) {
	e := newEnv(t, loopbackScope, authz.TierActiveSafe)
	srv := e.listenRaw(silent)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := e.prober(authz.TierActiveSafe).Banner(ctx, "127.0.0.1", srv.port); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if srv.accepted.Load() != 0 || len(e.records()) != 0 {
		t.Fatal("a probe whose context had ended connected or was recorded as allowed")
	}
}

// The kinds of probe are held to the same rules, so each refusal is run through
// every one.

type probeKind struct {
	name string
	run  func(p *Prober, ctx context.Context, host string, port int) error
}

var probeKinds = []probeKind{
	{"banner", func(p *Prober, ctx context.Context, host string, port int) error {
		_, err := p.Banner(ctx, host, port)
		return err
	}},
	{"handshake", func(p *Prober, ctx context.Context, host string, port int) error {
		_, err := p.Handshake(ctx, host, port, HandshakeOptions{})
		return err
	}},
	// An offer is a handshake of a fixed kind. It is held to every rule of the
	// raw doors, and its refusals are the same.
	{"offer", func(p *Prober, ctx context.Context, host string, port int) error {
		_, err := p.Offer(ctx, host, port, settings.TLSOffer12)
		return err
	}},
	// A front page is asked for over the HTTP client, behind its own binding, and
	// has to be refused in every case the raw doors are.
	{"page", func(p *Prober, ctx context.Context, host string, port int) error {
		_, err := p.Page(ctx, host, port, false)
		return err
	}},
	{"page over TLS", func(p *Prober, ctx context.Context, host string, port int) error {
		_, err := p.Page(ctx, host, port, true)
		return err
	}},
}

func eachKind(t *testing.T, f func(t *testing.T, k probeKind)) {
	t.Helper()
	for _, k := range probeKinds {
		t.Run(k.name, func(t *testing.T) { f(t, k) })
	}
}

func TestAHostOutsideTheWarrantIsNotContactedOrLookedUp(t *testing.T) {
	eachKind(t, func(t *testing.T, k probeKind) {
		e := newEnv(t, []string{"app.example.com", "127.0.0.1"}, authz.TierActiveSafe,
			withDNS(map[string]string{"other.example.net": "127.0.0.1"}))
		srv := e.listenRaw(silent)

		err := k.run(e.prober(authz.TierActiveSafe), t.Context(), "other.example.net", srv.port)
		wantRefused(t, err, authz.ErrOutOfScope)
		if srv.accepted.Load() != 0 {
			t.Fatal("a host no warrant covers was contacted")
		}
		if calls := e.resolver.Calls(); len(calls) != 0 {
			t.Fatalf("the name was looked up (%v) before it was decided", calls)
		}
		recs := e.records()
		if len(recs) != 1 || recs[0].Entry.Outcome != authz.OutcomeRefused || recs[0].Entry.Target != "other.example.net" ||
			recs[0].Entry.WarrantID != "w-1" || !strings.Contains(recs[0].Entry.Reason, "outside") {
			t.Fatalf("records: %+v", recs)
		}
	})
}

func TestAnAddressOutsideTheWarrantIsNotContacted(t *testing.T) {
	eachKind(t, func(t *testing.T, k probeKind) {
		e := newEnv(t, []string{"10.9.0.0/30"}, authz.TierActiveSafe)
		srv := e.listenRaw(silent)
		wantRefused(t, k.run(e.prober(authz.TierActiveSafe), t.Context(), "127.0.0.1", srv.port), authz.ErrOutOfScope)
		if srv.accepted.Load() != 0 {
			t.Fatal("an address no warrant covers was contacted")
		}
	})
}

func TestAWarrantThatIsNotActiveBlocksEveryProbe(t *testing.T) {
	for name, tc := range map[string]struct {
		now    time.Time
		revoke bool
	}{
		"not started yet": {now: windowStart.Add(-time.Minute)},
		"expired":         {now: windowEnd.Add(time.Minute)},
		"revoked":         {now: testNow, revoke: true},
	} {
		t.Run(name, func(t *testing.T) {
			eachKind(t, func(t *testing.T, k probeKind) {
				e := newEnv(t, loopbackScope, authz.TierActiveSafe, withNow(tc.now))
				srv := e.listenRaw(silent)
				if tc.revoke {
					if err := e.store.Revoke("w-1", windowStart); err != nil {
						t.Fatal(err)
					}
				}
				wantRefused(t, k.run(e.prober(authz.TierActiveSafe), t.Context(), "127.0.0.1", srv.port), authz.ErrNotActive)
				if srv.accepted.Load() != 0 {
					t.Fatal("a probe went out under a warrant that is not active")
				}
			})
		})
	}
}

func TestTheTierGateIsHonouredByProbes(t *testing.T) {
	approval := &authz.Approval{RunID: "run-1", ApprovedBy: "op", At: windowStart.Add(2 * time.Minute)}
	for name, tc := range map[string]struct {
		warrant, check authz.Tier
		approval       *authz.Approval
		want           error
	}{
		"active-safe under a passive warrant":  {authz.TierPassive, authz.TierActiveSafe, nil, authz.ErrTierTooHigh},
		"intrusive under an active-safe one":   {authz.TierActiveSafe, authz.TierIntrusive, approval, authz.ErrTierTooHigh},
		"intrusive without the run's approval": {authz.TierIntrusive, authz.TierIntrusive, nil, authz.ErrNeedsApproval},
		"intrusive with approval":              {authz.TierIntrusive, authz.TierIntrusive, approval, nil},
		"active-safe under an intrusive one":   {authz.TierIntrusive, authz.TierActiveSafe, nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			eachKind(t, func(t *testing.T, k probeKind) {
				e := newEnv(t, loopbackScope, tc.warrant)
				srv := e.listenRaw(speaks("this is not TLS\n")) // answers at once, so a permitted probe ends at once
				p, err := e.layer.Prober(Check{WarrantID: "w-1", RunID: "run-1", Tier: tc.check, Approval: tc.approval})
				if err != nil {
					t.Fatal(err)
				}
				err = k.run(p, t.Context(), "127.0.0.1", srv.port)
				if tc.want == nil {
					// Reaching the server is the point; a handshake with a
					// server that is not TLS ends in an error of its own.
					if errors.Is(err, ErrRefused) || srv.accepted.Load() != 1 {
						t.Fatalf("a permitted probe did not go out: %v accepted=%d", err, srv.accepted.Load())
					}
					return
				}
				wantRefused(t, err, tc.want)
				if srv.accepted.Load() != 0 {
					t.Fatal("a probe above the warrant's tier went out")
				}
			})
		})
	}
}

func TestAProbeNeedsAWarrantThatExists(t *testing.T) {
	eachKind(t, func(t *testing.T, k probeKind) {
		e := newEnv(t, loopbackScope, authz.TierActiveSafe)
		srv := e.listenRaw(silent)
		p, err := e.layer.Prober(Check{WarrantID: "w-none", RunID: "run-1", Tier: authz.TierActiveSafe})
		if err != nil {
			t.Fatal(err)
		}
		wantRefused(t, k.run(p, t.Context(), "127.0.0.1", srv.port), authz.ErrWarrantNotFound)
		if srv.accepted.Load() != 0 {
			t.Fatal("a probe went out under a warrant that does not exist")
		}
	})
}

func TestAProbeIsNotSentIfItCannotBeRecorded(t *testing.T) {
	eachKind(t, func(t *testing.T, k probeKind) {
		e := newEnv(t, loopbackScope, authz.TierActiveSafe, withSink(&failingSink{after: 0}))
		srv := e.listenRaw(silent)
		err := k.run(e.prober(authz.TierActiveSafe), t.Context(), "127.0.0.1", srv.port)
		wantRefused(t, err)
		if !strings.Contains(err.Error(), "could not be recorded") {
			t.Fatalf("err = %v", err)
		}
		if srv.accepted.Load() != 0 {
			t.Fatal("a probe that could not be recorded was sent")
		}
	})
}

func TestAHostnameResolvingToAnUnpermittedAddressIsNotProbed(t *testing.T) {
	answers := map[string]string{
		"loopback":             "127.0.0.1",
		"IPv6 loopback":        "::1",
		"IPv4-mapped loopback": "::ffff:127.0.0.1",
		"10/8":                 "10.1.2.3",
		"cloud metadata":       "169.254.169.254",
		"shared space":         "100.64.0.1",
		"public then loopback": "192.0.2.10 127.0.0.1",
		"loopback then public": "127.0.0.1 192.0.2.10",

		// Special-purpose space, and addresses that lead into it.
		"benchmarking":              "198.18.0.1",
		"class E":                   "240.0.0.1",
		"IPv4-compatible loopback":  "::7f00:1",
		"Teredo":                    "2001:0:c000:20a::1",
		"NAT64 loopback":            "64:ff9b::7f00:1",
		"NAT64 cloud metadata":      "64:ff9b::a9fe:a9fe",
		"6to4 loopback":             "2002:7f00:1::1",
		"public then NAT64 private": "192.0.2.10 64:ff9b::a00:1",
	}
	for name, answer := range answers {
		t.Run(name, func(t *testing.T) {
			eachKind(t, func(t *testing.T, k probeKind) {
				// The scope names the host and no address.
				e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe,
					withDNS(map[string]string{"app.example.com": answer}))
				srv := e.listenRaw(silent)

				err := k.run(e.prober(authz.TierActiveSafe), t.Context(), "app.example.com", srv.port)
				wantRefused(t, err, authz.ErrAddressNotPermitted)
				if srv.accepted.Load() != 0 {
					t.Fatal("a name that resolved out of scope was contacted")
				}
				recs := e.records()
				if len(recs) != 2 || recs[0].Entry.Outcome != authz.OutcomeAllowed ||
					recs[1].Entry.Action != authz.ActionDNSRecheck || recs[1].Entry.Outcome != authz.OutcomeRefused ||
					recs[1].Entry.WarrantID != "w-1" || recs[1].Entry.Target != "app.example.com" {
					t.Fatalf("records: %+v", recs)
				}
			})
		})
	}
}

func TestRebindingBetweenProbesIsCaught(t *testing.T) {
	e := newEnv(t, []string{"app.example.com", "127.0.0.1"}, authz.TierActiveSafe)
	e.resolver.fn = func(_ string, n int) ([]netip.Addr, error) {
		if n == 1 {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
	}
	srv := e.listenRaw(speaks("hi\n"))
	p := e.prober(authz.TierActiveSafe)
	if _, err := p.Banner(t.Context(), "app.example.com", srv.port); err != nil {
		t.Fatal(err)
	}
	_, err := p.Banner(t.Context(), "app.example.com", srv.port)
	wantRefused(t, err, authz.ErrAddressNotPermitted)
	if n := srv.accepted.Load(); n != 1 {
		t.Fatalf("accepted = %d: the rebound answer was contacted", n)
	}
	if n := len(e.resolver.Calls()); n != 2 {
		t.Fatalf("lookups = %d, want a fresh one per probe", n)
	}
}

func TestOnlyListedPortsAreProbed(t *testing.T) {
	eachKind(t, func(t *testing.T, k probeKind) {
		e := newEnv(t, loopbackScope, authz.TierActiveSafe)
		srv := e.listenRaw(silent)
		// Allowed by the helper above; take it away again.
		delete(e.layer.ports, srv.port)

		err := k.run(e.prober(authz.TierActiveSafe), t.Context(), "127.0.0.1", srv.port)
		if !errors.Is(err, ErrInvalidRequest) || errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "checks.ports") {
			t.Fatalf("err = %v, want an invalid-request error naming the settings", err)
		}
		if srv.accepted.Load() != 0 || len(e.records()) != 0 {
			t.Fatal("an unlisted port was connected to, or a probe that was never attempted was recorded")
		}
		for _, port := range []int{0, -1, 65536, 99999} {
			if err := k.run(e.prober(authz.TierActiveSafe), t.Context(), "127.0.0.1", port); !errors.Is(err, ErrInvalidRequest) {
				t.Errorf("port %d: got %v", port, err)
			}
		}
	})
}

func TestTheProbePortsAreTheSettingsPortLists(t *testing.T) {
	s := settings.Default()
	s.Checks.Ports = []int{22, 443}
	s.Checks.ExposedPorts = []int{3306, 443}
	s.Enum.LivenessPorts = []int{443} // 80 is no longer one of the ports
	s.Enum.ServicePorts = []int{22, 443}
	s.Enum.HTTPSPorts, s.Enum.HTTPPorts = []int{443}, nil
	e := newEnv(t, loopbackScope, authz.TierActiveSafe)
	l, err := New(Config{Engine: e.engine, Settings: s})
	if err != nil {
		t.Fatal(err)
	}
	if len(l.ports) != 3 {
		t.Fatalf("ports = %v, want 22, 443 and 3306", l.ports)
	}
	for _, p := range []int{22, 443, 3306} {
		if err := l.checkProbeTarget("127.0.0.1", p); err != nil {
			t.Errorf("port %d: %v", p, err)
		}
	}
	for _, p := range []int{21, 80, 8443, 23} {
		if err := l.checkProbeTarget("127.0.0.1", p); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("port %d: got %v, want a refusal", p, err)
		}
	}
	// With no lists at all there is nothing a probe may connect to.
	s.Checks.Ports, s.Checks.ExposedPorts = nil, nil
	s.Enum.LivenessPorts = nil // and with it, nothing to check for liveness either
	s.Enum.ServicePorts = nil  // or for its services
	s.Enum.HTTPSPorts = nil    // or for its web pages
	l, err = New(Config{Engine: e.engine, Settings: s})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.checkProbeTarget("127.0.0.1", 443); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("an empty list allowed port 443: %v", err)
	}
}

// notPlainHosts are written in ways a probe or a lookup never accepts as a host.
var notPlainHosts = []string{
	"", " ", " 127.0.0.1", "127.0.0.1 ", "127.0.0.1:80", "http://127.0.0.1", "127.0.0.1/8",
	"[::1]", "[2001:db8::1]", "fe80::1%eth0", "user@app.example.com", "app.example.com/path",
	"app.example.com:443", "app example.com", "app..example.com", ".example.com", "-a.example.com",
	"a-.example.com", "app.exa\x00mple.com", "app.example.com\r\nX: y", "bücher.example.com", "*.example.com",
	strings.Repeat("a", 64) + ".example.com", strings.Repeat("a.", 130) + "com",
	// Forms of an address that are not written the way Go reads one. Systems
	// disagree on what these mean, so none may reach a resolver as a name.
	"127.1", "0x7f.1", "0x7f000001", "2130706433", "017700000001", "1.2.3", "1.2.3.4.5", "app.example.123",
}

func TestProbesRefuseHostsThatAreNotPlainNamesOrAddresses(t *testing.T) {
	for _, host := range notPlainHosts {
		eachKind(t, func(t *testing.T, k probeKind) {
			e := newEnv(t, []string{"127.0.0.1", "*.example.com", "app.example.com"}, authz.TierActiveSafe,
				withDNS(map[string]string{"127.1": "127.0.0.1", "0x7f.1": "127.0.0.1"}))
			srv := e.listenRaw(silent)
			err := k.run(e.prober(authz.TierActiveSafe), t.Context(), host, srv.port)
			if !errors.Is(err, ErrInvalidRequest) {
				t.Errorf("host %q: got %v, want an invalid-request error", host, err)
			}
			if srv.accepted.Load() != 0 || len(e.resolver.Calls()) != 0 || len(e.records()) != 0 {
				t.Errorf("host %q: reached the network, a resolver or the audit log", host)
			}
		})
	}
}

func TestRefusedHostsAreExplainedInPlainWords(t *testing.T) {
	for host, want := range map[string]string{
		"":             "no host was given",
		"fe80::1%eth0": "zone",
		"127.1":        "usual form",
		"a b":          "no ports, paths or spaces",
	} {
		err := checkProbeHost(host)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want it to mention %q", host, err, want)
		}
	}
}

func TestProbesAcceptThePlainFormsOfAHost(t *testing.T) {
	for _, host := range []string{
		"127.0.0.1", "192.0.2.1", "2001:db8::1", "::ffff:192.0.2.1", "app.example.com", "App.Example.COM",
		"app.example.com.", "a_b.example.com", "xn--bcher-kva.example.com", "localhost", "a-1.b-2.example.com",
		strings.Repeat("a", 63) + ".example.com",
	} {
		if err := checkProbeHost(host); err != nil {
			t.Errorf("%q: %v", host, err)
		}
	}
}

func TestAPassiveCheckGetsNoProber(t *testing.T) {
	e := newEnv(t, loopbackScope, authz.TierActiveSafe)
	for name, c := range map[string]Check{
		"passive":      {WarrantID: "w-1", RunID: "run-1", Tier: authz.TierPassive},
		"no warrant":   {RunID: "run-1", Tier: authz.TierActiveSafe},
		"no run":       {WarrantID: "w-1", Tier: authz.TierActiveSafe},
		"invalid tier": {WarrantID: "w-1", RunID: "run-1", Tier: authz.Tier(99)},
	} {
		if p, err := e.layer.Prober(c); err == nil || p != nil {
			t.Errorf("%s: got a prober", name)
		}
	}
}

func TestAProbersApprovalCannotBeChangedAfterwards(t *testing.T) {
	e := newEnv(t, loopbackScope, authz.TierIntrusive)
	srv := e.listenRaw(speaks("hi\n"))
	approval := &authz.Approval{RunID: "run-1", ApprovedBy: "op", At: windowStart.Add(time.Minute)}
	p, err := e.layer.Prober(Check{WarrantID: "w-1", RunID: "run-1", Tier: authz.TierIntrusive, Approval: approval})
	if err != nil {
		t.Fatal(err)
	}
	approval.RunID = "run-9" // the caller changes its copy
	if _, err := p.Banner(t.Context(), "127.0.0.1", srv.port); err != nil {
		t.Fatalf("the prober's own approval was changed from outside: %v", err)
	}
}

// Rate limits.

func TestProbesArePacedPerHost(t *testing.T) {
	e := newEnv(t, loopbackScope, authz.TierActiveSafe,
		withSettings(func(s *settings.Settings) { s.RateLimit = addrRates(100, 1, 100, 1) }))
	srv := e.listenRaw(speaks("hi\n"))
	p := e.prober(authz.TierActiveSafe)
	for range 3 {
		if _, err := p.Banner(t.Context(), "127.0.0.1", srv.port); err != nil {
			t.Fatal(err)
		}
	}
	if got := longSleeps(e.clock); len(got) != 2 || !nearSecond(got[0]) || !nearSecond(got[1]) {
		t.Fatalf("slept %v, want two 1s waits from the host limit", got)
	}
}

func TestEveryProbeTakesASlotUnderTheAddressLimit(t *testing.T) {
	// Three names for one machine, each far under its own limit.
	e := newEnv(t, []string{"a.example.com", "b.example.com", "c.example.com", "127.0.0.1"}, authz.TierActiveSafe,
		withSettings(func(s *settings.Settings) { s.RateLimit = addrRates(100, 100, 1, 1) }),
		withDNS(map[string]string{"a.example.com": "127.0.0.1", "b.example.com": "127.0.0.1", "c.example.com": "127.0.0.1"}))
	srv := e.listenRaw(speaks("hi\n"))
	p := e.prober(authz.TierActiveSafe)
	for _, h := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		if _, err := p.Banner(t.Context(), h, srv.port); err != nil {
			t.Fatal(err)
		}
	}
	if got := longSleeps(e.clock); len(got) != 2 || !nearSecond(got[0]) || !nearSecond(got[1]) {
		t.Fatalf("slept %v, want two 1s waits from the address limit", got)
	}
}

func TestAHeldBackProbeSendsNothingAndIsNotRecorded(t *testing.T) {
	e := newEnv(t, loopbackScope, authz.TierActiveSafe,
		withSettings(func(s *settings.Settings) { s.RateLimit = addrRates(100, 0.01, 100, 1) }))
	srv := e.listenRaw(speaks("hi\n"))
	p := e.prober(authz.TierActiveSafe)
	if _, err := p.Banner(t.Context(), "127.0.0.1", srv.port); err != nil {
		t.Fatal(err)
	}
	before := len(e.records())

	// One probe per 100 seconds, and the whole-probe timeout is 15.
	_, err := p.Banner(t.Context(), "127.0.0.1", srv.port)
	if !errors.Is(err, ErrRateLimited) || errors.Is(err, ErrRefused) {
		t.Fatalf("err = %v, want ErrRateLimited and no refusal", err)
	}
	if srv.accepted.Load() != 1 || len(e.records()) != before {
		t.Fatal("a held-back probe connected or was recorded as allowed")
	}
}

func TestTheDecisionForAProbeIsMadeAfterTheWait(t *testing.T) {
	// A warrant that ends while a probe queues for its slot must stop it.
	e := newEnv(t, loopbackScope, authz.TierActiveSafe,
		withSettings(func(s *settings.Settings) { s.RateLimit = addrRates(100, 1, 100, 1) }))
	var mu sync.Mutex
	now := testNow
	e.layer.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	e.clock.onSleep = func() {
		mu.Lock()
		now = windowEnd.Add(time.Minute)
		mu.Unlock()
	}
	srv := e.listenRaw(speaks("hi\n"))
	p := e.prober(authz.TierActiveSafe)
	if _, err := p.Banner(t.Context(), "127.0.0.1", srv.port); err != nil {
		t.Fatal(err)
	}
	_, err := p.Banner(t.Context(), "127.0.0.1", srv.port) // waits, and the window closes meanwhile
	wantRefused(t, err, authz.ErrNotActive)
	if srv.accepted.Load() != 1 {
		t.Fatal("a probe decided before its wait went out after the window closed")
	}
}

func TestTheWarrantIsCheckedAgainAfterTheAddressWaitForAProbe(t *testing.T) {
	// The probe is decided, and its address checked, before it queues on the
	// address. A warrant revoked meanwhile still stops it at the socket.
	e := newEnv(t, []string{"a.example.com", "b.example.com", "127.0.0.1"}, authz.TierActiveSafe,
		withSettings(func(s *settings.Settings) { s.RateLimit = addrRates(100, 100, 1, 1) }),
		withDNS(map[string]string{"a.example.com": "127.0.0.1", "b.example.com": "127.0.0.1"}))
	var mu sync.Mutex
	now := testNow
	e.layer.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	e.clock.onSleep = func() {
		if len(longSleeps(e.clock)) == 0 {
			return // the global ceiling's own wait, not the address's
		}
		mu.Lock()
		now = windowEnd.Add(time.Minute)
		mu.Unlock()
	}
	srv := e.listenRaw(speaks("hi\n"))
	p := e.prober(authz.TierActiveSafe)
	if _, err := p.Banner(t.Context(), "a.example.com", srv.port); err != nil {
		t.Fatal(err)
	}
	_, err := p.Banner(t.Context(), "b.example.com", srv.port)
	wantRefused(t, err, authz.ErrNotActive)
	if srv.accepted.Load() != 1 {
		t.Fatal("a probe that queued past the end of the warrant went out")
	}
	recs := e.records()
	if last := recs[len(recs)-1].Entry; last.Action != authz.ActionDNSRecheck || last.Outcome != authz.OutcomeRefused {
		t.Fatalf("last record %+v, want the refused address check", last)
	}
}

func TestProbesAreSafeForConcurrentUse(t *testing.T) {
	e := newEnv(t, loopbackScope, authz.TierActiveSafe,
		withSettings(func(s *settings.Settings) { s.RateLimit = addrRates(1000, 1000, 1000, 100) }))
	srv := e.listenRaw(speaks("hi\n"))
	p := e.prober(authz.TierActiveSafe)

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, err := p.Banner(t.Context(), "127.0.0.1", srv.port)
			if err == nil && string(b.Data) != "hi\n" {
				err = errors.New("wrong banner")
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := len(e.records()); n != 16 {
		t.Fatalf("%d records for 16 probes", n)
	}
}

// Handshakes.

// tlsServer is a TLS server on loopback. It records the server names clients
// ask for and counts every byte of application data they send.
type tlsServer struct {
	*rawServer
	cert *x509.Certificate
	mu   sync.Mutex
	sni  []string
}

func (s *tlsServer) names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.sni...)
}

// listenTLS starts a TLS server using the shared test certificate, which covers
// example.com, *.example.com and 127.0.0.1. edit may change the server's
// configuration. The certificate is trusted by the layer only if trust is set.
func (e *env) listenTLS(trust bool, edit func(*tls.Config)) *tlsServer {
	e.t.Helper()
	// httptest's certificate is the one every test server here shares.
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	cert, leaf := ts.TLS.Certificates[0], ts.Certificate()
	ts.Close()
	if trust {
		e.roots.AddCert(leaf)
	}
	s := &tlsServer{cert: leaf}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			s.mu.Lock()
			s.sni = append(s.sni, h.ServerName)
			s.mu.Unlock()
			return nil, nil
		},
	}
	if edit != nil {
		edit(cfg)
	}
	s.rawServer = e.listenRaw(func(c net.Conn, rs *rawServer) {
		tc := tls.Server(c, cfg)
		if err := tc.HandshakeContext(e.t.Context()); err != nil {
			return
		}
		rs.drain(tc)
	})
	return s
}

func TestAHandshakeNamesWhatWasNegotiatedFromTheNumbers(t *testing.T) {
	h := &Handshake{Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_128_GCM_SHA256}
	if h.VersionName() != "TLS 1.3" || h.CipherSuiteName() != "TLS_AES_128_GCM_SHA256" {
		t.Errorf("names = %q, %q", h.VersionName(), h.CipherSuiteName())
	}
	h = &Handshake{Version: tls.VersionTLS12, CipherSuite: tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}
	if h.VersionName() != "TLS 1.2" || h.CipherSuiteName() != "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" {
		t.Errorf("names = %q, %q", h.VersionName(), h.CipherSuiteName())
	}
	// A number nobody assigned is written as a number, never as text from elsewhere.
	h = &Handshake{Version: 0x1234, CipherSuite: 0xBEEF}
	if h.VersionName() != "0x1234" || h.CipherSuiteName() != "0xBEEF" {
		t.Errorf("unknown values = %q, %q", h.VersionName(), h.CipherSuiteName())
	}
}

func TestHandshakeReadsTheCertificateAndWhatWasNegotiated(t *testing.T) {
	e := newEnv(t, loopbackScope, authz.TierActiveSafe)
	srv := e.listenTLS(true, nil)

	h, err := e.prober(authz.TierActiveSafe).Handshake(t.Context(), "127.0.0.1", srv.port, HandshakeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if h.Version != tls.VersionTLS13 || h.CipherSuite == 0 {
		t.Fatalf("version %#x cipher %#x", h.Version, h.CipherSuite)
	}
	if len(h.PeerCertificates) == 0 || !h.PeerCertificates[0].Equal(srv.cert) {
		t.Fatal("the server's certificate was not returned")
	}
	if h.VerifyError != nil {
		t.Fatalf("a trusted certificate for the address did not verify: %v", h.VerifyError)
	}
	if h.Addr != netip.MustParseAddr("127.0.0.1") || int(h.Port) != srv.port {
		t.Fatalf("connected to %v:%d", h.Addr, h.Port)
	}
	srv.settle(t)
	if got := srv.received.Load(); got != 0 {
		t.Fatalf("%d bytes of application data were sent: a handshake sends none", got)
	}
	if names := srv.names(); len(names) != 1 || names[0] != "" {
		t.Fatalf("server names sent = %q, want none for an address", names)
	}

	recs := e.records()
	if len(recs) != 1 {
		t.Fatalf("records: %+v", recs)
	}
	r := recs[0].Entry
	if r.Action != "tls-handshake" || r.Outcome != authz.OutcomeAllowed || r.Target != "127.0.0.1" ||
		r.Tier != "active-safe" || !strings.Contains(r.Detail, itoa(srv.port)) || !strings.Contains(r.Detail, "TLS 1.2 to TLS 1.3") {
		t.Fatalf("record: %+v", r)
	}
}

func TestHandshakeByNameSendsTheNameAndJudgesTheCertificateAgainstIt(t *testing.T) {
	e := newEnv(t, []string{"app.example.com", "127.0.0.1"}, authz.TierActiveSafe,
		withDNS(map[string]string{"app.example.com": "127.0.0.1"}))
	srv := e.listenTLS(true, nil)
	p := e.prober(authz.TierActiveSafe)

	h, err := p.Handshake(t.Context(), "app.example.com", srv.port, HandshakeOptions{})
	if err != nil || h.VerifyError != nil || h.ServerName != "app.example.com" {
		t.Fatalf("%v %+v", err, h)
	}
	// A different name: the connection is to the same in-scope host, the name
	// is only what is said to it and what the certificate is judged against.
	h, err = p.Handshake(t.Context(), "app.example.com", srv.port, HandshakeOptions{ServerName: "other.example.net"})
	if err != nil {
		t.Fatal(err)
	}
	var herr x509.HostnameError
	if !errors.As(h.VerifyError, &herr) || h.ServerName != "other.example.net" {
		t.Fatalf("VerifyError = %v, server name %q", h.VerifyError, h.ServerName)
	}
	if got := srv.names(); len(got) != 2 || got[0] != "app.example.com" || got[1] != "other.example.net" {
		t.Fatalf("server names sent = %q", got)
	}
}

func TestAnUntrustedCertificateIsStillReadAndTheReasonIsReported(t *testing.T) {
	e := newEnv(t, loopbackScope, authz.TierActiveSafe)
	srv := e.listenTLS(false, nil) // the layer's roots do not include it

	h, err := e.prober(authz.TierActiveSafe).Handshake(t.Context(), "127.0.0.1", srv.port, HandshakeOptions{})
	if err != nil {
		t.Fatalf("a certificate that is not trusted stopped the handshake: %v", err)
	}
	var unknown x509.UnknownAuthorityError
	if !errors.As(h.VerifyError, &unknown) {
		t.Fatalf("VerifyError = %v, want an unknown authority", h.VerifyError)
	}
	if len(h.PeerCertificates) == 0 || !h.PeerCertificates[0].Equal(srv.cert) {
		t.Fatal("the certificate was not returned")
	}
}

func TestHandshakeVersionsCanBeNarrowed(t *testing.T) {
	type vers = struct{ min, max uint16 }
	for name, tc := range map[string]struct {
		server  vers
		offer   vers
		want    uint16 // 0: the handshake must fail
		wantErr string
	}{
		"default offer, 1.3 server":     {vers{}, vers{}, tls.VersionTLS13, ""},
		"default offer, 1.2-only":       {vers{0, tls.VersionTLS12}, vers{}, tls.VersionTLS12, ""},
		"only 1.3 against a 1.2 server": {vers{0, tls.VersionTLS12}, vers{tls.VersionTLS13, tls.VersionTLS13}, 0, "TLS handshake"},
		"a maximum of 1.2 alone":        {vers{}, vers{0, tls.VersionTLS12}, tls.VersionTLS12, ""},
		"1.0 against a 1.0 server":      {vers{tls.VersionTLS10, tls.VersionTLS10}, vers{tls.VersionTLS10, tls.VersionTLS10}, tls.VersionTLS10, ""},
		"a maximum of 1.0 alone":        {vers{tls.VersionTLS10, tls.VersionTLS10}, vers{0, tls.VersionTLS10}, tls.VersionTLS10, ""},
		"default offer, 1.0 server":     {vers{tls.VersionTLS10, tls.VersionTLS10}, vers{}, 0, "TLS handshake"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, loopbackScope, authz.TierActiveSafe)
			srv := e.listenTLS(true, func(c *tls.Config) { c.MinVersion, c.MaxVersion = tc.server.min, tc.server.max })
			h, err := e.prober(authz.TierActiveSafe).Handshake(t.Context(), "127.0.0.1", srv.port,
				HandshakeOptions{MinVersion: tc.offer.min, MaxVersion: tc.offer.max})
			if tc.want == 0 {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) || errors.Is(err, ErrRefused) {
					t.Fatalf("err = %v, want a failed handshake", err)
				}
				return
			}
			if err != nil || h.Version != tc.want {
				t.Fatalf("version %v err %v, want %#x", h, err, tc.want)
			}
		})
	}
}

func TestHandshakeOptionsAreRefusedBeforeAnythingIsAttempted(t *testing.T) {
	long := strings.Repeat("a", 254)
	for name, o := range map[string]HandshakeOptions{
		"SSL 3.0":                {MinVersion: 0x0300},
		"a version from nowhere": {MaxVersion: 0x0305},
		"1.3 up to 1.2":          {MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS12},
		"a name with a space":    {ServerName: "a b.example.com"},
		"an IP as a name":        {ServerName: "192.0.2.1"},
		"an IPv6 as a name":      {ServerName: "2001:db8::1"},
		"a name with a port":     {ServerName: "app.example.com:443"},
		"a name too long":        {ServerName: long},
		"a name with CRLF":       {ServerName: "a.example.com\r\n"},
		"an odd number form":     {ServerName: "0x7f.1"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, loopbackScope, authz.TierActiveSafe)
			srv := e.listenTLS(true, nil)
			_, err := e.prober(authz.TierActiveSafe).Handshake(t.Context(), "127.0.0.1", srv.port, o)
			if !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("err = %v", err)
			}
			if strings.Contains(name, "as a name") && !strings.Contains(err.Error(), "not an IP address") {
				t.Fatalf("err = %v, want it to say an address is not a name", err)
			}
			if srv.accepted.Load() != 0 || len(e.records()) != 0 {
				t.Fatal("a handshake that cannot be made reached the network or the audit log")
			}
		})
	}
}

func TestAServerThatIsNotTLSEndsTheHandshakeWithAnError(t *testing.T) {
	e := newEnv(t, loopbackScope, authz.TierActiveSafe)
	srv := e.listenRaw(func(c net.Conn, s *rawServer) {
		_, _ = c.Write([]byte("SSH-2.0-example\r\n"))
		s.drain(c)
	})
	_, err := e.prober(authz.TierActiveSafe).Handshake(t.Context(), "127.0.0.1", srv.port, HandshakeOptions{})
	if err == nil || !strings.Contains(err.Error(), "did not complete a TLS handshake") || errors.Is(err, ErrRefused) {
		t.Fatalf("err = %v", err)
	}
	srv.settle(t) // the probe closed the connection, so the server's side ended
	// It was authorised and recorded: the connection was made.
	if recs := e.records(); len(recs) != 1 || recs[0].Entry.Outcome != authz.OutcomeAllowed {
		t.Fatalf("records: %+v", recs)
	}
}

func TestAServerThatNeverSpeaksCannotHoldAHandshakeOpen(t *testing.T) {
	e := newEnv(t, loopbackScope, authz.TierActiveSafe,
		withSettings(func(s *settings.Settings) { s.Timeouts.TLSHandshake = settings.Duration(100 * time.Millisecond) }))
	srv := e.listenRaw(silent)

	start := time.Now()
	_, err := e.prober(authz.TierActiveSafe).Handshake(t.Context(), "127.0.0.1", srv.port, HandshakeOptions{})
	if err == nil {
		t.Fatal("a handshake with a mute server succeeded")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("the handshake outlived its timeout")
	}
	srv.settle(t)
}

func TestACancelledHandshakeReportsTheCancellation(t *testing.T) {
	e := newEnv(t, loopbackScope, authz.TierActiveSafe)
	srv := e.listenRaw(silent)
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	_, err := e.prober(authz.TierActiveSafe).Handshake(ctx, "127.0.0.1", srv.port, HandshakeOptions{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if strings.Contains(err.Error(), "did not complete") {
		t.Fatalf("err = %v: a caller that gave up did not meet a server that failed", err)
	}
}

func TestTheOptionsOnlyChangeWhatIsOfferedNotWhereItGoes(t *testing.T) {
	// Another server name, and another version range, never change which
	// host is contacted: the warrant is judged on the host argument alone.
	e := newEnv(t, []string{"app.example.com", "127.0.0.1"}, authz.TierActiveSafe,
		withDNS(map[string]string{"app.example.com": "127.0.0.1", "other.example.net": "127.0.0.1"}))
	srv := e.listenTLS(true, nil)
	_, err := e.prober(authz.TierActiveSafe).Handshake(t.Context(), "other.example.net", srv.port,
		HandshakeOptions{ServerName: "app.example.com"})
	wantRefused(t, err, authz.ErrOutOfScope)
	if srv.accepted.Load() != 0 {
		t.Fatal("naming an in-scope server name made an out-of-scope host reachable")
	}
}

func TestAProberSaysWhatItWasBoundTo(t *testing.T) {
	e := newEnv(t, []string{"www.example.com"}, authz.TierIntrusive)
	approval := &authz.Approval{RunID: "run-9", ApprovedBy: "op", At: testNow}
	p, err := e.layer.Prober(Check{WarrantID: "w-1", RunID: "run-9", Tier: authz.TierIntrusive, Approval: approval})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := p.Binding(), (Binding{WarrantID: "w-1", RunID: "run-9", Tier: authz.TierIntrusive}); got != want {
		t.Errorf("binding = %+v, want %+v", got, want)
	}

	// What the caller keeps a hold of cannot change it, and the approval is not
	// part of what a prober reports.
	approval.RunID = "run-other"
	if got := p.Binding(); got.RunID != "run-9" {
		t.Errorf("binding changed to %+v", got)
	}
	var fields []string
	typ := reflect.TypeFor[Binding]()
	for i := range typ.NumField() {
		fields = append(fields, typ.Field(i).Name)
	}
	if got := strings.Join(fields, ","); got != "WarrantID,RunID,Tier" {
		t.Errorf("a binding holds %s, want the warrant, the run and the tier and nothing that grants anything", got)
	}
}

func TestEveryDoorWritesItsRecordUnderTheExportedAction(t *testing.T) {
	// A refused call is recorded under its door's action like an allowed one, so
	// asking for a host the warrant does not cover is enough to see the label.
	e := newEnv(t, []string{"www.example.com"}, authz.TierActiveSafe)
	p := e.prober(authz.TierActiveSafe)
	ctx := t.Context()
	const other = "www.example.org"
	_, resolveErr := p.Resolve(ctx, other)
	_, bannerErr := p.Banner(ctx, other, 443)
	_, shakeErr := p.Handshake(ctx, other, 443, HandshakeOptions{})
	_, pageErr := p.Page(ctx, other, 443, true)
	for name, err := range map[string]error{"resolve": resolveErr, "banner": bannerErr, "handshake": shakeErr, "page": pageErr} {
		if !errors.Is(err, ErrRefused) {
			t.Fatalf("%s: err = %v, want a refusal", name, err)
		}
	}

	var got []string
	for _, r := range e.records() {
		got = append(got, r.Entry.Action+"/"+r.Entry.Outcome)
	}
	want := []string{ActionResolve + "/refused", ActionBanner + "/refused", ActionHandshake + "/refused", ActionGet + "/refused"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("records = %v, want %v", got, want)
	}
	// The labels are the ones the documentation and the acceptance tests use.
	if strings.Join(want, ",") != "dns-resolve/refused,tcp-banner/refused,tls-handshake/refused,http-get/refused" {
		t.Errorf("the exported actions changed: %v", want)
	}
}
