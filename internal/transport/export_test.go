package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
)

// SourceFixture lets a test in another package (which cannot be compiled into
// this one without an import cycle) drive a real layer, engine and audit log
// against a local stand-in for a source. It only exists in test builds.
type SourceFixture struct {
	se   *sourceEnv
	seen seenLog
}

// FixtureOptions changes what NewSourceFixture builds. The zero value keeps the
// defaults.
type FixtureOptions struct {
	// MaxBody sets http.max_body_bytes when it is above zero.
	MaxBody int64
	// SourceAddr is the address the source's host resolves to, in place of a
	// documentation address.
	SourceAddr string
	// Sources names the kinds of source to list, all on the one host. The
	// default is the certificate transparency source alone.
	Sources []string
}

// NewSourceFixture lists a source (by default the certificate transparency one)
// whose host resolves to a documentation address, under a warrant at the
// passive tier for scope.
func NewSourceFixture(t testing.TB, scope []string, o FixtureOptions) *SourceFixture {
	t.Helper()
	var opts []envOption
	if len(o.Sources) > 0 {
		listed := map[string]string{}
		for _, name := range o.Sources {
			listed[name] = srcHost
		}
		opts = append(opts, withSettings(func(s *settings.Settings) { s.Discovery.Sources = listed }))
	}
	if o.MaxBody > 0 {
		opts = append(opts, withSettings(func(s *settings.Settings) { s.HTTP.MaxBodyBytes = o.MaxBody }))
	}
	if o.SourceAddr != "" {
		opts = append(opts, withDNS(map[string]string{srcHost: o.SourceAddr}))
	}
	return &SourceFixture{se: newSourceEnv(t, authz.TierPassive, scope, opts...)}
}

// Serve makes the source answer every request with the status and body.
func (f *SourceFixture) Serve(status int, body string) {
	f.se.route(f.se.serveTLS(f.seen.handler(status, body)))
}

// ServeByPath makes the source answer 200 with the body for the path of the
// request, and 404 for any other path.
func (f *SourceFixture) ServeByPath(bodies map[string]string) {
	f.se.route(f.se.serveTLS(func(w http.ResponseWriter, r *http.Request) {
		f.seen.note(r)
		body, ok := bodies[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
}

// Asked lists what the stand-in server was sent, as "METHOD path?query" in the
// order it arrived.
func (f *SourceFixture) Asked() []string {
	var out []string
	for _, r := range f.seen.all() {
		out = append(out, r.method+" "+r.path+"?"+r.query)
	}
	return out
}

// Sources returns the layer's sources for one subject under warrant w-1.
func (f *SourceFixture) Sources(subject string) *Sources { return f.se.sourcesFor(subject) }

// SourcesFor is Sources without the test failing: it returns the error the layer
// gave, so a test can show that a subject was turned away before anything was
// built.
func (f *SourceFixture) SourcesFor(subject string) (*Sources, error) {
	return f.se.layer.Sources(PassiveCheck{WarrantID: "w-1", RunID: "run-1", Subject: subject})
}

// Requests is how many requests the stand-in server has received.
func (f *SourceFixture) Requests() int { return len(f.seen.all()) }

// Dials lists the addresses the layer tried to connect to.
func (f *SourceFixture) Dials() []string { return f.se.dials() }

// Lookups lists the names the layer asked the resolver about.
func (f *SourceFixture) Lookups() []string { return f.se.resolver.Calls() }

// Records returns the audit records written so far, after checking the chain.
func (f *SourceFixture) Records() []authz.Record { return f.se.records() }

// ProbeFixture lets a test in another package drive a real layer, engine and
// audit log against names that resolve to documentation addresses, behind which
// stand local servers. It only exists in test builds. A connection the layer
// makes to a documentation address is sent to the local server routed for that
// address and port, and refused as a closed port when none is.
type ProbeFixture struct {
	e *env

	mu        sync.Mutex
	routes    map[string]string // "192.0.2.10:443" -> a local listener's address
	dialed    []string
	servers   map[string]*fixtureServer
	afterDial func(address string)
}

// fixtureServer is a local server standing behind one address and port.
type fixtureServer struct {
	accepted atomic.Int64
	received atomic.Int64
	// application counts the bytes a client sent after a TLS handshake, which a
	// plain server never has.
	application atomic.Int64
	// requests counts the HTTP requests a web server handled.
	requests atomic.Int64
}

// ProbeOptions changes what NewProbeFixture builds.
type ProbeOptions struct {
	// BannerTimeout is how long a banner read waits for a silent server. The
	// default is short, so a silent server ends a test quickly.
	BannerTimeout time.Duration
	// AuditStopsAfter, when set, makes the audit sink fail every write after that
	// many records, like a disk that fills up. Records then returns what was stored.
	AuditStopsAfter *int
}

// NewProbeFixture builds a layer under a warrant at the active-safe tier for
// scope, in which each name in dns resolves to the address it maps to.
func NewProbeFixture(t testing.TB, scope []string, dns map[string]string, o ProbeOptions) *ProbeFixture {
	t.Helper()
	timeout := o.BannerTimeout
	if timeout == 0 {
		timeout = 100 * time.Millisecond
	}
	f := &ProbeFixture{routes: map[string]string{}, servers: map[string]*fixtureServer{}}
	opts := []envOption{withDNS(dns), withBanner(4096, timeout)}
	var failing *failingSink
	if o.AuditStopsAfter != nil {
		failing = &failingSink{after: *o.AuditStopsAfter}
		opts = append(opts, withSink(failing))
	}
	f.e = newEnv(t, scope, authz.TierActiveSafe, opts...)
	if failing != nil {
		f.e.sink = &failing.inner
	}
	f.e.layer.dial = func(ctx context.Context, _ *net.Dialer, address string) (net.Conn, error) {
		f.mu.Lock()
		f.dialed = append(f.dialed, address)
		local, ok := f.routes[address]
		after := f.afterDial
		f.mu.Unlock()
		if !ok {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
		}
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", local)
		if after != nil {
			after(address)
		}
		return conn, err
	}
	return f
}

// Serve starts a local server behind address ("192.0.2.10:443"). It sends the
// banner text when a client connects, or nothing when the text is empty, and
// counts the connections it accepts and the bytes clients send it.
func (f *ProbeFixture) Serve(address, banner string) {
	f.e.t.Helper()
	f.serve(address, banner, "")
}

// ServeReplying starts a local server behind address that says nothing until a
// client does, like a web server on a plain port. When the first bytes arrive it
// answers with a short error line and closes the connection, as a server does to
// a client that spoke TLS to it. It counts connections and bytes as Serve does.
func (f *ProbeFixture) ServeReplying(address string) {
	f.e.t.Helper()
	f.serve(address, "", "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
}

func (f *ProbeFixture) serve(address, banner, reply string) {
	f.e.t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(f.e.t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		f.e.t.Fatal(err)
	}
	srv := &fixtureServer{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srv.accepted.Add(1)
			go func() {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				if banner != "" {
					_, _ = c.Write([]byte(banner))
				}
				buf := make([]byte, 512)
				for {
					n, err := c.Read(buf)
					srv.received.Add(int64(n))
					if n > 0 && reply != "" {
						_, _ = c.Write([]byte(reply))
						return
					}
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	f.e.t.Cleanup(func() { _ = ln.Close() })
	f.mu.Lock()
	f.routes[address] = ln.Addr().String()
	f.servers[address] = srv
	f.mu.Unlock()
}

// ServeTLS starts a local TLS server behind address ("192.0.2.10:443"). It says
// nothing until a client hello arrives, completes the handshake with the one
// certificate every test server here shares (which covers example.com and its
// subdomains), and then reads what the client sends. It counts the connections
// it accepts, the bytes clients send in all (see Received) and the bytes they
// send after the handshake (see Application). With trust, the layer's roots
// include that certificate, so a handshake verifies; without, it does not.
func (f *ProbeFixture) ServeTLS(address string, trust bool) { f.ServeTLSWith(address, trust, nil) }

// ServeTLSWith is ServeTLS with the server's TLS configuration changed by edit
// before it starts, to set which versions and cipher suites the server accepts.
func (f *ProbeFixture) ServeTLSWith(address string, trust bool, edit func(*tls.Config)) {
	f.e.t.Helper()
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	cert, leaf := ts.TLS.Certificates[0], ts.Certificate()
	ts.Close()
	if trust {
		f.e.roots.AddCert(leaf)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	if edit != nil {
		edit(cfg)
	}
	ln, err := (&net.ListenConfig{}).Listen(f.e.t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		f.e.t.Fatal(err)
	}
	srv := &fixtureServer{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			srv.accepted.Add(1)
			go func() {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				tc := tls.Server(&countingConn{Conn: c, n: &srv.received}, cfg)
				if err := tc.HandshakeContext(f.e.t.Context()); err != nil {
					return
				}
				buf := make([]byte, 512)
				for {
					n, err := tc.Read(buf)
					srv.application.Add(int64(n))
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	f.e.t.Cleanup(func() { _ = ln.Close() })
	f.mu.Lock()
	f.routes[address] = ln.Addr().String()
	f.servers[address] = srv
	f.mu.Unlock()
}

// ServeWeb starts a local web server behind address ("192.0.2.10:80") that
// answers with h. It counts the connections it accepts and the requests it
// handles (see Requests).
func (f *ProbeFixture) ServeWeb(address string, h http.Handler) { f.serveWeb(address, h, false, false) }

// ServeWebTLS is ServeWeb over TLS, with the one certificate every test server
// here shares (which covers example.com and its subdomains). With trust, the
// layer's roots include that certificate, so a connection verifies it; without,
// it does not, and a client that insists on verifying never sends a request.
func (f *ProbeFixture) ServeWebTLS(address string, trust bool, h http.Handler) {
	f.serveWeb(address, h, true, trust)
}

func (f *ProbeFixture) serveWeb(address string, h http.Handler, secure, trust bool) {
	f.e.t.Helper()
	srv := &fixtureServer{}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.requests.Add(1)
		h.ServeHTTP(w, r)
	}))
	ts.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			srv.accepted.Add(1)
		}
	}
	ts.Config.ErrorLog = log.New(io.Discard, "", 0) // a refused certificate is expected, not noise
	if secure {
		ts.StartTLS()
		if trust {
			f.e.roots.AddCert(ts.Certificate())
		}
	} else {
		ts.Start()
	}
	f.e.t.Cleanup(ts.Close)
	f.mu.Lock()
	f.routes[address] = ts.Listener.Addr().String()
	f.servers[address] = srv
	f.mu.Unlock()
}

// Requests is how many HTTP requests the web server behind address has handled.
func (f *ProbeFixture) Requests(address string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s := f.servers[address]; s != nil {
		return int(s.requests.Load())
	}
	return 0
}

// countingConn counts the bytes read from a connection.
type countingConn struct {
	net.Conn
	n *atomic.Int64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.n.Add(int64(n))
	return n, err
}

// Application is how many bytes clients have sent, after a TLS handshake, to
// the TLS server behind address.
func (f *ProbeFixture) Application(address string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s := f.servers[address]; s != nil {
		return int(s.application.Load())
	}
	return 0
}

// Prober returns a prober for a check at the active-safe tier under warrant w-1
// and run run-1.
func (f *ProbeFixture) Prober() *Prober { return f.e.prober(authz.TierActiveSafe) }

// ProberForRun returns a prober at the active-safe tier under warrant w-1, bound
// to the run with this id.
func (f *ProbeFixture) ProberForRun(runID string) *Prober {
	f.e.t.Helper()
	p, err := f.e.layer.Prober(Check{WarrantID: "w-1", RunID: runID, Tier: authz.TierActiveSafe})
	if err != nil {
		f.e.t.Fatal(err)
	}
	return p
}

// Audit is the audit log the layer's engine writes to.
func (f *ProbeFixture) Audit() *authz.AuditLog { return f.e.audit }

// Settings are the settings the layer was built from.
func (f *ProbeFixture) Settings() settings.Settings { return settings.Default() }

// Accepted is how many connections the server behind address has accepted.
func (f *ProbeFixture) Accepted(address string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s := f.servers[address]; s != nil {
		return int(s.accepted.Load())
	}
	return 0
}

// Received is how many bytes clients have sent to the server behind address.
func (f *ProbeFixture) Received(address string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s := f.servers[address]; s != nil {
		return int(s.received.Load())
	}
	return 0
}

// Dials lists the addresses the layer tried to connect to, in order.
func (f *ProbeFixture) Dials() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.dialed...)
}

// Lookups lists the names the layer asked the resolver about.
func (f *ProbeFixture) Lookups() []string { return f.e.resolver.Calls() }

// Records returns the audit records written so far, after checking the chain.
func (f *ProbeFixture) Records() []authz.Record { return f.e.records() }

// Answer sets what a name resolves to from now on: a space-separated list of
// addresses, or none for a name that does not exist.
func (f *ProbeFixture) Answer(host, addrs string) {
	f.e.resolver.mu.Lock()
	defer f.e.resolver.mu.Unlock()
	delete(f.e.resolver.answers, host)
	for _, a := range strings.Fields(addrs) {
		f.e.resolver.answers[host] = append(f.e.resolver.answers[host], netip.MustParseAddr(a))
	}
}

// AnswerBy makes the resolver answer every later lookup of host by asking next
// with the number of lookups of any name made so far.
func (f *ProbeFixture) AnswerBy(next func(host string, n int) string) {
	f.e.resolver.mu.Lock()
	defer f.e.resolver.mu.Unlock()
	f.e.resolver.fn = func(host string, n int) ([]netip.Addr, error) {
		var out []netip.Addr
		for _, a := range strings.Fields(next(host, n)) {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
}

// Revoke ends warrant w-1 now.
func (f *ProbeFixture) Revoke() {
	f.e.t.Helper()
	if err := f.e.store.Revoke("w-1", testNow.Add(-time.Minute)); err != nil {
		f.e.t.Fatal(err)
	}
}

// OnDial runs fn after each connection the layer makes, before the layer goes on.
func (f *ProbeFixture) OnDial(fn func(address string)) {
	f.mu.Lock()
	f.afterDial = fn
	f.mu.Unlock()
}
