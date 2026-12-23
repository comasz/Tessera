package transport

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
)

// The warrant window every test runs inside. Fixed dates keep the tests
// independent of the real clock.
var (
	windowStart = time.Date(2026, 1, 10, 9, 0, 0, 0, time.UTC)
	windowEnd   = windowStart.Add(24 * time.Hour)
	testNow     = windowStart.Add(time.Hour)
)

// fakeResolver answers lookups from a table and records what was asked, so a
// test can prove a name was (or was not) looked up. Tests never use real DNS.
type fakeResolver struct {
	mu      sync.Mutex
	answers map[string][]netip.Addr
	// fn, when set, answers instead of the table. It is given the lookup's
	// ordinal, so a test can change the answer between lookups.
	fn func(host string, n int) ([]netip.Addr, error)
	// block makes every lookup wait until its context ends, like a resolver
	// that never answers.
	block bool
	calls []string
}

func newResolver(answers map[string]string) *fakeResolver {
	r := &fakeResolver{answers: map[string][]netip.Addr{}}
	for host, addrs := range answers {
		for _, a := range strings.Fields(addrs) {
			r.answers[host] = append(r.answers[host], netip.MustParseAddr(a))
		}
	}
	return r
}

func (f *fakeResolver) LookupNetIP(ctx context.Context, _, host string) ([]netip.Addr, error) {
	f.mu.Lock()
	f.calls = append(f.calls, host)
	n := len(f.calls)
	f.mu.Unlock()
	if f.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if f.fn != nil {
		return f.fn(host, n)
	}
	key := strings.ToLower(strings.TrimSuffix(host, "."))
	if as, ok := f.answers[key]; ok {
		return append([]netip.Addr(nil), as...), nil
	}
	// What the system resolver says about a name that does not exist.
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

// Calls returns the names looked up so far.
func (f *fakeResolver) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

// envConfig is what a test can change about its environment.
type envConfig struct {
	settings settings.Settings
	sink     authz.Sink
	resolver map[string]string
	now      time.Time
}

type envOption func(*envConfig)

func withSettings(f func(*settings.Settings)) envOption {
	return func(c *envConfig) { f(&c.settings) }
}
func withSink(s authz.Sink) envOption             { return func(c *envConfig) { c.sink = s } }
func withDNS(answers map[string]string) envOption { return func(c *envConfig) { c.resolver = answers } }
func withNow(t time.Time) envOption               { return func(c *envConfig) { c.now = t } }

// env is a layer wired to a real engine over an in-memory store and audit
// sink, with one warrant, "w-1".
type env struct {
	t        testing.TB
	store    *authz.MemoryStore
	sink     *authz.MemorySink
	audit    *authz.AuditLog
	engine   *authz.Engine
	resolver *fakeResolver
	roots    *x509.CertPool
	layer    *Layer
	// clock drives the layer's rate limiter. Waiting moves it forward instead
	// of sleeping, so no test is ever slowed by the limits.
	clock *fakeClock
}

func newEnv(t testing.TB, scope []string, warrantTier authz.Tier, opts ...envOption) *env {
	t.Helper()
	cfg := envConfig{settings: settings.Default(), now: testNow}
	for _, o := range opts {
		o(&cfg)
	}
	e := &env{t: t, sink: &authz.MemorySink{}, resolver: newResolver(cfg.resolver), roots: x509.NewCertPool()}

	lim := cfg.settings.AuthzLimits()
	e.store = authz.NewMemoryStore(lim)
	w := authz.Warrant{
		ID:          "w-1",
		Scope:       scope,
		Authority:   authz.Authority{Holder: "Example Org", Basis: "asset ownership"},
		Tier:        warrantTier,
		NotBefore:   windowStart,
		NotAfter:    windowEnd,
		Attestation: authz.Attestation{Statement: "I am authorised to test this scope", By: "op", At: windowStart.Add(-time.Hour)},
	}
	if err := e.store.Put(w); err != nil {
		t.Fatal(err)
	}
	var sink authz.Sink = e.sink
	if cfg.sink != nil {
		sink = cfg.sink
	}
	nat64, err := cfg.settings.NAT64Prefixes()
	if err != nil {
		t.Fatal(err)
	}
	e.audit = authz.NewAuditLog(sink)
	engine, err := authz.NewEngine(e.store, e.audit, lim, authz.WithNAT64Prefixes(nat64))
	if err != nil {
		t.Fatal(err)
	}
	e.engine = engine

	layer, err := New(Config{
		Engine:   engine,
		Settings: cfg.settings,
		Resolver: e.resolver,
		RootCAs:  e.roots,
		Now:      func() time.Time { return cfg.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	e.layer = layer
	e.clock = newFakeClock()
	rlim, err := newLimiter(cfg.settings.RateLimit, e.clock.clock())
	if err != nil {
		t.Fatal(err)
	}
	layer.limiter = rlim
	return e
}

// client returns a client for a check at the given tier under warrant w-1.
func (e *env) client(tier authz.Tier) *Client {
	e.t.Helper()
	return e.clientFor(Check{WarrantID: "w-1", RunID: "run-1", Tier: tier})
}

func (e *env) clientFor(c Check) *Client {
	e.t.Helper()
	cl, err := e.layer.Client(c)
	if err != nil {
		e.t.Fatal(err)
	}
	return cl
}

// records returns the audit records written so far, after checking the chain.
func (e *env) records() []authz.Record {
	e.t.Helper()
	recs := e.sink.Records()
	if err := authz.VerifyChain(recs); err != nil {
		e.t.Fatalf("the audit chain does not verify: %v", err)
	}
	return recs
}

// target is a loopback test server that counts the requests that reach it.
type target struct {
	*httptest.Server
	hits atomic.Int64
	port string
}

func (e *env) serve(h http.HandlerFunc) *target { return e.start(h, false) }

// serveTLS starts a TLS server and trusts its certificate.
func (e *env) serveTLS(h http.HandlerFunc) *target { return e.start(h, true) }

// serveUntrusted starts a TLS server whose certificate the layer does not trust.
func (e *env) serveUntrusted(h http.HandlerFunc) *target {
	tg := &target{}
	tg.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tg.hits.Add(1)
		h(w, r)
	}))
	e.t.Cleanup(tg.Close)
	tg.port = portOf(e.t, tg.URL)
	return tg
}

func (e *env) start(h http.HandlerFunc, tls bool) *target {
	e.t.Helper()
	tg := &target{}
	counted := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tg.hits.Add(1)
		h(w, r)
	})
	if tls {
		tg.Server = httptest.NewTLSServer(counted)
		e.roots.AddCert(tg.Certificate())
	} else {
		tg.Server = httptest.NewServer(counted)
	}
	e.t.Cleanup(tg.Close)
	tg.port = portOf(e.t, tg.URL)
	return tg
}

func portOf(t testing.TB, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Port()
}

// at returns a URL on the server for the given host name and path, using the
// server's scheme and port. The host name is looked up by the fake resolver.
func (tg *target) at(host, path string) string {
	scheme := "http"
	if strings.HasPrefix(tg.URL, "https") {
		scheme = "https"
	}
	return scheme + "://" + host + ":" + tg.port + path
}

// ip returns a URL on the server addressed by its literal IP.
func (tg *target) ip(path string) string { return tg.at("127.0.0.1", path) }

func (tg *target) Hits() int { return int(tg.hits.Load()) }

// failingSink is an audit sink that stops working after n writes.
type failingSink struct {
	mu    sync.Mutex
	after int
	n     int
	inner authz.MemorySink
}

func (f *failingSink) Write(r authz.Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.n >= f.after {
		return errors.New("disk full")
	}
	f.n++
	return f.inner.Write(r)
}

func itoa(n int) string { return strconv.Itoa(n) }
