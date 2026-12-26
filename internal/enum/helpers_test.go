package enum

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/discovery"
	"github.com/comasz/tessera/internal/transport"
)

// call is one thing the fake prober was asked.
type call struct {
	kind   string // "resolve", "banner", "handshake", "page" or "offer"
	host   string
	port   int
	opts   transport.HandshakeOptions // what a handshake was asked to offer
	secure bool                       // whether a page was asked for over TLS
	offer  string                     // the name of the offer put to a port
}

// fakeProber stands in for the transport's prober. It answers from functions a
// test sets, records every call in order, and measures how many calls were open
// at once. It never touches a network.
type fakeProber struct {
	mu    sync.Mutex
	calls []call
	// resolve and banner answer. Nil means the default: every name resolves to one
	// documentation address, and every port refuses the connection.
	resolve func(ctx context.Context, host string) (*transport.Resolution, error)
	banner  func(ctx context.Context, host string, port int) (*transport.Banner, error)
	// handshake answers a handshake. Nil means the default: the server is not a
	// TLS server and ends the handshake.
	handshake func(ctx context.Context, host string, port int) (*transport.Handshake, error)
	// page answers a request for a front page. Nil means the default: nothing
	// accepts a connection.
	page func(ctx context.Context, host string, port int, secure bool) (*transport.Page, error)
	// offer answers a TLS offer. Nil means the default: nothing accepts a
	// connection.
	offer func(ctx context.Context, host string, port int, offer string) (*transport.OfferResult, error)
	// enter runs at the start of every call, before it answers, so a test can hold
	// a call open or end the context at a chosen moment.
	enter func(c call)

	open, peak int
}

var docAddr = netip.MustParseAddr("192.0.2.10")

func (f *fakeProber) begin(c call) func() {
	f.mu.Lock()
	f.calls = append(f.calls, c)
	f.open++
	f.peak = max(f.peak, f.open)
	enter := f.enter
	f.mu.Unlock()
	if enter != nil {
		enter(c)
	}
	return func() {
		f.mu.Lock()
		f.open--
		f.mu.Unlock()
	}
}

func (f *fakeProber) Resolve(ctx context.Context, host string) (*transport.Resolution, error) {
	defer f.begin(call{kind: "resolve", host: host})()
	if f.resolve != nil {
		return f.resolve(ctx, host)
	}
	return &transport.Resolution{Host: host, Addrs: []netip.Addr{docAddr}}, nil
}

func (f *fakeProber) Banner(ctx context.Context, host string, port int) (*transport.Banner, error) {
	defer f.begin(call{kind: "banner", host: host, port: port})()
	if f.banner != nil {
		return f.banner(ctx, host, port)
	}
	return nil, errConnRefused
}

var errConnRefused = errors.New("dial tcp 192.0.2.10:80: connect: connection refused")

var errNotTLS = errors.New("the server did not complete a TLS handshake: tls: first record does not look like a TLS handshake")

func (f *fakeProber) Handshake(ctx context.Context, host string, port int, opts transport.HandshakeOptions) (*transport.Handshake, error) {
	defer f.begin(call{kind: "handshake", host: host, port: port, opts: opts})()
	if f.handshake != nil {
		return f.handshake(ctx, host, port)
	}
	return nil, errNotTLS
}

var errNoConnection = fmt.Errorf("%w: %w", transport.ErrNoConnection, errConnRefused)

func (f *fakeProber) Page(ctx context.Context, host string, port int, secure bool) (*transport.Page, error) {
	defer f.begin(call{kind: "page", host: host, port: port, secure: secure})()
	if f.page != nil {
		return f.page(ctx, host, port, secure)
	}
	return nil, errNoConnection
}

func (f *fakeProber) Offer(ctx context.Context, host string, port int, offer string) (*transport.OfferResult, error) {
	defer f.begin(call{kind: "offer", host: host, port: port, offer: offer})()
	if f.offer != nil {
		return f.offer(ctx, host, port, offer)
	}
	return nil, errNoConnection
}

// accepts is a banner function for a server that accepts connections on the
// given ports and refuses the rest.
func accepts(ports ...int) func(context.Context, string, int) (*transport.Banner, error) {
	return func(_ context.Context, _ string, port int) (*transport.Banner, error) {
		if slices.Contains(ports, port) {
			return &transport.Banner{Addr: docAddr, Port: uint16(port)}, nil //nolint:gosec // test ports are small
		}
		return nil, errConnRefused
	}
}

func (f *fakeProber) all() []call {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]call(nil), f.calls...)
}

// kinds returns the calls of one kind.
func (f *fakeProber) kinds(kind string) []call {
	var out []call
	for _, c := range f.all() {
		if c.kind == kind {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeProber) current() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.open
}

func (f *fakeProber) peakOpen() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.peak
}

// refusal builds an error the way the transport does: ErrRefused wrapping the
// engine's reason.
func refusal(reason error) error {
	return fmt.Errorf("%w: %w", transport.ErrRefused, fmt.Errorf("warrant w-1: %w", reason))
}

var fixedNow = time.Date(2026, 1, 10, 10, 0, 0, 0, time.UTC)

// config returns a valid run configuration, one name at a time unless a test
// changes it.
func config(ports ...int) Config {
	if len(ports) == 0 {
		ports = []int{443, 80}
	}
	return Config{Ports: ports, MaxHosts: 100, Concurrency: 1, Now: func() time.Time { return fixedNow }}
}

// planOf is a hand-built plan of discovered names.
func planOf(names ...string) Plan {
	var p Plan
	for _, n := range names {
		p.Targets = append(p.Targets, Target{Name: n, Origin: OriginDiscovered})
	}
	return p
}

func mustScope(t testing.TB, entries ...string) *authz.Scope {
	t.Helper()
	s, err := authz.ParseScope(entries, authz.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func candidate(name string, srcs ...discovery.Source) discovery.Candidate {
	c := discovery.Candidate{Name: name, Sources: srcs, Status: discovery.StatusUnverified}
	if len(srcs) == 1 {
		c.Source = srcs[0]
	}
	return c
}

func names(ts []Target) string {
	out := make([]string, len(ts))
	for i, t := range ts {
		out[i] = t.Name
	}
	return strings.Join(out, ",")
}

func hostNames(r Result) string {
	out := make([]string, len(r.Hosts))
	for i, h := range r.Hosts {
		out[i] = h.Name
	}
	return strings.Join(out, ",")
}

func hostsOf(calls []call) []string {
	out := make([]string, len(calls))
	for i, c := range calls {
		out[i] = c.host
	}
	sort.Strings(out)
	return out
}

func byName(t testing.TB, r Result, name string) Host {
	t.Helper()
	for _, h := range r.Hosts {
		if h.Name == name {
			return h
		}
	}
	t.Fatalf("no host %q in the result (have %s)", name, hostNames(r))
	return Host{}
}
