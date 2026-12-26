package transport

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
)

// Errors a caller can test for with errors.Is.
var (
	// ErrRefused marks a request that was not made because the authorization
	// engine refused it. The error also wraps the engine's own reason, such as
	// authz.ErrOutOfScope, authz.ErrNotActive or authz.ErrAddressNotPermitted.
	ErrRefused = errors.New("refused: nothing was sent to the target")

	// ErrInvalidRequest marks a request the layer will not build or send
	// whatever the warrant says, such as a POST or a URL with a password in it.
	ErrInvalidRequest = errors.New("invalid request")

	// ErrTooManyRedirects marks a request that kept being redirected past the
	// limit in the settings.
	ErrTooManyRedirects = errors.New("too many redirects")
)

// Config is what the layer is built from.
type Config struct {
	// Engine decides every request and writes its audit record. Required.
	Engine *authz.Engine
	// Settings supplies the timeouts, HTTP limits and rate limits. It must be
	// valid: the zero value is refused, so an unconfigured layer cannot run
	// without timeouts or without a rate limit.
	Settings settings.Settings
	// Resolver looks up hostnames. Nil uses the system resolver.
	Resolver Resolver
	// RootCAs are the trusted roots for HTTPS. Nil uses the system roots.
	RootCAs *x509.CertPool
	// Now supplies the time warrant windows are judged against. Nil uses
	// time.Now.
	Now func() time.Time
}

// Layer is the enforced network layer. Scanners receive a Layer (or a Client
// from it) and have no other way onto the network: it is the only code in
// Tessera that opens a connection, and it asks the authorization engine before
// it does.
type Layer struct {
	engine   *authz.Engine
	timeouts settings.TimeoutSettings
	http     settings.HTTPSettings
	tcp      settings.TCPSettings
	// ports are the only ports a raw probe may connect to: the settings'
	// common ports and exposed-service ports, and nothing else.
	ports map[int]struct{}
	// offers are the TLS offers a prober may make, by name, copied from the
	// settings so that nobody holding the settings can widen them afterwards.
	offers map[string]struct{}
	// maxResolved caps how many addresses the report of a name lookup holds.
	maxResolved int
	resolver    Resolver
	roots       *x509.CertPool
	now         func() time.Time
	// limiter holds back every request that would go out faster than the
	// settings allow. New always builds one; there is no way to leave it out.
	limiter *limiter
	// sources is the allow-list of third-party servers a passive lookup may ask,
	// copied from the settings, with the one question each is asked.
	sources map[string]sourceServer
	// dial opens one TCP connection to an address that has already been checked.
	// It is nil, meaning the real dialer, in every layer New builds. Tests set it
	// to reach a local server for an address the checks would never let a
	// real connection go to; an invariant test keeps non-test code from setting
	// it, and the address checks run before it is called.
	dial func(ctx context.Context, nd *net.Dialer, address string) (net.Conn, error)
}

// New builds a layer.
func New(cfg Config) (*Layer, error) {
	if cfg.Engine == nil {
		return nil, errors.New("transport: an authorization engine is required")
	}
	if err := cfg.Settings.Validate(); err != nil {
		return nil, fmt.Errorf("transport: the settings are not usable: %w", err)
	}
	// The settings and the engine must agree about the network's NAT64 prefixes.
	// An engine that does not know them would judge an address behind the
	// operator's own gateway as an ordinary one, so the layer will not run on it.
	declared, err := cfg.Settings.NAT64Prefixes()
	if err != nil {
		return nil, fmt.Errorf("transport: the settings are not usable: %w", err)
	}
	if built := cfg.Engine.NAT64Prefixes(); !built.Equal(declared) {
		return nil, fmt.Errorf("transport: the settings declare these NAT64 prefixes: %s, but the authorization engine was built with: %s. "+
			"Build the engine with the same list (authz.WithNAT64Prefixes), or an address behind the gateway would not be judged by the IPv4 address inside it", declared, built)
	}
	lim, err := newLimiter(cfg.Settings.RateLimit, realClock())
	if err != nil {
		return nil, fmt.Errorf("transport: the settings are not usable: %w", err)
	}
	sources, err := newSourceServers(cfg.Settings.Discovery.Sources)
	if err != nil {
		return nil, err
	}
	l := &Layer{
		limiter:     lim,
		sources:     sources,
		engine:      cfg.Engine,
		timeouts:    cfg.Settings.Timeouts,
		http:        cfg.Settings.HTTP,
		tcp:         cfg.Settings.TCP,
		ports:       probePorts(cfg.Settings.Checks),
		offers:      offerNames(cfg.Settings.TCP),
		maxResolved: cfg.Settings.Network.MaxResolvedAddresses,
		resolver:    cfg.Resolver,
		roots:       cfg.RootCAs,
		now:         cfg.Now,
	}
	if l.resolver == nil {
		l.resolver = net.DefaultResolver
	}
	if l.now == nil {
		l.now = time.Now
	}
	return l, nil
}

// Check is the authority one unit of scanning work acts under: the warrant it
// relies on, the run it belongs to, and the tier the check declares for
// itself. Every request the check makes is decided and recorded against it.
type Check struct {
	WarrantID string
	RunID     string
	// Tier is the check's declared tier. A client contacts the target, so it
	// is at least active-safe: a passive check sends nothing to the target and
	// gets no client.
	Tier authz.Tier
	// Approval is the operator's approval of RunID, needed only for intrusive
	// checks. It is passed to the engine untouched; nothing in the transport
	// ever creates one.
	Approval *authz.Approval
}

// Client returns an HTTP client bound to the check. The binding is fixed: the
// warrant, run, tier and approval cannot be changed through the client.
func (l *Layer) Client(c Check) (*Client, error) {
	c, err := c.bind()
	if err != nil {
		return nil, err
	}
	return newClient(l, c, nil, nil), nil
}

// bind checks that a check can contact a target at all and returns a private
// copy of it, so nothing the caller keeps a hold of can change it afterwards.
func (c Check) bind() (Check, error) {
	switch {
	case strings.TrimSpace(c.WarrantID) == "":
		return Check{}, errors.New("transport: name the warrant the check runs under")
	case strings.TrimSpace(c.RunID) == "":
		return Check{}, errors.New("transport: name the run the check belongs to")
	case !c.Tier.Valid():
		return Check{}, errors.New("transport: the check declares no valid tier")
	case c.Tier < authz.TierActiveSafe:
		return Check{}, errors.New("transport: a passive check sends nothing to the target, so it gets no client; declare active-safe or above to contact it (a passive lookup at a third-party source goes through Sources)")
	}
	if c.Approval != nil {
		a := *c.Approval
		c.Approval = &a
	}
	return c, nil
}

// refusal wraps an engine verdict so callers can test for ErrRefused as well as
// for the verdict's own reason.
func refusal(err error) error {
	return fmt.Errorf("%w: %w", ErrRefused, err)
}
