package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"

	"github.com/comasz/tessera/internal/authz"
)

// Resolver looks up the addresses of a hostname. *net.Resolver satisfies it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// dialer opens the TCP connections for one check. A hostname in scope does not
// vouch for whatever its DNS answer says, so the dialer never connects to a
// name. It resolves the name itself, has the authorization engine check the
// whole answer, and then connects to the checked addresses by number, so the
// address that was checked is the address that is dialed and a second lookup
// cannot hand back a different one. The socket-level check in control is a
// second, independent guard on the address actually being connected to.
type dialer struct {
	layer *Layer
	check Check
	// source is set for the dialer of a passive lookup at a third-party source.
	// It connects to that source's host on port 443 and to nothing else, and the
	// addresses are judged by the rules for a source instead of for a target.
	source *sourceBinding
}

// DialContext implements the dial function of http.Transport.
func (d *dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("%w: only TCP connections can be opened, not %q", ErrInvalidRequest, network)
	}
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("%w: %q is not a host and port", ErrInvalidRequest, address)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return nil, fmt.Errorf("%w: %q is not a valid port", ErrInvalidRequest, portText)
	}
	return d.open(ctx, host, uint16(port))
}

// open resolves host, has the engine check the whole answer, and connects to a
// checked address. It is the one way a connection is made, whether on behalf of
// the HTTP transport or of a raw probe. The caller has already been through the
// rate limit and the engine's decision for the request itself.
func (d *dialer) open(ctx context.Context, host string, port uint16) (net.Conn, error) {
	if b := d.source; b != nil && (host != b.host || port != sourcePort) {
		// The enforcer admits one URL, so this cannot happen; the dialer does not
		// rely on that. It is checked before the name is looked up, so a host that
		// is not the source's is never resolved.
		return nil, fmt.Errorf("%w: a source is asked only at %s on port %d, not at %s on port %d", ErrInvalidRequest, b.host, sourcePort, host, port)
	}
	// One budget for the lookup and the connection, from the settings.
	ctx, cancel := context.WithTimeout(ctx, d.layer.timeouts.Dial.D())
	defer cancel()

	addrs, err := d.verified(ctx, host)
	if err != nil {
		return nil, err
	}
	return d.connect(ctx, host, addrs, port)
}

// verified resolves host and returns its addresses only if the engine permits
// every one of them. An address literal skips the lookup but not the check.
func (d *dialer) verified(ctx context.Context, host string) ([]netip.Addr, error) {
	var answer []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		answer = []netip.Addr{a}
	} else {
		answer, err = d.layer.resolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("could not look up %s: %w", host, err)
		}
	}
	// Work on a copy with IPv4-in-IPv6 addresses unmapped: the check and the
	// connection must be looking at the same address.
	addrs := make([]netip.Addr, len(answer))
	for i, a := range answer {
		addrs[i] = a.Unmap()
	}
	if err := d.checkAnswer(host, addrs); err != nil {
		return nil, refusal(err)
	}
	return addrs, nil
}

// checkAnswer has the engine judge the addresses host resolved to, or is about
// to be connected to. The rules depend on whom the connection is for. A target
// is judged by CheckResolved: the warrant must cover the host, and an address
// must be public or named by the warrant. A source's server is not the target,
// so it is judged by CheckSourceAnswer: its host must not be one the warrant
// covers, and its addresses must be public and not covered either.
func (d *dialer) checkAnswer(host string, addrs []netip.Addr) error {
	if b := d.source; b != nil {
		if host != b.host {
			return fmt.Errorf("%w: a source is asked only at %s, not at %s", ErrInvalidRequest, b.host, host)
		}
		return d.layer.engine.CheckSourceAnswer(b.answerRequest(d.check), b.host, addrs, d.layer.now())
	}
	return d.layer.engine.CheckResolved(d.request(host), addrs, d.layer.now())
}

// connect dials the checked addresses in turn. The time left is shared out
// between the addresses still to try, so one dead address cannot use it all.
//
// Each address takes a slot under the per-address rate limit just before it is
// dialed, so many names that lead to one machine still reach it at a bounded
// rate. The slot is taken before the socket-level check in control, which then
// judges the address against the warrant at the moment of the connection: a
// warrant that ended or was revoked while the dial queued stops it there. The
// wait comes out of the dial timeout, so a machine kept busy by other names
// ends the dial with ErrRateLimited rather than holding it open.
func (d *dialer) connect(ctx context.Context, host string, addrs []netip.Addr, port uint16) (net.Conn, error) {
	nd := net.Dialer{Control: d.control(host)}
	var errs []error
	for i, a := range addrs {
		if err := d.layer.limiter.waitAddress(ctx, a); err != nil {
			errs = append(errs, err)
			// A hold-up on one address says nothing about the next, but the
			// time it used is gone, so only go on while there is some left.
			if ctx.Err() != nil {
				break
			}
			continue
		}
		attempt, cancel := shareOfDeadline(ctx, len(addrs)-i)
		conn, err := d.layer.dialTCP(attempt, &nd, netip.AddrPortFrom(a, port).String())
		cancel()
		if err == nil {
			return conn, nil
		}
		errs = append(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	return nil, errors.Join(errs...)
}

// shareOfDeadline returns a context that may use an equal share of what is
// left of ctx's deadline, for one of n attempts still to make.
func shareOfDeadline(ctx context.Context, n int) (context.Context, context.CancelFunc) {
	if dl, ok := ctx.Deadline(); ok && n > 1 {
		return context.WithTimeout(ctx, time.Until(dl)/time.Duration(n))
	}
	return context.WithCancel(ctx)
}

// control runs inside the dial, once the socket exists and before it connects,
// with the address about to be connected to. Whatever happened before, a
// connection to an address the warrant does not permit is stopped here.
func (d *dialer) control(host string) func(network, address string, c syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return refusal(fmt.Errorf("the address %q being connected to cannot be read, so it cannot be checked", address))
		}
		if err := d.checkAnswer(host, []netip.Addr{ap.Addr().Unmap()}); err != nil {
			return refusal(err)
		}
		return nil
	}
}

// dialTCP opens one connection to address, which has been checked. Layer.dial
// is nil outside tests, which is the real dialer.
func (l *Layer) dialTCP(ctx context.Context, nd *net.Dialer, address string) (net.Conn, error) {
	if l.dial != nil {
		return l.dial(ctx, nd, address)
	}
	return nd.DialContext(ctx, "tcp", address)
}

// request describes the connection to the engine.
func (d *dialer) request(host string) authz.Request {
	return authz.Request{
		WarrantID: d.check.WarrantID,
		RunID:     d.check.RunID,
		Tier:      d.check.Tier,
		Host:      host,
		Action:    "connect",
	}
}
