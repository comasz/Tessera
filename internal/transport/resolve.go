package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
)

// actionResolve labels the audit record of a name lookup.
const actionResolve = "dns-resolve"

// ErrNoSuchHost marks a lookup the resolver answered with a definite no: the
// name does not exist, or it exists and has no address. It is a fact about the
// name, not a refusal and not a failure to ask, so it does not wrap ErrRefused.
// A lookup that timed out or was answered with a server failure is none of
// these, and is a plain error.
var ErrNoSuchHost = errors.New("the name has no address")

// Resolution is what a name in scope resolved to.
type Resolution struct {
	// Host is the name that was looked up, as it was given.
	Host string
	// Addrs are the addresses the name resolved to, each of which the warrant
	// permits: the answer is judged as a whole, so there is no address in here
	// beside one that was refused. They are in order, without repeats, and an
	// IPv4 address that came as IPv4-in-IPv6 is written as IPv4. There are at most
	// network.max_resolved_addresses of them.
	//
	// This is a report and not a permit. Nothing accepts an address from a
	// Resolution in place of a decision: a probe or request for the name looks it
	// up again, and the address it connects to is checked then. A name in scope
	// vouches for any public address it points at, so a scanner that wants to
	// reach the machine asks for the name, never for each address.
	Addrs []netip.Addr
	// Truncated reports that the answer held more addresses than the limit, and
	// that the ones past it are left out of Addrs. They were judged all the same.
	Truncated bool
}

// Resolve looks up the addresses of host and reports them. It is how a scanner
// learns which names in scope exist and where they point, and it opens no
// connection: nothing is sent to any of the addresses it finds.
//
// A lookup is an operation like a probe and starts like one (see begin): it takes
// its slot under the rate limits, then the engine decides it and writes the
// audit record, before the name is looked up. A name the warrant does not cover
// is therefore never looked up, and so never handed to a resolver, and a lookup
// that cannot be recorded is not made. The answer is then judged as a whole,
// exactly as it is before a connection: if any address in it is one the warrant
// does not permit, nothing is reported, the refusal is a second audit record and
// the error wraps ErrRefused and authz.ErrAddressNotPermitted.
//
// An address is judged and not looked up: it is reported as itself if the warrant
// permits it, with the same two records as a name would have. The host must be a
// plain name or an address in its usual form, as for a probe. A name that does
// not exist gives ErrNoSuchHost and a decision on record but no refusal.
func (p *Prober) Resolve(ctx context.Context, host string) (*Resolution, error) {
	if err := checkProbeHost(host); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	ctx, cancel, err := p.begin(ctx, host, actionResolve, resolveDetail(host))
	if err != nil {
		return nil, err
	}
	defer cancel()

	// The lookup has the budget of a connection's lookup, so a resolver that
	// never answers cannot hold the operation for the whole of its time.
	ctx, stop := context.WithTimeout(ctx, p.layer.timeouts.Dial.D())
	defer stop()
	answer, err := p.dialer.verified(ctx, host)
	if err != nil {
		return nil, noSuchHost(host, err)
	}
	addrs, truncated := tidyAddrs(answer, p.layer.maxResolved)
	return &Resolution{Host: host, Addrs: addrs, Truncated: truncated}, nil
}

// resolveDetail is the evidence recorded with a lookup. An address is not looked
// up, and the record says so rather than suggest that a name server was asked.
func resolveDetail(host string) string {
	if _, err := netip.ParseAddr(host); err == nil {
		return "check an address, which needs no lookup"
	}
	return "look up the addresses of the name"
}

// noSuchHost turns the resolver's definite "no" into ErrNoSuchHost and leaves
// every other error as it is. A refusal is never one: it already says why, and an
// answer that was refused is not a name that does not exist.
func noSuchHost(host string, err error) error {
	var dnsErr *net.DNSError
	if errors.Is(err, ErrRefused) || !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
		return err
	}
	return fmt.Errorf("%s: %w", host, ErrNoSuchHost)
}

// tidyAddrs puts an answer in order for a report: IPv4-in-IPv6 written as IPv4,
// sorted (IPv4 first, then by number), without repeats, and cut to limit
// addresses. It reports whether anything was cut. The answer it is given is not
// changed.
func tidyAddrs(answer []netip.Addr, limit int) (addrs []netip.Addr, truncated bool) {
	addrs = make([]netip.Addr, len(answer))
	for i, a := range answer {
		addrs[i] = a.Unmap()
	}
	slices.SortFunc(addrs, netip.Addr.Compare)
	addrs = slices.Compact(addrs)
	if len(addrs) > limit {
		return addrs[:limit], true
	}
	return addrs, false
}
