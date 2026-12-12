package authz

import (
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// Passive lookups at a third-party source.
//
// A passive check sends nothing to the target. It asks somebody else, such as a
// certificate transparency search or a public record, what they know about a
// domain. The domain (the subject) is what the warrant covers; the source's own
// server is not the target and is not in the warrant, so the rules differ from
// those for a request to a target:
//
//   - The warrant is asked about the subject, at the passive tier, and nothing
//     else: a source can never be used to run an active check.
//   - The source's host must NOT be inside the warrant's scope, and neither may
//     any address it resolves to. A lookup that reached a host or address the
//     warrant covers would put a packet on the target, which is what a passive
//     check promises not to do.
//   - The source's addresses must be public. The warrant cannot vouch for them,
//     so naming an address in the scope never makes a private one acceptable
//     here: a source whose name points into loopback, a private network or the
//     cloud metadata address is refused, however the warrant is written.

// ErrSourceInScope marks a lookup that would reach the target: the source's host
// name, or an address it resolves to, is covered by the warrant's scope.
var ErrSourceInScope = errors.New("the source is inside the warrant's scope, so asking it would contact the target and a passive lookup must not")

// ErrBadSourceHost marks a source host that is not a plain host name.
var ErrBadSourceHost = errors.New("the source is not a plain host name")

// DecideSource decides a passive lookup at the third-party source whose server
// is the host named by source, about the subject req.Host, and records the
// decision. It is Decide for a lookup rather than a request to a target:
//
//   - The tier is always passive, whatever req says, and an approval is never
//     used. A lookup at a source cannot be made at a higher tier.
//   - The warrant must cover the subject, be active at now, and permit the
//     passive tier, as for any request.
//   - source must not be inside the warrant's scope (ErrSourceInScope), and it
//     must be a plain host name, not an address (ErrBadSourceHost).
//
// The decision is written to the audit log first; if that fails the lookup is
// refused. The audit record is about the subject, as it is the subject the
// warrant was asked about; the caller puts the source in req.Detail.
func (e *Engine) DecideSource(req Request, source string, now time.Time) error {
	req.Tier = TierPassive
	req.Approval = nil
	return e.record(req, e.evaluateSource(req, source, now))
}

func (e *Engine) evaluateSource(req Request, source string, now time.Time) error {
	w, err := e.store.Get(req.WarrantID)
	if err != nil {
		return err
	}
	g, err := NewGate(w, e.lim)
	if err != nil {
		return fmt.Errorf("warrant %s: %w", req.WarrantID, err)
	}
	if err := g.Check(req.Host, TierPassive, req.RunID, nil, now); err != nil {
		return err
	}
	if err := g.scope.checkSourceHost(source); err != nil {
		return fmt.Errorf("warrant %s: %w", req.WarrantID, err)
	}
	return nil
}

// CheckSourceAnswer re-checks the addresses a source's server resolved to,
// before any connection is made to them. It is CheckResolved for a lookup at a
// third-party source: req.Host is the subject the warrant was asked about,
// source is the server's host name, and addrs is its DNS answer.
//
// The warrant must still be active, must still cover the subject, and must not
// cover the source. Every address in the answer must be public (see
// notPublicVia, including how NAT64 and 6to4 addresses are judged) and must not
// be one the warrant covers, directly or as the IPv4 address inside a NAT64 or
// 6to4 form. A scope that names a private address does not make it acceptable
// for a source. An empty answer is refused.
//
// As with CheckResolved, only a refusal is written to the audit log, as a
// "dns-recheck" record about the source's host, and a refusal that cannot be
// recorded is still a refusal.
func (e *Engine) CheckSourceAnswer(req Request, source string, addrs []netip.Addr, now time.Time) error {
	verdict := e.evaluateSourceAnswer(req, source, addrs, now)
	if verdict == nil {
		return nil
	}
	_, err := e.audit.Append(Entry{
		WarrantID: req.WarrantID,
		RunID:     req.RunID,
		Action:    ActionDNSRecheck,
		Target:    source,
		Tier:      TierPassive.String(),
		Outcome:   OutcomeRefused,
		Reason:    verdict.Error(),
		Detail:    req.Detail,
	})
	if err != nil {
		return fmt.Errorf("%w (and the refusal could not be recorded: %w)", verdict, err)
	}
	return verdict
}

func (e *Engine) evaluateSourceAnswer(req Request, source string, addrs []netip.Addr, now time.Time) error {
	w, err := e.store.Get(req.WarrantID)
	if err != nil {
		return err
	}
	g, err := NewGate(w, e.lim)
	if err != nil {
		return fmt.Errorf("warrant %s: %w", req.WarrantID, err)
	}
	if !g.warrant.Active(now) {
		return fmt.Errorf("warrant %s: %w", req.WarrantID, ErrNotActive)
	}
	// As in CheckResolved, the check does not depend on a decision having been
	// made first.
	if !g.scope.Contains(req.Host) {
		return fmt.Errorf("warrant %s: %w", req.WarrantID, ErrOutOfScope)
	}
	if err := g.scope.checkSourceAnswer(source, addrs, e.nat64); err != nil {
		return fmt.Errorf("warrant %s: %w", req.WarrantID, err)
	}
	return nil
}

// checkSourceHost refuses a source that is not a plain host name or that the
// scope covers.
func (s *Scope) checkSourceHost(source string) error {
	if _, err := netip.ParseAddr(source); err == nil {
		return fmt.Errorf("%q is an address: %w", source, ErrBadSourceHost)
	}
	if _, err := normalizeHostname(source); err != nil {
		return fmt.Errorf("%q: %w", source, ErrBadSourceHost)
	}
	if s.Contains(source) {
		return fmt.Errorf("%s: %w", source, ErrSourceInScope)
	}
	return nil
}

// checkSourceAnswer judges the addresses a source's server resolved to.
func (s *Scope) checkSourceAnswer(source string, addrs []netip.Addr, nat64 NAT64Prefixes) error {
	if err := s.checkSourceHost(source); err != nil {
		return err
	}
	if len(addrs) == 0 {
		return fmt.Errorf("the source %s resolved to no addresses: %w", source, ErrAddressNotPermitted)
	}
	for _, a := range addrs {
		if why := notPublicVia(a, nat64); why != "" {
			return fmt.Errorf("the source %s resolved to %s (%s), and a source must be at a public address: %w", source, a, why, ErrAddressNotPermitted)
		}
		if s.reaches(a, nat64) {
			return fmt.Errorf("the source %s resolved to %s, which the warrant covers: %w: %w", source, a, ErrSourceInScope, ErrAddressNotPermitted)
		}
	}
	return nil
}

// reaches reports whether a connection to a would land on something the scope
// covers: the address itself, or the IPv4 address inside it when it is a NAT64
// or 6to4 form. It deliberately asks more than namesAddr does. That asks "may
// this be contacted as a target"; this asks "could it be a target at all", and
// any overlap at all is a reason to refuse.
func (s *Scope) reaches(a netip.Addr, nat64 NAT64Prefixes) bool {
	if s.containsAddr(a) {
		return true
	}
	inner, ok := embeddedAddr(a, nat64)
	return ok && s.containsAddr(inner)
}

// embeddedAddr returns the IPv4 address carried inside a, if a is a NAT64 or
// 6to4 address, under the well-known prefix or a declared one, and is of the
// form a gateway produces.
func embeddedAddr(a netip.Addr, nat64 NAT64Prefixes) (netip.Addr, bool) {
	a = a.Unmap()
	if !a.Is6() {
		return netip.Addr{}, false
	}
	if v4, _, ok := embeddedIPv4(a); ok {
		return v4, true
	}
	if p, ok := nat64.match(a); ok {
		if v4, wellFormed := nat64Unwrap(p, a); wellFormed {
			return v4, true
		}
	}
	return netip.Addr{}, false
}
