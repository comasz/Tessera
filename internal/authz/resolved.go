package authz

import (
	"errors"
	"fmt"
	"net/netip"
)

// ErrAddressNotPermitted is wrapped by every refusal of a resolved address: the
// answer was empty, or it held an address the warrant does not permit.
var ErrAddressNotPermitted = errors.New("the resolved addresses are not permitted by the warrant")

// CheckResolved validates the addresses a hostname resolved to. A hostname in
// scope does not vouch for whatever its DNS answer says, so every address must
// be either named by the scope itself or a public address (see publicAddr for
// what that means, including how NAT64 and 6to4 addresses are judged). An
// answer that points at loopback, private, link-local, reserved or similar
// space is refused unless the warrant names that address or range explicitly.
// The warrant has to name the address as it appears in the answer: naming
// 127.0.0.1 does not permit a NAT64 address that leads to it. An empty answer
// is refused. This is the DNS re-check made on every resolution, including
// redirects and rebinding.
//
// nat64 is the list of NAT64 prefixes the operator declared for their network.
// An address under one is judged by the IPv4 address inside it, like one under
// the well-known prefix. The zero value declares none.
func (s *Scope) CheckResolved(host string, addrs []netip.Addr, nat64 NAT64Prefixes) error {
	if len(addrs) == 0 {
		return fmt.Errorf("%s resolved to no addresses: %w", host, ErrAddressNotPermitted)
	}
	for _, a := range addrs {
		if s.namesAddr(a, nat64) {
			continue
		}
		why := notPublicVia(a, nat64)
		if why == "" && s.Contains(host) {
			continue
		}
		if why != "" {
			return fmt.Errorf("%s resolved to %s (%s): %w", host, a, why, ErrAddressNotPermitted)
		}
		return fmt.Errorf("%s resolved to %s: %w", host, a, ErrAddressNotPermitted)
	}
	return nil
}

// namesAddr reports whether the scope names a itself, which is what lets an
// address that is not public through.
//
// An address that sits inside a translation prefix (a NAT64 or 6to4 prefix, the
// well-known or a declared one) is only named by an entry at least as specific
// as that prefix: the address itself, or a range inside the prefix. A broader
// range, such as the operator's whole IPv6 allocation, names the address only
// by accident of the prefix being carved out of it. It must not also vouch for
// whichever IPv4 address, private or not, a hostile answer puts inside it, so
// such an address is judged by the IPv4 address inside like any other.
func (s *Scope) namesAddr(a netip.Addr, nat64 NAT64Prefixes) bool {
	if !s.containsAddr(a) {
		return false
	}
	a = a.Unmap()
	tp, wrapped := nat64.translation(a)
	if !wrapped {
		return true
	}
	if _, ok := s.addrs[a]; ok {
		return true
	}
	for _, p := range s.prefixes {
		if p.Contains(a) && p.Bits() >= tp.Bits() {
			return true
		}
	}
	return false
}
