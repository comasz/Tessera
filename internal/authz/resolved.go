package authz

import (
	"errors"
	"fmt"
	"net/netip"
)

// ErrAddressNotPermitted is wrapped by every refusal of a resolved address: the
// answer was empty, or it held an address the warrant does not permit.
var ErrAddressNotPermitted = errors.New("the resolved addresses are not permitted by the warrant")

// cgnat is the shared address space (RFC 6598), which is not publicly routable
// but is not covered by netip.Addr.IsPrivate.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// publicAddr reports whether a is an ordinary publicly routable unicast
// address. Loopback, private, link-local, shared, multicast and unspecified
// addresses are not.
func publicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.Zone() != "" {
		return false
	}
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() ||
		a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() ||
		a.IsMulticast() || a.IsUnspecified() || cgnat.Contains(a) {
		return false
	}
	return a.IsGlobalUnicast()
}

// CheckResolved validates the addresses a hostname resolved to. A hostname in
// scope does not vouch for whatever its DNS answer says, so every address must
// be either inside the scope itself or a publicly routable address. An answer
// that points at loopback, private, link-local or similar space is refused
// unless the warrant names that address or range explicitly. An empty answer is
// refused. This is the DNS re-check made on every resolution, including
// redirects and rebinding.
func (s *Scope) CheckResolved(host string, addrs []netip.Addr) error {
	if len(addrs) == 0 {
		return fmt.Errorf("%s resolved to no addresses: %w", host, ErrAddressNotPermitted)
	}
	for _, a := range addrs {
		if s.containsAddr(a) || (a.Zone() == "" && publicAddr(a) && s.Contains(host)) {
			continue
		}
		return fmt.Errorf("%s resolved to %s: %w", host, a, ErrAddressNotPermitted)
	}
	return nil
}
