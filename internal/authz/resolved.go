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
// be either inside the scope itself or a public address (see publicAddr for
// what that means, including how NAT64 and 6to4 addresses are judged). An
// answer that points at loopback, private, link-local, reserved or similar
// space is refused unless the warrant names that address or range explicitly.
// The warrant has to name the address as it appears in the answer: naming
// 127.0.0.1 does not permit a NAT64 address that leads to it. An empty answer
// is refused. This is the DNS re-check made on every resolution, including
// redirects and rebinding.
func (s *Scope) CheckResolved(host string, addrs []netip.Addr) error {
	if len(addrs) == 0 {
		return fmt.Errorf("%s resolved to no addresses: %w", host, ErrAddressNotPermitted)
	}
	for _, a := range addrs {
		if s.containsAddr(a) {
			continue
		}
		why := notPublicBecause(a)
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
