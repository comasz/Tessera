package authz

import (
	"fmt"
	"net/netip"
)

// What counts as a public address.
//
// A hostname in scope vouches for the addresses it resolves to only if they are
// ordinary publicly routable unicast addresses; anything else has to be named
// by the warrant itself. The point is that DNS, which the target's operator or
// an attacker controls, cannot steer a scan into loopback, a private network,
// a cloud metadata service or any other space the warrant never mentioned.
//
// The test is built to fail closed:
//
//   - IPv4 is judged against a list of the special-purpose blocks, taken from
//     the IANA registry, that are not publicly routable.
//   - IPv6 is judged the other way round. Only 2000::/3 has been handed out for
//     public use, so an address outside it is refused whatever it looks like,
//     and the special-purpose blocks inside it are refused too.
//   - An IPv6 address that carries an IPv4 address (NAT64 and 6to4) is judged
//     by the IPv4 address inside it, because that is where the traffic ends up.
//     Without this, 64:ff9b::a9fe:a9fe would pass for a public address while
//     being the cloud metadata address on a network with a NAT64 gateway.
//
// The documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 and
// 2001:db8::/32) are deliberately not in the lists. They are not routed on the
// internet and are the only addresses the project's tests and examples may
// use, so they stay public.
//
// A network-specific NAT64 prefix is an ordinary global prefix that happens to
// embed an IPv4 address, so it cannot be recognised by looking at an address.
// Only the well-known prefix is unwrapped on its own. The operator can declare
// the others (see NAT64Prefixes), and an address under one is judged by the
// IPv4 address inside it like any other NAT64 address.

// block is a range of addresses that is not public, with a plain-language
// description for the operator.
type block struct {
	prefix netip.Prefix
	why    string
}

// mustBlocks builds a table from prefix and description pairs. The tables are
// fixed at build time, so a typo is a programming error and fails at start-up.
func mustBlocks(pairs ...string) []block {
	if len(pairs)%2 != 0 {
		panic("authz: mustBlocks wants prefix and description pairs")
	}
	out := make([]block, 0, len(pairs)/2)
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, block{prefix: netip.MustParsePrefix(pairs[i]), why: pairs[i+1]})
	}
	return out
}

// notPublic4 lists the IPv4 blocks that are not publicly routable.
var notPublic4 = mustBlocks(
	"0.0.0.0/8", `in the "this network" block`,
	"10.0.0.0/8", "private",
	"100.64.0.0/10", "in shared address space (carrier-grade NAT)",
	"127.0.0.0/8", "loopback",
	"169.254.0.0/16", "link-local",
	"172.16.0.0/12", "private",
	"192.0.0.0/24", "reserved for IETF protocol assignments",
	"192.88.99.0/24", "the retired 6to4 relay anycast block",
	"192.168.0.0/16", "private",
	"198.18.0.0/15", "reserved for network benchmarking",
	"224.0.0.0/4", "multicast",
	"240.0.0.0/4", "reserved, and holds the broadcast address",
)

// notPublic6 names the IPv6 blocks that are not public. They are listed so the
// operator is told which kind of address it was. The refusal itself does not
// depend on this list, because anything outside global6 is refused anyway.
var notPublic6 = mustBlocks(
	"::/8", "reserved, and holds the unspecified, loopback and IPv4-compatible addresses",
	"fc00::/7", "unique local (private)",
	"fe80::/10", "link-local",
	"ff00::/8", "multicast",
	"2001::/23", "reserved for IETF protocol assignments (Teredo, benchmarking and others)",
)

var (
	// global6 is the only IPv6 space assigned for public use.
	global6 = netip.MustParsePrefix("2000::/3")
	// nat64 is the well-known NAT64 prefix (RFC 6052): the last 32 bits are the
	// IPv4 address a gateway forwards to.
	nat64 = netip.MustParsePrefix("64:ff9b::/96")
	// sixToFour is the 6to4 prefix (RFC 3056): bits 16 to 48 are the IPv4
	// address the traffic is tunnelled to.
	sixToFour = netip.MustParsePrefix("2002::/16")
)

// publicAddr reports whether a is an ordinary publicly routable unicast
// address, on a network that declares no NAT64 prefix of its own.
func publicAddr(a netip.Addr) bool { return notPublicBecause(a) == "" }

// notPublicBecause returns a plain-language reason a is not a public address,
// or "" if it is one, on a network that declares no NAT64 prefix of its own.
func notPublicBecause(a netip.Addr) string { return notPublicVia(a, NAT64Prefixes{}) }

// notPublicVia is notPublicBecause for a network whose NAT64 gateways use the
// declared prefixes: an address under one is judged by the IPv4 address inside.
func notPublicVia(a netip.Addr, nat NAT64Prefixes) string {
	// A zone ties an address to one network interface, so it is local by
	// definition. This runs before Unmap, which would drop the zone.
	if a.Zone() != "" {
		return "tied to one network interface"
	}
	a = a.Unmap()
	switch {
	case !a.IsValid():
		return "not a valid address"
	case a.Is4():
		return whyNotPublic4(a)
	}
	return whyNotPublic6(a, nat)
}

func whyNotPublic4(a netip.Addr) string {
	for _, b := range notPublic4 {
		if b.prefix.Contains(a) {
			return b.why
		}
	}
	return ""
}

func whyNotPublic6(a netip.Addr, nat NAT64Prefixes) string {
	if v4, form, ok := embeddedIPv4(a); ok {
		if why := whyNotPublic4(v4); why != "" {
			return fmt.Sprintf("the %s form of %s, which is %s", form, v4, why)
		}
		return ""
	}
	// This comes before the tables below, but a declared prefix cannot overlap
	// any block they refuse (ParseNAT64Prefixes sees to that), except the
	// local-use block 64:ff9b:1::/48 that the operator opted into by hand.
	if p, ok := nat.match(a); ok {
		v4, wellFormed := nat64Unwrap(p, a)
		if !wellFormed {
			return fmt.Sprintf("inside the NAT64 prefix %s but not an address a gateway produces (bits that must be zero are set), so the IPv4 address it leads to is unknown", p)
		}
		if why := whyNotPublic4(v4); why != "" {
			return fmt.Sprintf("the NAT64 form (prefix %s) of %s, which is %s", p, v4, why)
		}
		return ""
	}
	for _, b := range notPublic6 {
		if b.prefix.Contains(a) {
			return b.why
		}
	}
	if !global6.Contains(a) {
		return "outside 2000::/3, the only IPv6 space assigned for public use"
	}
	return ""
}

// embeddedIPv4 returns the IPv4 address carried inside a NAT64 or 6to4
// address, and the name of the form it was found in.
func embeddedIPv4(a netip.Addr) (v4 netip.Addr, form string, ok bool) {
	b := a.As16()
	switch {
	case nat64.Contains(a):
		return netip.AddrFrom4([4]byte(b[12:16])), "NAT64", true
	case sixToFour.Contains(a):
		return netip.AddrFrom4([4]byte(b[2:6])), "6to4", true
	}
	return netip.Addr{}, "", false
}
