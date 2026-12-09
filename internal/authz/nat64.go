package authz

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Operator-declared NAT64 prefixes.
//
// A network that reaches IPv4 through a NAT64 gateway turns each IPv4 address
// into an IPv6 one by putting it inside a prefix (RFC 6052). The well-known
// prefix 64:ff9b::/96 is recognised everywhere, but a network may use a prefix
// of its own, and then an address under it looks like any other global IPv6
// address while the traffic ends up at the IPv4 address inside it. Without help
// a hostile DNS answer could name 10.0.0.1 through such a prefix and pass for a
// public address.
//
// The operator names those prefixes in the settings. An address under one is
// judged by the IPv4 address inside it, exactly like the well-known prefix. The
// list can only make the check stricter, with one exception the operator opts
// into by hand: 64:ff9b:1::/48, the space RFC 8215 sets aside for NAT64 inside
// one network, is refused until a prefix in it is declared.
//
// A prefix is accepted only if it cannot make the check looser by accident:
//
//   - its length is one RFC 6052 defines, because the position of the IPv4
//     address depends on it;
//   - it has no stray bits beyond its length, so a typo is an error rather than
//     a different prefix;
//   - it lies inside 2000::/3 or 64:ff9b:1::/48 and so is address space that
//     could be a NAT64 prefix at all. Declaring ::/32 or fe80::/64 would turn
//     address space that is refused into address space judged by whatever
//     happens to sit in its bits;
//   - it does not touch 2001::/23, 2002::/16 or 64:ff9b::/96, which are already
//     judged on their own terms;
//   - it does not overlap another declared prefix, because the place of the
//     IPv4 address would then be ambiguous.

// maxNAT64Prefixes bounds the list. A network has one or two; the cap only
// keeps a mistake in the settings file from becoming a long scan on every
// resolved address.
const maxNAT64Prefixes = 16

// localNAT64 is the space RFC 8215 sets aside for NAT64 inside one network.
var localNAT64 = netip.MustParsePrefix("64:ff9b:1::/48")

// nat64Lengths are the prefix lengths RFC 6052 defines.
var nat64Lengths = []int{32, 40, 48, 56, 64, 96}

// NAT64Prefixes is a validated list of NAT64 prefixes the operator declared.
// The zero value is an empty list, which is what a network without NAT64 has:
// only the well-known prefix is recognised. A list can only be built by
// ParseNAT64Prefixes, so every list in use has been through its checks.
type NAT64Prefixes struct {
	list []netip.Prefix
}

// ParseNAT64Prefixes validates the prefixes written in the settings. A nil or
// empty list is valid and declares nothing.
func ParseNAT64Prefixes(entries []string) (NAT64Prefixes, error) {
	if len(entries) > maxNAT64Prefixes {
		return NAT64Prefixes{}, fmt.Errorf("at most %d NAT64 prefixes can be declared, %d were listed", maxNAT64Prefixes, len(entries))
	}
	var list []netip.Prefix
	for _, raw := range entries {
		p, err := parseNAT64Prefix(strings.TrimSpace(raw))
		if err != nil {
			return NAT64Prefixes{}, fmt.Errorf("NAT64 prefix %q: %w", raw, err)
		}
		for _, q := range list {
			if p.Overlaps(q) {
				return NAT64Prefixes{}, fmt.Errorf("NAT64 prefix %q overlaps %s: where the IPv4 address sits would be ambiguous, so list each address range once", raw, q)
			}
		}
		list = append(list, p)
	}
	return NAT64Prefixes{list: list}, nil
}

func parseNAT64Prefix(e string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(e)
	if err != nil {
		return netip.Prefix{}, errors.New("not a valid prefix; write it like 2001:db8:64::/96")
	}
	a := p.Addr()
	switch {
	case !a.Is6() || a.Is4In6():
		return netip.Prefix{}, errors.New("must be an IPv6 prefix")
	case !validNAT64Length(p.Bits()):
		return netip.Prefix{}, fmt.Errorf("length /%d is not one RFC 6052 defines: use /32, /40, /48, /56, /64 or /96", p.Bits())
	case p != p.Masked():
		return netip.Prefix{}, fmt.Errorf("has bits set beyond its length; did you mean %s?", p.Masked())
	case p.Overlaps(nat64):
		return netip.Prefix{}, fmt.Errorf("includes the well-known NAT64 prefix %s, which is always recognised; do not declare it", nat64)
	case p.Overlaps(sixToFour):
		return netip.Prefix{}, fmt.Errorf("overlaps %s, where 6to4 addresses are always recognised; do not declare it", sixToFour)
	case !within(p, global6) && !within(p, localNAT64):
		return netip.Prefix{}, fmt.Errorf("must lie inside %s (public IPv6 space) or %s (NAT64 for use inside one network)", global6, localNAT64)
	}
	if within(p, global6) {
		for _, b := range notPublic6 {
			if p.Overlaps(b.prefix) {
				return netip.Prefix{}, fmt.Errorf("overlaps %s, which is %s", b.prefix, b.why)
			}
		}
	}
	return p, nil
}

func validNAT64Length(bits int) bool {
	return slices.Contains(nat64Lengths, bits)
}

// within reports whether the whole of p lies inside outer.
func within(p, outer netip.Prefix) bool {
	return p.Bits() >= outer.Bits() && outer.Contains(p.Addr())
}

// Prefixes returns the declared prefixes, in the order they were written.
func (n NAT64Prefixes) Prefixes() []netip.Prefix {
	return append([]netip.Prefix(nil), n.list...)
}

// Equal reports whether both lists declare the same prefixes, whatever the
// order.
func (n NAT64Prefixes) Equal(o NAT64Prefixes) bool {
	if len(n.list) != len(o.list) {
		return false
	}
	for _, p := range n.list {
		if !o.has(p) {
			return false
		}
	}
	return true
}

func (n NAT64Prefixes) has(p netip.Prefix) bool {
	return slices.Contains(n.list, p)
}

// String lists the prefixes for messages.
func (n NAT64Prefixes) String() string {
	if len(n.list) == 0 {
		return "none"
	}
	s := make([]string, len(n.list))
	for i, p := range n.list {
		s[i] = p.String()
	}
	return strings.Join(s, ", ")
}

// match returns the declared prefix a falls under. The well-known prefix is not
// in the list; it is handled by embeddedIPv4.
func (n NAT64Prefixes) match(a netip.Addr) (netip.Prefix, bool) {
	for _, p := range n.list {
		if p.Contains(a) {
			return p, true
		}
	}
	return netip.Prefix{}, false
}

// translation returns the prefix that carries a as an IPv4 address inside it,
// whether it is one of the two always recognised or a declared one.
func (n NAT64Prefixes) translation(a netip.Addr) (netip.Prefix, bool) {
	for _, p := range []netip.Prefix{nat64, sixToFour} {
		if p.Contains(a) {
			return p, true
		}
	}
	return n.match(a)
}

// nat64Unwrap reads the IPv4 address inside an address under the NAT64 prefix
// p. The IPv4 address starts right after the prefix and skips bits 64 to 71,
// which RFC 6052 keeps clear. ok is false when a is not what a gateway would
// produce for that IPv4 address, that is when a bit the RFC keeps zero is set.
// Such an address is not a translated address at all, so the caller refuses it
// rather than guess which IPv4 address a gateway might forward it to.
func nat64Unwrap(p netip.Prefix, a netip.Addr) (v4 netip.Addr, ok bool) {
	b := a.As16()
	var o [4]byte
	pos := p.Bits()
	for i := range 32 {
		if pos == 64 {
			pos = 72
		}
		if b[pos/8]&(0x80>>(pos%8)) != 0 {
			o[i/8] |= 0x80 >> (i % 8)
		}
		pos++
	}
	return netip.AddrFrom4(o), nat64Wrap(p, o) == a
}

// nat64Wrap builds the address a gateway with prefix p uses for an IPv4
// address: the prefix, then the IPv4 bits, with everything else zero.
func nat64Wrap(p netip.Prefix, v4 [4]byte) netip.Addr {
	b := p.Addr().As16()
	pos := p.Bits()
	for i := range 32 {
		if pos == 64 {
			pos = 72
		}
		if v4[i/8]&(0x80>>(i%8)) != 0 {
			b[pos/8] |= 0x80 >> (pos % 8)
		}
		pos++
	}
	return netip.AddrFrom16(b)
}
