package authz

import (
	"encoding/binary"
	"math/rand"
	"net/netip"
	"strings"
	"testing"
)

// The lists below are written out by hand, apart from the tables in
// publicaddr.go, so a range dropped or mistyped there is caught here rather
// than copied into the test.

// reserved4 are the IPv4 blocks that must never count as public.
var reserved4 = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.88.99.0/24", "192.168.0.0/16",
	"198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
}

// documentation are the ranges kept public on purpose: the only addresses the
// project's tests and examples are allowed to use.
var documentation = []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"}

// reserved6 are IPv6 blocks that must never count as public. Some lie outside
// 2000::/3 and some inside it.
var reserved6 = []string{
	"::/8", "100::/64", "4000::/2", "5f00::/16", "8000::/1", "fc00::/7", "fe80::/10", "ff00::/8",
	"64:ff9b:1::/48", // NAT64 for local use: cannot be unwrapped, so it is not trusted
	"2001::/23",      // IETF protocol assignments: Teredo, benchmarking, ORCHID
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func inAny(a netip.Addr, prefixes []string) bool {
	for _, s := range prefixes {
		if netip.MustParsePrefix(s).Contains(a) {
			return true
		}
	}
	return false
}

// nat64Of and sixToFourOf wrap an IPv4 address the way a gateway would see it.
func nat64Of(v4 string) netip.Addr {
	b := [16]byte{0x00, 0x64, 0xff, 0x9b}
	a := netip.MustParseAddr(v4).As4()
	copy(b[12:], a[:])
	return netip.AddrFrom16(b)
}

func sixToFourOf(v4 string) netip.Addr {
	b := [16]byte{0x20, 0x02}
	a := netip.MustParseAddr(v4).As4()
	copy(b[2:6], a[:])
	b[15] = 1
	return netip.AddrFrom16(b)
}

// samples returns the first, a middle and the last address of a prefix.
func samples(p netip.Prefix) []netip.Addr {
	first, last := p.Masked().Addr(), lastAddr(p)
	out := []netip.Addr{first, last}
	if first.Next().IsValid() && first.Next() != last {
		out = append(out, first.Next())
	}
	return out
}

func TestEveryReservedIPv4BlockIsRefusedEdgeToEdge(t *testing.T) {
	for _, s := range reserved4 {
		p := netip.MustParsePrefix(s)
		for _, a := range samples(p) {
			if publicAddr(a) {
				t.Errorf("%s (in %s) counted as public", a, s)
			}
			// The same address written as an IPv4-mapped IPv6 address is the
			// same address.
			if m := netip.AddrFrom16(a.As16()); publicAddr(m) {
				t.Errorf("%s (the mapped form of %s) counted as public", m, a)
			}
		}
	}
}

func TestTheAddressesJustOutsideAReservedIPv4BlockArePublic(t *testing.T) {
	// A range that is too wide would swallow its neighbour, so the address on
	// each side of every block is checked. Where two blocks touch (multicast
	// and class E) the neighbour is another reserved address.
	for _, s := range reserved4 {
		p := netip.MustParsePrefix(s)
		for _, n := range []netip.Addr{p.Masked().Addr().Prev(), lastAddr(p).Next()} {
			if !n.IsValid() {
				continue // the edge of the whole address space
			}
			if want := !inAny(n, reserved4); publicAddr(n) != want {
				t.Errorf("%s, next to %s: public = %v, want %v", n, s, !want, want)
			}
		}
	}
}

func TestDocumentationRangesStayPublic(t *testing.T) {
	for _, s := range documentation {
		for _, a := range samples(netip.MustParsePrefix(s)) {
			if !publicAddr(a) {
				t.Errorf("%s (documentation range %s) is refused: %s", a, s, notPublicBecause(a))
			}
		}
	}
	// 3fff::/20 is the newer IPv6 documentation range.
	if a := netip.MustParseAddr("3fff::1"); !publicAddr(a) {
		t.Errorf("%s is refused: %s", a, notPublicBecause(a))
	}
}

// The wrapped forms are recognised by their prefix alone. An address next to the
// prefix must not be unwrapped, or its tail would be read as an IPv4 address it
// does not carry.
func TestOnlyTheExactNAT64And6to4PrefixesAreUnwrapped(t *testing.T) {
	for _, s := range []string{
		"64:ff9b::1:0:c000:20a", // bits 64 to 96 are not zero: not the well-known prefix
		"64:ff9b:0:1::c000:20a", // the same, one group earlier
		"64:ff9a::c000:20a",     // the block before it
		"64:ff9c::c000:20a",     // and the one after
		"64:ff9b:1::c000:20a",   // NAT64 for local use, which cannot be unwrapped
		"0:0:0:1:0:0:c000:20a",  // an IPv4-compatible look-alike
		"2002:c000:20a::1%eth0", // zoned
	} {
		if a := netip.MustParseAddr(s); publicAddr(a) {
			t.Errorf("%s counted as public", s)
		}
	}
	// Ordinary global addresses whose groups happen to look like a loopback
	// address are not 6to4 addresses and are not read as one.
	for _, s := range []string{"2003:7f00:1::1", "3002:7f00:1::1", "2001:7f00:1::1"} {
		if a := netip.MustParseAddr(s); !publicAddr(a) {
			t.Errorf("%s is refused: %s", s, notPublicBecause(a))
		}
	}
	// The ends of the two prefixes carry the IPv4 addresses 0.0.0.0 and
	// 255.255.255.255, neither of which is public.
	for _, s := range []string{
		"64:ff9b::", "64:ff9b::ffff:ffff", "2002::", "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
	} {
		if a := netip.MustParseAddr(s); publicAddr(a) {
			t.Errorf("%s counted as public", s)
		}
	}
}

func TestEveryReservedIPv6BlockIsRefusedEdgeToEdge(t *testing.T) {
	for _, s := range reserved6 {
		for _, a := range samples(netip.MustParsePrefix(s)) {
			if publicAddr(a) {
				t.Errorf("%s (in %s) counted as public", a, s)
			}
		}
	}
}

func TestOnlyGlobalUnicastSpaceIsPublicIPv6(t *testing.T) {
	cases := []struct {
		addr   string
		public bool
	}{
		{"1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false}, // the last address before 2000::/3
		{"4000::", false}, // the first one after
		{"2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff", false}, // the end of 2001::/23
		{"2001:200::", true},                              // the first block after it
		{"2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true}, // the address before 6to4
		{"2003::", true},                                  // and the one after it, which is not 6to4
		{"2001:db8::1", true},
		{"2000::", true}, // the ends of 2000::/3
		{"3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true},
		{"::1", false},
		{"::", false},
		{"::7f00:1", false}, // IPv4-compatible 127.0.0.1
		{"::a00:1", false},  // IPv4-compatible 10.0.0.1
		{"::ffff:0:7f00:1", false},
		{"fe80::1", false},
		{"fd00::1", false},
		{"ff02::1", false},
		{"ff0e::1", false},
	}
	for _, c := range cases {
		a := netip.MustParseAddr(c.addr)
		if got := publicAddr(a); got != c.public {
			t.Errorf("%s: public = %v, want %v (%s)", c.addr, got, c.public, notPublicBecause(a))
		}
	}
}

// A NAT64 or 6to4 address is only as public as the IPv4 address inside it.
func TestWrappedIPv4AddressesAreJudgedByTheAddressInside(t *testing.T) {
	var refused, permitted []string
	for _, s := range reserved4 {
		for _, a := range samples(netip.MustParsePrefix(s)) {
			refused = append(refused, a.String())
		}
	}
	refused = append(refused, "169.254.169.254", "255.255.255.255", "127.0.0.1", "10.0.0.1")
	for _, s := range documentation[:3] {
		for _, a := range samples(netip.MustParsePrefix(s)) {
			permitted = append(permitted, a.String())
		}
	}

	wrap := map[string]func(string) netip.Addr{"NAT64": nat64Of, "6to4": sixToFourOf}
	for form, f := range wrap {
		for _, v4 := range refused {
			if a := f(v4); publicAddr(a) {
				t.Errorf("%s form of %s (%s) counted as public", form, v4, a)
			}
		}
		for _, v4 := range permitted {
			if a := f(v4); !publicAddr(a) {
				t.Errorf("%s form of %s (%s) is refused: %s", form, v4, a, notPublicBecause(a))
			}
		}
	}
}

func TestWrappedAddressesPropertyOverRandomIPv4(t *testing.T) {
	// For any IPv4 address, the mapped, NAT64 and 6to4 spellings must agree
	// with the plain one. A fixed seed keeps the run repeatable.
	r := rand.New(rand.NewSource(20261208)) //nolint:gosec // a repeatable test sequence, not a secret
	for i := 0; i < 20000; i++ {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], r.Uint32())
		v4 := netip.AddrFrom4(b)
		want := publicAddr(v4)
		if inAny(v4, reserved4) == want {
			t.Fatalf("%s: public = %v but the independent list says reserved = %v", v4, want, inAny(v4, reserved4))
		}
		for form, a := range map[string]netip.Addr{
			"mapped": netip.AddrFrom16(v4.As16()), "NAT64": nat64Of(v4.String()), "6to4": sixToFourOf(v4.String()),
		} {
			if got := publicAddr(a); got != want {
				t.Fatalf("%s form of %s (%s): public = %v, plain address = %v", form, v4, a, got, want)
			}
		}
	}
}

func TestZonedAndInvalidAddressesAreNeverPublic(t *testing.T) {
	for _, s := range []string{"fe80::1%eth0", "2001:db8::1%eth0", "::ffff:192.0.2.1%eth0", "64:ff9b::c000:201%eth0"} {
		if a := netip.MustParseAddr(s); publicAddr(a) {
			t.Errorf("%s counted as public", s)
		}
	}
	if publicAddr(netip.Addr{}) {
		t.Error("the zero address counted as public")
	}
	if why := notPublicBecause(netip.Addr{}); why == "" {
		t.Error("an invalid address has no reason")
	}
}

func TestTheReasonSaysWhatTheAddressIs(t *testing.T) {
	cases := []struct {
		addr string
		want []string
	}{
		{"127.0.0.1", []string{"loopback"}},
		{"10.1.2.3", []string{"private"}},
		{"169.254.169.254", []string{"link-local"}},
		{"198.18.0.1", []string{"benchmarking"}},
		{"64:ff9b::a9fe:a9fe", []string{"NAT64", "169.254.169.254", "link-local"}},
		{"2002:7f00:1::1", []string{"6to4", "127.0.0.1", "loopback"}},
		{"::7f00:1", []string{"IPv4-compatible"}},
		{"2001:0:c000:20a::1", []string{"Teredo"}},
		{"4000::1", []string{"2000::/3"}},
		{"fe80::1%eth0", []string{"network interface"}},
	}
	for _, c := range cases {
		why := notPublicBecause(netip.MustParseAddr(c.addr))
		for _, w := range c.want {
			if !strings.Contains(why, w) {
				t.Errorf("%s: reason %q lacks %q", c.addr, why, w)
			}
		}
	}
	if why := notPublicBecause(netip.MustParseAddr("192.0.2.10")); why != "" {
		t.Errorf("a public address has a reason: %q", why)
	}
}

func FuzzPublicAddr(f *testing.F) {
	for _, s := range []string{
		"192.0.2.1", "127.0.0.1", "0.0.0.1", "240.0.0.1", "198.19.255.255", "::1", "::7f00:1", "2001:db8::1",
		"64:ff9b::7f00:1", "64:ff9b::c000:201", "2002:a00:1::1", "2001::1", "fe80::1%eth0", "::ffff:10.0.0.1",
	} {
		f.Add(netip.MustParseAddr(s).String())
	}
	f.Fuzz(func(t *testing.T, s string) {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return
		}
		got := publicAddr(a) // must not panic whatever the input
		if a.Zone() != "" {
			if got {
				t.Fatalf("%s: a zoned address counted as public", a)
			}
			return
		}
		u := a.Unmap()
		if publicAddr(u) != got {
			t.Fatalf("%s and its unmapped form %s disagree", a, u)
		}
		if got && u.Is4() && inAny(u, reserved4) {
			t.Fatalf("%s is in a reserved IPv4 block but counted as public", a)
		}
		// NAT64 and 6to4 addresses are judged by the IPv4 address inside, so
		// the IPv6 rules apply to everything else.
		wrapped := inAny(u, []string{"64:ff9b::/96", "2002::/16"})
		if got && u.Is6() && !wrapped && inAny(u, reserved6) {
			t.Fatalf("%s is in a reserved IPv6 block but counted as public", a)
		}
		if got && u.Is6() && !wrapped && !inAny(u, []string{"2000::/3"}) {
			t.Fatalf("%s is outside 2000::/3 but counted as public", a)
		}
		// Wrapping an address in NAT64 or 6to4 must not change the verdict.
		if u.Is4() {
			if publicAddr(nat64Of(u.String())) != got || publicAddr(sixToFourOf(u.String())) != got {
				t.Fatalf("%s: a wrapped form disagrees with the plain address", u)
			}
		}
	})
}

// Addresses under a declared prefix are as public as the IPv4 address inside.
func TestDeclaredPrefixesFollowTheIPv4AddressInside(t *testing.T) {
	r := rand.New(rand.NewSource(20261210)) //nolint:gosec // a repeatable test sequence, not a secret
	for _, prefix := range nat64Examples {
		n := mustNAT64(t, prefix)
		// Every reserved block, edge to edge, and the documentation ranges.
		var v4s []netip.Addr
		for _, s := range reserved4 {
			v4s = append(v4s, samples(netip.MustParsePrefix(s))...)
		}
		for _, s := range documentation[:3] {
			v4s = append(v4s, samples(netip.MustParsePrefix(s))...)
		}
		for range 2000 {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], r.Uint32())
			v4s = append(v4s, netip.AddrFrom4(b))
		}
		for _, v4 := range v4s {
			a := translated(prefix, v4.String())
			want := !inAny(v4, reserved4)
			if got := notPublicVia(a, n) == ""; got != want {
				t.Fatalf("%s (%s under %s): public = %v, want %v (%s)", a, v4, prefix, got, want, notPublicVia(a, n))
			}
		}
	}
}

// With nothing declared, the prefixes of a network are ordinary addresses, and
// declaring them only ever makes the answer stricter, except for the space RFC
// 8215 sets aside for use inside one network, which the operator opens by hand.
func TestDeclaringAPrefixOnlyMakesTheCheckStricter(t *testing.T) {
	r := rand.New(rand.NewSource(20261211)) //nolint:gosec // a repeatable test sequence, not a secret
	for _, prefix := range nat64Examples {
		p := netip.MustParsePrefix(prefix)
		n := mustNAT64(t, prefix)
		local := localNAT64.Contains(p.Addr())
		for range 3000 {
			// An address anywhere under the prefix, whether or not it is one a
			// gateway would produce.
			b := p.Addr().As16()
			_, _ = r.Read(b[p.Bits()/8:])
			a := netip.AddrFrom16(b)
			if !p.Contains(a) {
				t.Fatalf("%s is not under %s", a, p)
			}
			declaredPublic := notPublicVia(a, n) == ""
			if local {
				if publicAddr(a) {
					t.Fatalf("%s, in the local-use block, is public with nothing declared", a)
				}
				continue
			}
			if declaredPublic && !publicAddr(a) {
				t.Fatalf("declaring %s made %s public (%s)", prefix, a, notPublicBecause(a))
			}
		}
	}
}

// Declaring a prefix opens only that prefix. Anything else in the local-use
// block stays refused.
func TestOnlyTheDeclaredPartOfTheLocalUseBlockIsOpened(t *testing.T) {
	r := rand.New(rand.NewSource(20261212)) //nolint:gosec // a repeatable test sequence, not a secret
	n := mustNAT64(t, "64:ff9b:1:1::/64")
	p := netip.MustParsePrefix("64:ff9b:1:1::/64")
	for range 5000 {
		b := localNAT64.Addr().As16()
		_, _ = r.Read(b[6:])
		a := netip.AddrFrom16(b)
		if !p.Contains(a) && notPublicVia(a, n) == "" {
			t.Fatalf("%s, outside the declared prefix, counted as public", a)
		}
	}
	for _, s := range []string{"64:ff9b:1::c000:20a", "64:ff9b:1:0::c000:20a", "64:ff9b:1:2:0:c0:2:2100", "64:ff9b:1:1:ffff:ffff:ffff:ffff"} {
		if notPublicVia(netip.MustParseAddr(s), n) == "" {
			t.Errorf("%s counted as public", s)
		}
	}
}

func TestDeclaredPrefixesLeaveEveryOtherAddressAlone(t *testing.T) {
	r := rand.New(rand.NewSource(20261213)) //nolint:gosec // a repeatable test sequence, not a secret
	n := mustNAT64(t, "2001:db8:64::/96", "2001:db8:122::/48", "2001:db8:222:344::/64", "64:ff9b:1::/96")
	for range 20000 {
		var b [16]byte
		_, _ = r.Read(b[:])
		switch r.Intn(4) { // push some of them into the spaces worth probing
		case 0:
			copy(b[:], []byte{0x20, 0x01, 0x0d, 0xb8, 0x00, 0x60 + b[6]&7})
		case 1:
			copy(b[:], []byte{0x00, 0x64, 0xff, 0x9b, 0x00, b[6] % 3})
		case 2:
			b[0] = 0x20 | b[0]&0x1f
		}
		a := netip.AddrFrom16(b)
		if _, under := n.match(a); under {
			continue
		}
		if notPublicVia(a, n) != notPublicBecause(a) {
			t.Fatalf("%s: %q with the prefixes, %q without", a, notPublicVia(a, n), notPublicBecause(a))
		}
	}
	// IPv4, mapped and zoned addresses are never under an IPv6 prefix.
	for _, s := range []string{"192.0.2.1", "10.0.0.1", "::ffff:10.0.0.1", "::ffff:192.0.2.1", "fe80::1%eth0", "2001:db8:64::a00:1%eth0"} {
		a := netip.MustParseAddr(s)
		if notPublicVia(a, n) != notPublicBecause(a) && a.Zone() == "" {
			t.Errorf("%s changed", s)
		}
		if a.Zone() != "" && notPublicVia(a, n) == "" {
			t.Errorf("%s, a zoned address, counted as public", s)
		}
	}
}

func TestTheReasonNamesTheDeclaredPrefix(t *testing.T) {
	n := mustNAT64(t, "2001:db8:64::/96", "2001:db8:122:344::/64")
	cases := []struct {
		addr string
		want []string
	}{
		{"2001:db8:64::a9fe:a9fe", []string{"NAT64", "2001:db8:64::/96", "169.254.169.254", "link-local"}},
		{"2001:db8:64::7f00:1", []string{"127.0.0.1", "loopback"}},
		{"2001:db8:122:344:7f:0:100:0", []string{"2001:db8:122:344::/64", "127.0.0.1", "loopback"}},
		{"2001:db8:122:344:ff7f:0:100:0", []string{"2001:db8:122:344::/64", "must be zero"}},
	}
	for _, c := range cases {
		why := notPublicVia(netip.MustParseAddr(c.addr), n)
		for _, w := range c.want {
			if !strings.Contains(why, w) {
				t.Errorf("%s: reason %q lacks %q", c.addr, why, w)
			}
		}
	}
}

func FuzzPublicAddrWithDeclaredPrefixes(f *testing.F) {
	n := mustNAT64(f, "2001:db8:64::/96", "2001:db8:122::/48", "2001:db8:222:344::/64", "64:ff9b:1::/96", "2001:db8:300::/40")
	for _, s := range []string{
		"2001:db8:64::a00:1", "2001:db8:64::c000:20a", "2001:db8:122:0:a:0:100:0", "2001:db8:222:344:7f:0:100:0",
		"64:ff9b:1::7f00:1", "64:ff9b:1::c000:201", "2001:db8:300::", "2001:db8:1::1", "192.0.2.1", "fe80::1%eth0",
	} {
		f.Add(netip.MustParseAddr(s).String())
	}
	f.Fuzz(func(t *testing.T, s string) {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return
		}
		got := notPublicVia(a, n) == "" // must not panic whatever the input
		if a.Zone() != "" {
			if got {
				t.Fatalf("%s: a zoned address counted as public", a)
			}
			return
		}
		u := a.Unmap()
		if (notPublicVia(u, n) == "") != got {
			t.Fatalf("%s and its unmapped form %s disagree", a, u)
		}
		p, under := n.match(u)
		if !under {
			if got != publicAddr(a) {
				t.Fatalf("%s is under no declared prefix, yet declaring prefixes changed the verdict", a)
			}
			return
		}
		// Under a declared prefix the verdict is the IPv4 address inside, and an
		// address that is not in the form a gateway produces is never public.
		v4, wellFormed := nat64Unwrap(p, u)
		if got && (!wellFormed || inAny(v4, reserved4)) {
			t.Fatalf("%s, under %s, counted as public (inside: %s, well formed: %v)", a, p, v4, wellFormed)
		}
		if !got && wellFormed && !inAny(v4, reserved4) {
			t.Fatalf("%s, under %s, was refused though the address inside, %s, is public: %s", a, p, v4, notPublicVia(a, n))
		}
	})
}
