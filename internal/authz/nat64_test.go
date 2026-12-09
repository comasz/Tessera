package authz

import (
	"encoding/binary"
	"math/rand"
	"net/netip"
	"strings"
	"testing"
)

// rfc6052 is the layout of RFC 6052 section 2.2 written out byte by byte, apart
// from the bit-walking code in nat64.go, so a mistake in one is caught by the
// other. For each prefix length it lists the bytes of the address that hold the
// four IPv4 octets. Byte 8 (bits 64 to 71) is always skipped.
var rfc6052 = map[int][4]int{
	32: {4, 5, 6, 7},
	40: {5, 6, 7, 9},
	48: {6, 7, 9, 10},
	56: {7, 9, 10, 11},
	64: {9, 10, 11, 12},
	96: {12, 13, 14, 15},
}

// translated builds the address a gateway with the prefix produces for v4.
func translated(prefix, v4 string) netip.Addr {
	p := netip.MustParsePrefix(prefix)
	b := p.Addr().As16()
	o := netip.MustParseAddr(v4).As4()
	for i, at := range rfc6052[p.Bits()] {
		b[at] = o[i]
	}
	return netip.AddrFrom16(b)
}

// The six prefixes the RFC itself uses in its examples, one per length, and two
// of the space set aside for use inside one network.
var nat64Examples = []string{
	"2001:db8::/32",
	"2001:db8:100::/40",
	"2001:db8:122::/48",
	"2001:db8:122:300::/56",
	"2001:db8:122:344::/64",
	"2001:db8:122:344::/96",
	"64:ff9b:1::/48",
	"64:ff9b:1:1::/64",
	"64:ff9b:1::/96",
}

func mustNAT64(t testing.TB, entries ...string) NAT64Prefixes {
	t.Helper()
	n, err := ParseNAT64Prefixes(entries)
	if err != nil {
		t.Fatalf("%v: %v", entries, err)
	}
	return n
}

func TestEveryRFC6052LengthIsAccepted(t *testing.T) {
	for _, s := range nat64Examples {
		n := mustNAT64(t, s)
		if got := n.Prefixes(); len(got) != 1 || got[0] != netip.MustParsePrefix(s) {
			t.Errorf("%s: got %v", s, got)
		}
	}
}

func TestNothingIsDeclaredByDefault(t *testing.T) {
	var zero NAT64Prefixes
	if len(zero.Prefixes()) != 0 || zero.String() != "none" {
		t.Fatalf("the zero value declares %v", zero)
	}
	for _, in := range [][]string{nil, {}} {
		n, err := ParseNAT64Prefixes(in)
		if err != nil || len(n.Prefixes()) != 0 {
			t.Fatalf("%v: %v, %v", in, n, err)
		}
	}
	// An empty declaration recognises nothing: an address under a prefix that
	// was never declared is an ordinary one.
	if _, ok := zero.match(netip.MustParseAddr("2001:db8:64::a00:1")); ok {
		t.Fatal("an address matched a prefix nobody declared")
	}
}

func TestNAT64PrefixesAreRefusedWithAReason(t *testing.T) {
	tests := []struct {
		entry string
		why   string // part of the message the operator should see
	}{
		{"", "not a valid prefix"},
		{"   ", "not a valid prefix"},
		{"nat64", "not a valid prefix"},
		{"2001:db8:64::", "not a valid prefix"}, // an address, not a prefix
		{"2001:db8:64::/", "not a valid prefix"},
		{"2001:db8:64::%eth0/96", "not a valid prefix"},
		{"2001:db8:64::/96/96", "not a valid prefix"},

		{"192.0.2.0/24", "IPv6"},
		{"::ffff:192.0.2.0/120", "IPv6"},

		// Only the lengths RFC 6052 defines place the IPv4 address anywhere.
		{"2001:db8::/16", "RFC 6052"},
		{"2001:db8::/24", "RFC 6052"},
		{"2001:db8::/33", "RFC 6052"},
		{"2001:db8::/80", "RFC 6052"},
		{"2001:db8::/95", "RFC 6052"},
		{"2001:db8::/97", "RFC 6052"},
		{"2001:db8::/112", "RFC 6052"},
		{"2001:db8::/128", "RFC 6052"},
		{"2001:db8::/0", "RFC 6052"},

		// A stray bit is a typo, not a different prefix.
		{"2001:db8::1/96", "did you mean 2001:db8::/96"},
		{"2001:db8:1::/32", "did you mean 2001:db8::/32"},
		{"2001:db8:64::1/96", "did you mean 2001:db8:64::/96"},
		{"64:ff9b:1::/40", "did you mean 64:ff9b::/40"},

		// The two prefixes that are always recognised.
		{"64:ff9b::/96", "well-known"},
		{"64:ff9b::/32", "well-known"}, // holds it
		{"2002:c000::/32", "6to4"},
		{"2002::/32", "6to4"},

		// Address space that is refused today must not become judged by
		// whatever the bits inside it say.
		{"::/32", "2000::/3"},
		{"0:0:1::/48", "2000::/3"},
		{"100::/64", "2000::/3"},
		{"fd00:64::/48", "2000::/3"},
		{"fc00::/32", "2000::/3"},
		{"fe80::/64", "2000::/3"},
		{"ff00::/32", "2000::/3"},
		{"4000::/32", "2000::/3"},
		{"1fff:ffff::/32", "2000::/3"}, // the block just under 2000::/3
		{"64:ff9a:1::/48", "2000::/3"}, // next to the local-use block
		{"64:ff9c:1::/48", "2000::/3"},
		{"64:ff9b::/40", "well-known"}, // wider than the local-use block, and holds the well-known prefix
		{"64:ff9b:1::/47", "RFC 6052"},
		{"64:ff9b:2::/48", "64:ff9b:1::/48"},

		// Protocol assignments inside 2000::/3.
		{"2001::/32", "2001::/23"}, // Teredo
		{"2001:2::/48", "2001::/23"},
		{"2001:1::/32", "2001::/23"},
		{"2001:1ff::/48", "2001::/23"}, // the last block of 2001::/23
	}
	for _, tc := range tests {
		_, err := ParseNAT64Prefixes([]string{tc.entry})
		if err == nil {
			t.Errorf("%q was accepted", tc.entry)
			continue
		}
		if !strings.Contains(err.Error(), tc.why) {
			t.Errorf("%q: %q does not mention %q", tc.entry, err, tc.why)
		}
	}
}

func TestPrefixesNextToTheForbiddenSpaceAreAccepted(t *testing.T) {
	// A forbidden range that is drawn too wide would take its neighbours with
	// it, so the blocks on each side are checked.
	for _, s := range []string{
		"2001:200::/32",       // the block after 2001::/23
		"2001:ffff::/32",      // the last one before 6to4
		"2003::/32",           // the first one after 6to4
		"2000::/32",           // the start of 2000::/3
		"3fff:ffff::/32",      // its end
		"2001:db8::/32",       // the documentation range
		"64:ff9b:1:ffff::/64", // the end of the local-use block
	} {
		if _, err := ParseNAT64Prefixes([]string{s}); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
}

func TestDeclaredPrefixesMayNotOverlap(t *testing.T) {
	for _, tc := range [][]string{
		{"2001:db8:64::/96", "2001:db8:64::/96"}, // twice
		{"2001:db8::/32", "2001:db8:64::/96"},    // one inside the other
		{"2001:db8:64::/96", "2001:db8::/32"},    // either way round
		{"2001:db8:122::/48", "2001:db8:122:344::/64"},
		{"64:ff9b:1::/48", "64:ff9b:1:1::/64"},
	} {
		_, err := ParseNAT64Prefixes(tc)
		if err == nil || !strings.Contains(err.Error(), "overlaps") {
			t.Errorf("%v: %v", tc, err)
		}
	}
	// Neighbours are not overlaps.
	mustNAT64(t, "2001:db8:64::/96", "2001:db8:65::/96", "2001:db8:63::/96")
	mustNAT64(t, "2001:db8::/32", "2001:db9::/32")
}

func TestTheListHasACeiling(t *testing.T) {
	var many []string
	for i := range maxNAT64Prefixes {
		many = append(many, netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, byte(i)}), 64).String())
	}
	mustNAT64(t, many...)
	many = append(many, "2001:db8:ff::/64")
	if _, err := ParseNAT64Prefixes(many); err == nil {
		t.Fatalf("%d prefixes were accepted", len(many))
	}
}

func TestAFailedListDeclaresNothing(t *testing.T) {
	n, err := ParseNAT64Prefixes([]string{"2001:db8:64::/96", "fe80::/64"})
	if err == nil {
		t.Fatal("a bad entry was accepted")
	}
	if len(n.Prefixes()) != 0 {
		t.Fatalf("the good entry survived the bad one: %v", n)
	}
}

func TestEntriesAreTrimmed(t *testing.T) {
	n := mustNAT64(t, "  2001:db8:64::/96\t")
	if got := n.String(); got != "2001:db8:64::/96" {
		t.Fatal(got)
	}
}

func TestPrefixesReturnsACopy(t *testing.T) {
	n := mustNAT64(t, "2001:db8:64::/96")
	n.Prefixes()[0] = netip.MustParsePrefix("2001:db8::/32")
	if got := n.String(); got != "2001:db8:64::/96" {
		t.Fatalf("a caller changed the list: %s", got)
	}
}

func TestEqualIgnoresOrderButNotContent(t *testing.T) {
	ab := mustNAT64(t, "2001:db8:a::/96", "2001:db8:b::/96")
	ba := mustNAT64(t, "2001:db8:b::/96", "2001:db8:a::/96")
	a := mustNAT64(t, "2001:db8:a::/96")
	c := mustNAT64(t, "2001:db8:a::/96", "2001:db8:c::/96")
	var none NAT64Prefixes
	for _, tc := range []struct {
		x, y NAT64Prefixes
		want bool
	}{
		{ab, ba, true}, {ab, ab, true}, {none, none, true}, {none, mustNAT64(t), true},
		{ab, a, false}, {a, ab, false}, {ab, c, false}, {c, ab, false}, {none, a, false}, {a, none, false},
		// The same address range at another length is another prefix.
		{mustNAT64(t, "2001:db8::/32"), mustNAT64(t, "2001:db8::/40"), false},
	} {
		if got := tc.x.Equal(tc.y); got != tc.want {
			t.Errorf("%v vs %v: %v, want %v", tc.x, tc.y, got, tc.want)
		}
	}
}

// The examples of RFC 6052 section 2.4: the address 192.0.2.33 under each of the
// six prefix lengths. They are copied from the RFC, not computed.
func TestTheRFC6052ExamplesUnwrap(t *testing.T) {
	for _, tc := range []struct{ prefix, addr string }{
		{"2001:db8::/32", "2001:db8:c000:221::"},
		{"2001:db8:100::/40", "2001:db8:1c0:2:21::"},
		{"2001:db8:122::/48", "2001:db8:122:c000:2:2100::"},
		{"2001:db8:122:300::/56", "2001:db8:122:3c0:0:221::"},
		{"2001:db8:122:344::/64", "2001:db8:122:344:c0:2:2100:0"},
		{"2001:db8:122:344::/96", "2001:db8:122:344::c000:221"},
	} {
		p, a := netip.MustParsePrefix(tc.prefix), netip.MustParseAddr(tc.addr)
		v4, ok := nat64Unwrap(p, a)
		if !ok || v4 != netip.MustParseAddr("192.0.2.33") {
			t.Errorf("%s under %s: got %s, ok=%v", a, p, v4, ok)
		}
		if got := nat64Wrap(p, [4]byte{192, 0, 2, 33}); got != a {
			t.Errorf("wrapping 192.0.2.33 under %s: got %s, want %s", p, got, a)
		}
		// And the independent layout above agrees with the RFC.
		if got := translated(tc.prefix, "192.0.2.33"); got != a {
			t.Errorf("the test layout gives %s under %s, want %s", got, p, a)
		}
	}
}

func TestUnwrapAgreesWithTheLayoutForAnyIPv4Address(t *testing.T) {
	r := rand.New(rand.NewSource(20261209)) //nolint:gosec // a repeatable test sequence, not a secret
	for _, prefix := range nat64Examples {
		p := netip.MustParsePrefix(prefix)
		for range 3000 {
			var o [4]byte
			binary.BigEndian.PutUint32(o[:], r.Uint32())
			want := netip.AddrFrom4(o)
			a := translated(prefix, want.String())
			if !p.Contains(a) {
				t.Fatalf("%s is not under %s", a, p)
			}
			got, ok := nat64Unwrap(p, a)
			if !ok || got != want {
				t.Fatalf("%s under %s: got %s, ok=%v, want %s", a, p, got, ok, want)
			}
			if w := nat64Wrap(p, o); w != a {
				t.Fatalf("wrapping %s under %s: got %s, want %s", want, p, w, a)
			}
		}
	}
}

func TestUnwrapCoversTheEndsOfTheAddressSpace(t *testing.T) {
	for _, prefix := range nat64Examples {
		p := netip.MustParsePrefix(prefix)
		for _, v4 := range []string{"0.0.0.0", "255.255.255.255", "128.0.0.1", "1.2.3.4", "4.3.2.1", "127.0.0.1", "10.0.0.1", "169.254.169.254"} {
			a := translated(prefix, v4)
			got, ok := nat64Unwrap(p, a)
			if !ok || got.String() != v4 {
				t.Errorf("%s under %s: got %s, ok=%v, want %s", a, p, got, ok, v4)
			}
		}
	}
}

// A gateway keeps bits 64 to 71 and everything after the IPv4 address at zero.
// An address under the prefix that sets one of them is not something a gateway
// produces, so it is not read as a translated address.
func TestAnAddressWithReservedBitsSetIsNotATranslatedAddress(t *testing.T) {
	for _, prefix := range nat64Examples {
		p := netip.MustParsePrefix(prefix)
		if p.Bits() == 96 {
			continue // every bit after the prefix belongs to the IPv4 address
		}
		used := map[int]bool{}
		for _, at := range rfc6052[p.Bits()] {
			used[at] = true
		}
		base := translated(prefix, "192.0.2.33").As16()
		checked := 0
		// Every prefix length is a whole number of bytes, so each byte after the
		// prefix either holds an IPv4 octet or is reserved.
		for i := p.Bits() / 8; i < 16; i++ {
			if used[i] {
				continue
			}
			for bit := byte(0x80); bit != 0; bit >>= 1 {
				b := base
				b[i] |= bit
				a := netip.AddrFrom16(b)
				if !p.Contains(a) {
					t.Fatalf("%s is not under %s", a, p)
				}
				if _, ok := nat64Unwrap(p, a); ok {
					t.Errorf("%s under %s (byte %d, bit %#x set) was read as a translated address", a, p, i, bit)
				}
				checked++
			}
		}
		if want := (16 - p.Bits()/8 - 4) * 8; checked != want {
			t.Errorf("%s: checked %d reserved bits, want %d", p, checked, want)
		}
	}
}

func TestMatchFindsOnlyAddressesUnderADeclaredPrefix(t *testing.T) {
	for _, prefix := range nat64Examples {
		p := netip.MustParsePrefix(prefix)
		n := mustNAT64(t, prefix)
		for _, a := range samples(p) {
			if got, ok := n.match(a); !ok || got != p {
				t.Errorf("%s under %s: %v, %v", a, p, got, ok)
			}
		}
		for _, a := range []netip.Addr{p.Masked().Addr().Prev(), lastAddr(p).Next()} {
			if !a.IsValid() {
				continue
			}
			if _, ok := n.match(a); ok {
				t.Errorf("%s, next to %s, matched it", a, p)
			}
		}
	}
	n := mustNAT64(t, "2001:db8:64::/96")
	// An IPv4 address, a mapped one and a zoned one are never under it.
	for _, s := range []string{"192.0.2.1", "::ffff:192.0.2.1", "2001:db8:64::c000:201%eth0", ""} {
		a, _ := netip.ParseAddr(s)
		if _, ok := n.match(a); ok {
			t.Errorf("%q matched", s)
		}
	}
}

func TestTranslationNamesTheCoveringPrefix(t *testing.T) {
	n := mustNAT64(t, "2001:db8:64::/96", "2001:db8:122::/48")
	for _, tc := range []struct {
		addr, want string
	}{
		{"64:ff9b::a00:1", "64:ff9b::/96"},
		{"2002:a00:1::1", "2002::/16"},
		{"2001:db8:64::a00:1", "2001:db8:64::/96"},
		{"2001:db8:122:0:a:0:100:0", "2001:db8:122::/48"},
		{"2001:db8:64:1::1", ""},
		{"2001:db8::1", ""},
		{"64:ff9b:1::a00:1", ""}, // not declared
	} {
		got, ok := n.translation(netip.MustParseAddr(tc.addr))
		if tc.want == "" {
			if ok {
				t.Errorf("%s: %s", tc.addr, got)
			}
			continue
		}
		if !ok || got != netip.MustParsePrefix(tc.want) {
			t.Errorf("%s: got %s, %v, want %s", tc.addr, got, ok, tc.want)
		}
	}
}

func TestWithinNeedsTheWholePrefixInsideNotJustItsStart(t *testing.T) {
	outer := netip.MustParsePrefix("64:ff9b:1::/48")
	for _, tc := range []struct {
		p    string
		want bool
	}{
		{"64:ff9b:1::/48", true},
		{"64:ff9b:1::/64", true},
		{"64:ff9b:1:ffff::/64", true},
		{"64:ff9b:1::/32", false}, // starts inside, but reaches far outside
		{"64:ff9b:1::/40", false},
		{"64:ff9b:2::/48", false},
		{"64:ff9b::/48", false},
		{"2001:db8::/32", false},
	} {
		if got := within(netip.MustParsePrefix(tc.p), outer); got != tc.want {
			t.Errorf("within(%s, %s) = %v, want %v", tc.p, outer, got, tc.want)
		}
	}
}
