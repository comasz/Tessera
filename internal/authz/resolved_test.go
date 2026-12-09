package authz

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func addrs(t *testing.T, ss ...string) []netip.Addr {
	t.Helper()
	var out []netip.Addr
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}
	return out
}

func TestCheckResolved(t *testing.T) {
	sc, err := ParseScope([]string{"app.example.com", "10.0.0.0/30"}, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		host  string
		addrs []string
		ok    bool
	}{
		{"public v4", "app.example.com", []string{"192.0.2.10"}, true},
		{"public v6", "app.example.com", []string{"2001:db8::1"}, true},
		{"loopback", "app.example.com", []string{"127.0.0.1"}, false},
		{"private not named", "app.example.com", []string{"192.168.1.1"}, false},
		{"private named in scope", "app.example.com", []string{"10.0.0.2"}, true},
		{"mixed answer", "app.example.com", []string{"192.0.2.10", "169.254.169.254"}, false},
		{"cgnat", "app.example.com", []string{"100.64.0.1"}, false},
		{"v4-mapped loopback", "app.example.com", []string{"::ffff:127.0.0.1"}, false},
		{"unspecified", "app.example.com", []string{"0.0.0.0"}, false},
		{"v6 ula", "app.example.com", []string{"fd00::1"}, false},
		{"host not in scope", "other.example.com", []string{"192.0.2.10"}, false},
		{"empty", "app.example.com", nil, false},

		// Special-purpose space that used to count as public.
		{"this network", "app.example.com", []string{"0.0.0.1"}, false},
		{"IETF protocol assignments", "app.example.com", []string{"192.0.0.8"}, false},
		{"benchmarking", "app.example.com", []string{"198.18.0.1"}, false},
		{"class E", "app.example.com", []string{"240.0.0.1"}, false},
		{"broadcast", "app.example.com", []string{"255.255.255.255"}, false},
		{"IPv4-compatible loopback", "app.example.com", []string{"::7f00:1"}, false},
		{"discard-only", "app.example.com", []string{"100::1"}, false},
		{"unassigned space", "app.example.com", []string{"4000::1"}, false},
		{"Teredo", "app.example.com", []string{"2001:0:c000:20a::1"}, false},

		// Addresses that carry an IPv4 address are judged by it.
		{"NAT64 loopback", "app.example.com", []string{"64:ff9b::7f00:1"}, false},
		{"NAT64 cloud metadata", "app.example.com", []string{"64:ff9b::a9fe:a9fe"}, false},
		{"NAT64 private", "app.example.com", []string{"64:ff9b::a00:1"}, false},
		{"6to4 loopback", "app.example.com", []string{"2002:7f00:1::1"}, false},
		{"6to4 private", "app.example.com", []string{"2002:a00:1::1"}, false},
		{"NAT64 public", "app.example.com", []string{"64:ff9b::c000:20a"}, true}, // 192.0.2.10
		{"6to4 public", "app.example.com", []string{"2002:c000:20a::1"}, true},   // 192.0.2.10
		{"public then NAT64 loopback", "app.example.com", []string{"192.0.2.10", "64:ff9b::7f00:1"}, false},
		{"NAT64 loopback then public", "app.example.com", []string{"64:ff9b::7f00:1", "192.0.2.10"}, false},
		{"documentation ranges", "app.example.com", []string{"198.51.100.7", "203.0.113.9", "2001:db8::7"}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := sc.CheckResolved(tc.host, addrs(t, tc.addrs...), NAT64Prefixes{})
			if (err == nil) != tc.ok {
				t.Fatalf("ok=%v, err=%v", tc.ok, err)
			}
			if err != nil && !errors.Is(err, ErrAddressNotPermitted) {
				t.Fatalf("a refusal must wrap ErrAddressNotPermitted, got %v", err)
			}
		})
	}
}

func TestAWarrantCanNameAnAddressThatIsNotPublic(t *testing.T) {
	// Naming an address or range in the warrant is the one way to permit it,
	// and it permits exactly what it names.
	tests := []struct {
		name  string
		scope []string
		addr  string
		ok    bool
	}{
		{"inside a named range", []string{"198.18.0.0/24"}, "198.18.0.7", true},
		{"just outside the named range", []string{"198.18.0.0/24"}, "198.18.1.7", false},
		{"a named address", []string{"240.0.0.1"}, "240.0.0.1", true},
		{"its neighbour", []string{"240.0.0.1"}, "240.0.0.2", false},
		{"a named NAT64 address, as written", []string{"64:ff9b::7f00:1"}, "64:ff9b::7f00:1", true},
		{"another NAT64 address", []string{"64:ff9b::7f00:1"}, "64:ff9b::7f00:2", false},
		// The warrant names 127.0.0.1, not a gateway address that leads to it,
		// so the wrapped form is not covered.
		{"NAT64 form of a named IPv4 address", []string{"127.0.0.1"}, "64:ff9b::7f00:1", false},
		{"6to4 form of a named IPv4 address", []string{"127.0.0.1"}, "2002:7f00:1::1", false},
		{"NAT64 form of a named private range", []string{"10.0.0.0/30"}, "64:ff9b::a00:2", false},
		// And the other way round: naming a wrapped address does not name the
		// IPv4 address inside it.
		{"IPv4 address inside a named NAT64 address", []string{"64:ff9b::7f00:1"}, "127.0.0.1", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sc, err := ParseScope(append([]string{"app.example.com"}, tc.scope...), DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			err = sc.CheckResolved("app.example.com", addrs(t, tc.addr), NAT64Prefixes{})
			if (err == nil) != tc.ok {
				t.Fatalf("ok=%v, err=%v", tc.ok, err)
			}
		})
	}
}

func TestARefusalSaysWhyTheAddressIsNotPublic(t *testing.T) {
	sc, err := ParseScope([]string{"app.example.com"}, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	err = sc.CheckResolved("app.example.com", addrs(t, "192.0.2.10", "64:ff9b::a9fe:a9fe"), NAT64Prefixes{})
	if !errors.Is(err, ErrAddressNotPermitted) {
		t.Fatalf("got %v", err)
	}
	for _, want := range []string{"app.example.com", "64:ff9b::a9fe:a9fe", "NAT64", "169.254.169.254", "link-local"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal %q does not mention %q", err, want)
		}
	}
	// The address that was fine is not blamed.
	if strings.Contains(err.Error(), "192.0.2.10") {
		t.Errorf("the refusal blames the wrong address: %q", err)
	}
}

// The declared prefixes used below. 2001:db8:64::/96 is the shape most networks
// have (a /96, which puts the IPv4 address in the last 32 bits), the /48 and
// /64 ones put it elsewhere, and the last is RFC 8215's space for use inside
// one network, which is refused until it is declared.
var declared = []string{"2001:db8:64::/96", "2001:db8:122::/48", "2001:db8:222:344::/64", "64:ff9b:1::/96"}

func TestAnAddressUnderADeclaredPrefixIsJudgedByTheIPv4AddressInside(t *testing.T) {
	sc, err := ParseScope([]string{"app.example.com"}, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	// 127.0.0.1, 169.254.169.254, 10.0.0.1 and 100.64.0.1 are refused, and
	// 192.0.2.10 is fine, under every declared prefix.
	for _, prefix := range []string{"2001:db8:64::/96", "2001:db8:122::/48", "2001:db8:122:344::/64", "64:ff9b:1::/96", "2001:db8::/32"} {
		n := mustNAT64(t, prefix)
		for _, v4 := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.1", "100.64.0.1", "0.0.0.0", "255.255.255.255", "198.18.0.1"} {
			a := translated(prefix, v4)
			err := sc.CheckResolved("app.example.com", []netip.Addr{a}, n)
			if !errors.Is(err, ErrAddressNotPermitted) {
				t.Errorf("%s (%s under %s) was not refused: %v", a, v4, prefix, err)
			}
		}
		for _, v4 := range []string{"192.0.2.10", "198.51.100.7", "203.0.113.9"} {
			a := translated(prefix, v4)
			if err := sc.CheckResolved("app.example.com", []netip.Addr{a}, n); err != nil {
				t.Errorf("%s (%s under %s) was refused: %v", a, v4, prefix, err)
			}
		}
	}
}

func TestDeclaringAPrefixDoesNotChangeTheAnswerForOtherAddresses(t *testing.T) {
	sc, err := ParseScope([]string{"app.example.com"}, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	n := mustNAT64(t, declared...)
	for _, s := range []string{
		"192.0.2.10", "127.0.0.1", "10.0.0.1", "2001:db8::1", "2001:db8:64:1::a00:1", "2001:db8:63::a00:1",
		"2001:db8:65::a00:1", "2001:db8:123::a00:1", "2001:db8:121:ffff::a00:1", "64:ff9b:2::a00:1", "64:ff9b::a00:1",
		"64:ff9b::c000:20a", "2002:a00:1::1", "2002:c000:20a::1", "fd00::1", "::1", "4000::1", "2001::1",
		"::ffff:10.0.0.1", "::ffff:192.0.2.10",
	} {
		a := netip.MustParseAddr(s)
		with := sc.CheckResolved("app.example.com", []netip.Addr{a}, n)
		without := sc.CheckResolved("app.example.com", []netip.Addr{a}, NAT64Prefixes{})
		if (with == nil) != (without == nil) {
			t.Errorf("%s: with the prefixes %v, without %v", s, with, without)
		}
	}
}

// Without a declaration an address under a network-specific prefix is an
// ordinary one. This is the gap the declaration closes, and it is pinned so a
// change to the default is a decision, not an accident.
func TestUndeclaredNetworkPrefixesAreOrdinaryAddresses(t *testing.T) {
	sc, err := ParseScope([]string{"app.example.com"}, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"2001:db8:64::a00:1", "2001:db8:64::7f00:1", "2001:db8:122:0:a:0:100:0"} {
		if err := sc.CheckResolved("app.example.com", addrs(t, s), NAT64Prefixes{}); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	// The local-use block is refused unless it is declared.
	for _, s := range []string{"64:ff9b:1::c000:20a", "64:ff9b:1::a00:1"} {
		if err := sc.CheckResolved("app.example.com", addrs(t, s), NAT64Prefixes{}); err == nil {
			t.Errorf("%s was permitted with no declaration", s)
		}
	}
}

func TestADeclaredLocalUsePrefixPermitsOnlyAPublicIPv4AddressInside(t *testing.T) {
	sc, err := ParseScope([]string{"app.example.com"}, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	n := mustNAT64(t, "64:ff9b:1::/96")
	for s, ok := range map[string]bool{
		"64:ff9b:1::c000:20a":  true,  // 192.0.2.10
		"64:ff9b:1::a00:1":     false, // 10.0.0.1
		"64:ff9b:1::7f00:1":    false,
		"64:ff9b:1::a9fe:a9fe": false,
		// Only the declared /96 is opened, not the rest of the /48.
		"64:ff9b:1:0:1::c000:20a": false,
		"64:ff9b:1:1::c000:20a":   false,
	} {
		err := sc.CheckResolved("app.example.com", addrs(t, s), n)
		if (err == nil) != ok {
			t.Errorf("%s: ok=%v, err=%v", s, ok, err)
		}
	}
}

func TestAnAddressAGatewayWouldNotProduceIsRefused(t *testing.T) {
	sc, err := ParseScope([]string{"app.example.com"}, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	n := mustNAT64(t, "2001:db8:122:344::/64")
	// The right place for 192.0.2.33 is 2001:db8:122:344:c0:2:2100:0. Bits that
	// a gateway keeps at zero are set in each of these.
	for _, s := range []string{
		"2001:db8:122:344:ffc0:2:2100:0", // the u octet
		"2001:db8:122:344:c0:2:2100:1",   // after the IPv4 address
		"2001:db8:122:344:c0:2:2101::",
	} {
		err := sc.CheckResolved("app.example.com", addrs(t, s), n)
		if !errors.Is(err, ErrAddressNotPermitted) {
			t.Errorf("%s: %v", s, err)
			continue
		}
		if !strings.Contains(err.Error(), "2001:db8:122:344::/64") || !strings.Contains(err.Error(), "must be zero") {
			t.Errorf("%s: the refusal does not say why: %v", s, err)
		}
	}
	if err := sc.CheckResolved("app.example.com", addrs(t, "2001:db8:122:344:c0:2:2100:0"), n); err != nil {
		t.Errorf("the well-formed address was refused: %v", err)
	}
}

func TestOneBadAddressInTheAnswerSpoilsItEvenWhenTheOthersArePublic(t *testing.T) {
	sc, err := ParseScope([]string{"app.example.com"}, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	n := mustNAT64(t, "2001:db8:64::/96")
	for _, as := range [][]string{
		{"192.0.2.10", "2001:db8:64::a00:1"},
		{"2001:db8:64::a00:1", "192.0.2.10"},
		{"2001:db8:64::c000:20a", "2001:db8:64::a9fe:a9fe"},
	} {
		if err := sc.CheckResolved("app.example.com", addrs(t, as...), n); !errors.Is(err, ErrAddressNotPermitted) {
			t.Errorf("%v: %v", as, err)
		}
	}
	if err := sc.CheckResolved("app.example.com", addrs(t, "192.0.2.10", "2001:db8:64::c000:20a"), n); err != nil {
		t.Errorf("an answer with only public addresses was refused: %v", err)
	}
}

func TestTheRefusalNamesThePrefixAndTheAddressInside(t *testing.T) {
	sc, err := ParseScope([]string{"app.example.com"}, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	n := mustNAT64(t, "2001:db8:64::/96")
	err = sc.CheckResolved("app.example.com", addrs(t, "192.0.2.10", "2001:db8:64::a9fe:a9fe"), n)
	for _, want := range []string{"app.example.com", "2001:db8:64::a9fe:a9fe", "NAT64", "2001:db8:64::/96", "169.254.169.254", "link-local"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal %v does not mention %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "192.0.2.10") {
		t.Errorf("the refusal blames the wrong address: %v", err)
	}
}

// A warrant that names an address permits that address, written as it appears.
// The same holds under a declared prefix.
func TestAWarrantCanNameAnAddressUnderADeclaredPrefix(t *testing.T) {
	n := mustNAT64(t, "2001:db8:64::/96")
	tests := []struct {
		name  string
		scope []string
		addr  string
		ok    bool
	}{
		{"the address, as written", []string{"2001:db8:64::a00:1"}, "2001:db8:64::a00:1", true},
		{"its neighbour", []string{"2001:db8:64::a00:1"}, "2001:db8:64::a00:2", false},
		{"a range inside the prefix", []string{"2001:db8:64::a00:0/120"}, "2001:db8:64::a00:7", true},
		{"just outside that range", []string{"2001:db8:64::a00:0/120"}, "2001:db8:64::a01:7", false},
		{"the prefix itself", []string{"2001:db8:64::/96"}, "2001:db8:64::a00:1", true},
		// The IPv4 address inside is not named, whichever way round.
		{"the IPv4 address inside", []string{"10.0.0.1"}, "2001:db8:64::a00:1", false},
		{"the private range inside", []string{"10.0.0.0/30"}, "2001:db8:64::a00:2", false},
		{"the wrapped address names no IPv4", []string{"2001:db8:64::a00:1"}, "10.0.0.1", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sc, err := ParseScope(append([]string{"app.example.com"}, tc.scope...), DefaultLimits())
			if err != nil {
				t.Fatal(err)
			}
			err = sc.CheckResolved("app.example.com", addrs(t, tc.addr), n)
			if (err == nil) != tc.ok {
				t.Fatalf("ok=%v, err=%v", tc.ok, err)
			}
		})
	}
}

// The operator's own IPv6 allocation is the natural thing to put in a warrant,
// and a NAT64 prefix is usually carved out of it. Covering the prefix by
// accident must not turn it into a way to reach any IPv4 address behind the
// gateway.
func TestARangeBroaderThanATranslationPrefixDoesNotVouchForWhatIsInsideIt(t *testing.T) {
	n := mustNAT64(t, "2001:db8:64::/96")
	wide := Limits{MinIPv4Prefix: 8, MinIPv6Prefix: 3}
	tests := []struct {
		name  string
		scope []string
		addr  string
		ok    bool
	}{
		{"the allocation, private IPv4 inside a declared prefix", []string{"2001:db8::/32"}, "2001:db8:64::a00:1", false},
		{"the allocation, metadata address inside it", []string{"2001:db8::/32"}, "2001:db8:64::a9fe:a9fe", false},
		{"the allocation, public IPv4 inside it", []string{"2001:db8::/32"}, "2001:db8:64::c000:20a", true},
		{"the allocation, an ordinary host", []string{"2001:db8::/32"}, "2001:db8::10", true},
		{"the allocation, a neighbour of the prefix", []string{"2001:db8::/32"}, "2001:db8:64:1::a00:1", true},
		{"a /64 around the prefix", []string{"2001:db8:64::/64"}, "2001:db8:64::a00:1", false},
		{"the allocation, well-known prefix", []string{"64:ff9b::/32"}, "64:ff9b::7f00:1", false},
		{"the allocation, 6to4", []string{"2002::/15"}, "2002:7f00:1::1", false},
		{"a short range, 6to4", []string{"2000::/3"}, "2002:a00:1::1", false},
		{"a short range, an ordinary address", []string{"2000::/3"}, "2001:db8::10", true},
		// A range somewhere else, however narrow, says nothing about the prefix.
		{"a narrow range elsewhere, declared prefix", []string{"2001:db8::/32", "2001:db8:99::/120"}, "2001:db8:64::a00:1", false},
		{"a narrow IPv6 range elsewhere, 6to4", []string{"2000::/3", "2001:db8:99::/120"}, "2002:7f00:1::1", false},
		{"a narrow IPv4 range elsewhere, 6to4", []string{"2000::/3", "198.18.0.0/24"}, "2002:7f00:1::1", false},
		{"a single address elsewhere", []string{"2001:db8::/32", "2001:db8:99::1"}, "2001:db8:64::a00:1", false},
		// Naming the translation prefix, or something inside it, still names it.
		{"the well-known prefix, named", []string{"64:ff9b::/96"}, "64:ff9b::7f00:1", true},
		{"the 6to4 prefix, named", []string{"2002::/16"}, "2002:7f00:1::1", true},
		{"a /32 inside 6to4, named", []string{"2002:7f00::/32"}, "2002:7f00:1::1", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sc, err := ParseScope(append([]string{"app.example.com"}, tc.scope...), wide)
			if err != nil {
				t.Fatal(err)
			}
			err = sc.CheckResolved("app.example.com", addrs(t, tc.addr), n)
			if (err == nil) != tc.ok {
				t.Fatalf("ok=%v, err=%v", tc.ok, err)
			}
		})
	}
}

func TestARangeBroaderThanTheLocalUsePrefixDoesNotVouchForIt(t *testing.T) {
	sc, err := ParseScope([]string{"app.example.com", "64:ff9b::/32"}, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	n := mustNAT64(t, "64:ff9b:1::/96")
	if err := sc.CheckResolved("app.example.com", addrs(t, "64:ff9b:1::a00:1"), n); err == nil {
		t.Error("a range around the local-use prefix vouched for a private address behind it")
	}
	if err := sc.CheckResolved("app.example.com", addrs(t, "64:ff9b:1::c000:20a"), n); err != nil {
		t.Errorf("a public address behind it was refused: %v", err)
	}
}
