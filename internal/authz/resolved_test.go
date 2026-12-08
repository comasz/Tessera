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
			err := sc.CheckResolved(tc.host, addrs(t, tc.addrs...))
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
			err = sc.CheckResolved("app.example.com", addrs(t, tc.addr))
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
	err = sc.CheckResolved("app.example.com", addrs(t, "192.0.2.10", "64:ff9b::a9fe:a9fe"))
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
