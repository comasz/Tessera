package authz

import (
	"errors"
	"net/netip"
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
