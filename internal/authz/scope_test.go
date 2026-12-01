package authz

import (
	"net/netip"
	"strings"
	"testing"
)

func mustScope(t *testing.T, entries ...string) *Scope {
	t.Helper()
	s, err := ParseScope(entries, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestScopeContains(t *testing.T) {
	s := mustScope(t, "app.example.com", "*.apps.example.com", "192.0.2.10", "198.51.100.0/24", "2001:db8::/32")
	cases := []struct {
		host string
		want bool
	}{
		{"app.example.com", true},
		{"APP.Example.COM.", true},
		{"example.com", false},
		{"other.example.com", false},
		{"x.apps.example.com", true},
		{"apps.example.com", false},     // wildcard excludes the apex
		{"a.b.apps.example.com", false}, // single label only
		{"evilapp.example.com", false},
		{"app.example.com.evil.test", false},
		{"192.0.2.10", true},
		{"192.0.2.11", false},
		{"198.51.100.200", true},
		{"198.51.101.1", false},
		{"2001:db8::1", true},
		{"[2001:db8::1]", true},
		{"2001:db9::1", false},
		{"::ffff:192.0.2.10", true}, // IPv4-mapped form of an in-scope address
		{"app.example.com:443", false},
		{"https://app.example.com", false},
		{"fe80::1%eth0", false},
		{"", false},
	}
	for _, c := range cases {
		if got := s.Contains(c.host); got != c.want {
			t.Errorf("Contains(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

func TestScopeContainsAddr(t *testing.T) {
	s := mustScope(t, "app.example.com", "192.0.2.0/24")
	if !s.ContainsAddr(netip.MustParseAddr("192.0.2.5")) {
		t.Error("address in range should be in scope")
	}
	if s.ContainsAddr(netip.MustParseAddr("203.0.113.5")) {
		t.Error("address outside range must be refused")
	}
}

func TestParseScopeRejects(t *testing.T) {
	bad := [][]string{
		nil,
		{},
		{""},
		{"*"},
		{"*.com"},
		{"*.*.example.com"},
		{"0.0.0.0/0"},
		{"::/0"},
		{"10.0.0.0/7"},
		{"2001:db8::/16"},
		{"example.com/path"},
		{"exa mple.com"},
		{"bücher.example"},
		{"-bad.example.com"},
		{"a..example.com"},
		{strings.Repeat("a", 64) + ".example.com"},
		{"fe80::1%eth0"},
	}
	for _, entries := range bad {
		if _, err := ParseScope(entries, DefaultLimits()); err == nil {
			t.Errorf("ParseScope(%q) should fail", entries)
		}
	}
}

func TestParseScopeLimitsAreSettings(t *testing.T) {
	if _, err := ParseScope([]string{"10.0.0.0/4"}, Limits{MinIPv4Prefix: 4, MinIPv6Prefix: 32}); err != nil {
		t.Fatalf("relaxed limit should allow /4: %v", err)
	}
}

func TestScopeMasksHostBits(t *testing.T) {
	s := mustScope(t, "192.0.2.77/24")
	if !s.Contains("192.0.2.1") {
		t.Error("range with host bits set should still cover its network")
	}
}
