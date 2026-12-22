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

func TestHostsListsOnlyWhatTheScopeNamesItself(t *testing.T) {
	s, err := ParseScope([]string{
		"WWW.Example.com.", "api.example.com", "*.example.net", "192.0.2.0/24", "198.51.100.7",
		"2001:db8::5", "::ffff:203.0.113.9", "app.example.org", "10.0.0.0/8",
	}, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	// Names first, sorted and in the form the scope compares them in, then single
	// addresses in address order. The wildcard and the ranges name no host.
	want := []string{"api.example.com", "app.example.org", "www.example.com", "198.51.100.7", "203.0.113.9", "2001:db8::5"}
	got := s.Hosts()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("Hosts() = %v, want %v", got, want)
	}
	// Everything listed is something the scope accepts.
	for _, h := range got {
		if !s.Contains(h) {
			t.Errorf("Hosts() lists %q but Contains refuses it", h)
		}
	}
}

func TestHostsIsACopyAndSafeOnAScopeWithNoSingleHost(t *testing.T) {
	s, err := ParseScope([]string{"*.example.com", "192.0.2.0/24"}, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Hosts(); len(got) != 0 {
		t.Fatalf("a wildcard and a range name no host, got %v", got)
	}
	s, err = ParseScope([]string{"a.example.com", "b.example.com"}, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	first := s.Hosts()
	first[0] = "evil.example.net"
	if second := s.Hosts(); second[0] != "a.example.com" {
		t.Fatalf("changing the returned list changed the scope: %v", second)
	}
	if s.Contains("evil.example.net") {
		t.Fatal("the scope was widened through the returned list")
	}
}
