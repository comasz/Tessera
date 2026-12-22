package authz

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
)

// Limits bound how broad a scope entry may be. They exist so that a typo such
// as a /0 range cannot silently turn a warrant into "allow all". The defaults
// are documented in DefaultLimits.
type Limits struct {
	// MinIPv4Prefix is the shortest IPv4 prefix length a CIDR entry may have.
	MinIPv4Prefix int
	// MinIPv6Prefix is the shortest IPv6 prefix length a CIDR entry may have.
	MinIPv6Prefix int
}

// DefaultLimits returns the default scope limits: IPv4 ranges no larger than
// a /8 and IPv6 ranges no larger than a /32.
func DefaultLimits() Limits {
	return Limits{MinIPv4Prefix: 8, MinIPv6Prefix: 32}
}

// Scope is a parsed, immutable set of assets. A host is in scope only if it
// matches an entry exactly, through a wildcard, or by address range.
type Scope struct {
	hosts     map[string]struct{}
	wildcards map[string]struct{} // base domain of "*.base"
	addrs     map[netip.Addr]struct{}
	prefixes  []netip.Prefix
}

// ParseScope parses scope entries. Accepted forms are a hostname
// ("app.example.com"), a single-label wildcard ("*.example.com", which does
// not match the apex), an IP address, and a CIDR range. An empty list is an
// error: an empty scope must never be mistaken for an open one.
func ParseScope(entries []string, lim Limits) (*Scope, error) {
	if len(entries) == 0 {
		return nil, errors.New("scope is empty: list at least one host, wildcard, address or range")
	}
	s := &Scope{
		hosts:     map[string]struct{}{},
		wildcards: map[string]struct{}{},
		addrs:     map[netip.Addr]struct{}{},
	}
	for _, raw := range entries {
		if err := s.add(strings.TrimSpace(raw), lim); err != nil {
			return nil, fmt.Errorf("scope entry %q: %w", raw, err)
		}
	}
	return s, nil
}

func (s *Scope) add(e string, lim Limits) error {
	switch {
	case e == "":
		return errors.New("entry is blank")
	case strings.Contains(e, "/"):
		p, err := netip.ParsePrefix(e)
		if err != nil {
			return errors.New("not a valid CIDR range")
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), unmapBits(p)).Masked()
		min := lim.MinIPv6Prefix
		if p.Addr().Is4() {
			min = lim.MinIPv4Prefix
		}
		if p.Bits() < min {
			return fmt.Errorf("range is broader than /%d, which the settings do not allow", min)
		}
		s.prefixes = append(s.prefixes, p)
		return nil
	case strings.HasPrefix(e, "*."):
		base, err := normalizeHostname(e[2:])
		if err != nil {
			return err
		}
		if strings.Count(base, ".") < 1 {
			return errors.New("wildcard must sit under a registrable domain such as *.example.com")
		}
		s.wildcards[base] = struct{}{}
		return nil
	}
	if a, err := netip.ParseAddr(e); err == nil {
		if a.Zone() != "" {
			return errors.New("address zones are not supported")
		}
		s.addrs[a.Unmap()] = struct{}{}
		return nil
	}
	h, err := normalizeHostname(e)
	if err != nil {
		return err
	}
	s.hosts[h] = struct{}{}
	return nil
}

// unmapBits adjusts the prefix length of an IPv4-mapped IPv6 prefix.
func unmapBits(p netip.Prefix) int {
	if p.Addr().Is4In6() {
		return p.Bits() - 96
	}
	return p.Bits()
}

// Contains reports whether host is in scope. host is a bare hostname or IP
// address (no port, no URL); anything else is out of scope. Comparison is
// case-insensitive and ignores a trailing dot.
func (s *Scope) Contains(host string) bool {
	host = strings.TrimSpace(host)
	if len(host) > 2 && host[0] == '[' && host[len(host)-1] == ']' {
		host = host[1 : len(host)-1]
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return s.containsAddr(a)
	}
	h, err := normalizeHostname(host)
	if err != nil {
		return false
	}
	if _, ok := s.hosts[h]; ok {
		return true
	}
	if i := strings.IndexByte(h, '.'); i > 0 {
		if _, ok := s.wildcards[h[i+1:]]; ok {
			return true
		}
	}
	return false
}

// Hosts lists the single hosts the scope names itself: the host names, sorted,
// then the single IP addresses, in address order. A wildcard and a range name no
// host of their own, so they are not listed: finding what lies under them takes
// a source that knows the names, and visiting every address of a range would be
// a sweep. Every entry returned is one Contains accepts. The list is a copy.
func (s *Scope) Hosts() []string {
	out := make([]string, 0, len(s.hosts)+len(s.addrs))
	for h := range s.hosts {
		out = append(out, h)
	}
	sort.Strings(out)
	addrs := make([]netip.Addr, 0, len(s.addrs))
	for a := range s.addrs {
		addrs = append(addrs, a)
	}
	slices.SortFunc(addrs, netip.Addr.Compare)
	for _, a := range addrs {
		out = append(out, a.String())
	}
	return out
}

// ContainsAddr reports whether a resolved address is in scope. A hostname
// being in scope does not make every address it resolves to permitted; the
// caller checks the address as well.
func (s *Scope) ContainsAddr(a netip.Addr) bool { return s.containsAddr(a) }

func (s *Scope) containsAddr(a netip.Addr) bool {
	if a.Zone() != "" {
		return false
	}
	a = a.Unmap()
	if _, ok := s.addrs[a]; ok {
		return true
	}
	for _, p := range s.prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// normalizeHostname lower-cases and validates an ASCII (punycode) hostname.
func normalizeHostname(h string) (string, error) {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if h == "" || len(h) > 253 {
		return "", errors.New("not a valid hostname")
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("not a valid hostname")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return "", errors.New("not a valid hostname (use ASCII or punycode, no ports or paths)")
			}
		}
	}
	return h, nil
}
