package enum

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/discovery"
)

// Scope is what a plan needs to know about a warrant's scope: whether it covers
// a name, and which single hosts it lists itself. *authz.Scope satisfies it. A
// plan can only read it, so building one can neither widen a scope nor reach a
// network.
type Scope interface {
	Contains(host string) bool
	Hosts() []string
}

var _ Scope = (*authz.Scope)(nil)

// Target is one name to ask about.
type Target struct {
	Name    string
	Origin  Origin
	Sources []discovery.Source
}

// Plan is the list of names a run will ask about, in the order it will ask. It
// is data, and holds no authority: every lookup and every connection is still
// decided by the authorization engine, so a plan built by hand with a name the
// warrant does not cover gets that name refused and recorded, not contacted.
type Plan struct {
	Targets []Target
	// NotInScope counts the candidates the scope did not cover.
	NotInScope int
	// Invalid counts the candidates and hosts that are not a plain host name.
	Invalid int
}

// NewPlan lists what a liveness run would ask about: the hosts the warrant's
// scope lists itself, then the candidates a passive source named, in name order.
// A name is taken only when the scope says it covers it. The mark a merge left
// on a candidate (InScope) is not read, so a stale or forged mark cannot put a
// name in; and a wildcard or a range is never expanded, because it names no host
// and visiting every address in a range would be a sweep.
//
// A name that appears twice (in the scope and as a candidate, or in two spellings
// of itself) is one target, listed under the warrant, with the sources that named
// it. A candidate written as an address is not a name a source can publish, and
// is left out as invalid. A nil scope covers nothing.
func NewPlan(scope Scope, candidates []discovery.Candidate) Plan {
	var plan Plan
	if scope == nil {
		plan.NotInScope = len(candidates)
		return plan
	}
	index := map[string]int{}
	add := func(name string, origin Origin, srcs []discovery.Source) {
		key, ok := canonical(name)
		if !ok {
			plan.Invalid++
			return
		}
		if !scope.Contains(key) {
			plan.NotInScope++
			return
		}
		if i, dup := index[key]; dup {
			for _, s := range srcs {
				plan.Targets[i].Sources = addSource(plan.Targets[i].Sources, s)
			}
			return
		}
		index[key] = len(plan.Targets)
		plan.Targets = append(plan.Targets, Target{Name: key, Origin: origin, Sources: srcs})
	}

	for _, h := range scope.Hosts() {
		add(h, OriginWarrant, nil)
	}

	type named struct {
		key string
		c   discovery.Candidate
	}
	var found []named
	for _, c := range candidates {
		key, ok := canonical(c.Name)
		if !ok || isAddress(key) {
			plan.Invalid++
			continue
		}
		found = append(found, named{key, c})
	}
	slices.SortStableFunc(found, func(a, b named) int { return strings.Compare(a.key, b.key) })
	for _, f := range found {
		add(f.key, OriginDiscovered, sourcesOf(f.c))
	}
	return plan
}

// cleanTarget is a target as a run takes it: the origin is one of the two this
// package knows (anything else was not the warrant's own, so it is a discovered
// name), and only sources that are known are kept.
func cleanTarget(name string, origin Origin, srcs []discovery.Source) Target {
	if origin != OriginWarrant {
		origin = OriginDiscovered
	}
	return Target{Name: name, Origin: origin, Sources: knownOnly(srcs)}
}

// sourcesOf lists the known sources that named a candidate, sorted, without
// repeats. Text that claims another source is not believed.
func sourcesOf(c discovery.Candidate) []discovery.Source {
	in := c.Sources
	if len(in) == 0 {
		in = []discovery.Source{c.Source}
	}
	return knownOnly(in)
}

// knownOnly returns a new, sorted list of the known sources in in.
func knownOnly(in []discovery.Source) []discovery.Source {
	var out []discovery.Source
	for _, s := range in {
		if s.Known() {
			out = addSource(out, s)
		}
	}
	return out
}

func addSource(list []discovery.Source, s discovery.Source) []discovery.Source {
	i, found := slices.BinarySearch(list, s)
	if found {
		return list
	}
	return slices.Insert(list, i, s)
}

// canonical is the one spelling of a name the run uses: lower case, without a
// trailing dot, an address in its shortest form. It refuses what is not a plain
// host name or address, which keeps stray bytes out of the result.
func canonical(name string) (string, bool) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if !plainName(name) {
		return "", false
	}
	if a, err := netip.ParseAddr(name); err == nil {
		return a.Unmap().String(), true
	}
	return name, true
}

func isAddress(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}

// plainName accepts letters, digits, hyphens, underscores and dots up to the
// length of a DNS name, or an address without a zone. It is a filter for what
// may appear in a result and a log; whether the transport will look a name up is
// its own decision, and a stricter one.
func plainName(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Zone() == ""
	}
	for i := range len(s) {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	// No empty label, and no dot left at the end: canonical takes one off, so a
	// second would be another spelling of the same host that the scope and the
	// transport would each read as the first.
	return !strings.HasPrefix(s, ".") && !strings.HasSuffix(s, ".") && !strings.Contains(s, "..")
}
