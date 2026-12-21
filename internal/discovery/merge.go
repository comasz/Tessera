package discovery

import (
	"math"
	"sort"
	"time"
)

// Permit says whether a host name is inside the scope of a warrant.
// *authz.Scope satisfies it. Merge only asks; it can neither add to a scope nor
// contact anything.
type Permit interface {
	Contains(host string) bool
}

// Merge combines the results of several sources into one set, one candidate per
// name.
//
//   - Sources lists every source that named the host, sorted and without
//     repeats. Source is cleared.
//   - Each source's evidence stays its own: certificate counts and passive DNS
//     observations add up, the newest certificate wins, the passive DNS times
//     widen to cover both, and roles are joined. One source never erases what
//     another one said.
//   - InScope is true when permit says the warrant covers the name. A nil
//     permit marks nothing. The mark changes no scope and starts no request.
//   - Records add up, Truncated is true if any input was cut, and the Skipped
//     counters add up.
//   - At most lim.MaxCandidates names are kept, taken in name order. The names
//     left out are counted in Skipped.Dropped.
//
// A candidate whose name is not a valid host name, or that no known source
// named, is left out and counted as invalid. Every candidate comes out
// unverified whatever it went in as. The result does not depend on the order
// of the inputs.
func Merge(permit Permit, lim Limits, results ...Result) Result {
	var out Result
	byName := map[string]*Candidate{}
	for _, r := range results {
		out.Records = satAdd(out.Records, r.Records)
		out.Truncated = out.Truncated || r.Truncated
		out.Skipped.Outside = satAdd(out.Skipped.Outside, r.Skipped.Outside)
		out.Skipped.Wildcards = satAdd(out.Skipped.Wildcards, r.Skipped.Wildcards)
		out.Skipped.Invalid = satAdd(out.Skipped.Invalid, r.Skipped.Invalid)
		out.Skipped.Dropped = satAdd(out.Skipped.Dropped, r.Skipped.Dropped)
		out.Skipped.Unsupported = satAdd(out.Skipped.Unsupported, r.Skipped.Unsupported)
		for _, c := range r.Candidates {
			name, err := normalizeName(c.Name)
			srcs := knownSources(c)
			if err != nil || len(srcs) == 0 {
				out.Skipped.Invalid++
				continue
			}
			m := byName[name]
			if m == nil {
				m = &Candidate{Name: name, Status: StatusUnverified}
				byName[name] = m
			}
			fold(m, c, srcs)
		}
	}
	names := make([]string, 0, len(byName))
	for n := range byName {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if lim.MaxCandidates > 0 && len(out.Candidates) >= lim.MaxCandidates {
			out.Skipped.Dropped++
			continue
		}
		c := byName[n]
		c.InScope = permit != nil && permit.Contains(n)
		out.Candidates = append(out.Candidates, *c)
	}
	return out
}

// knownSources is the sources that named c, sorted, without repeats, and
// without any source this package does not know.
func knownSources(c Candidate) []Source {
	in := c.Sources
	if len(in) == 0 {
		in = []Source{c.Source}
	}
	var out []Source
	for _, s := range in {
		switch s {
		case SourceCT, SourcePassiveDNS, SourcePublicRecords:
			out = addSource(out, s)
		}
	}
	return out
}

func addSource(list []Source, s Source) []Source {
	i := sort.Search(len(list), func(i int) bool { return list[i] >= s })
	if i < len(list) && list[i] == s {
		return list
	}
	list = append(list, "")
	copy(list[i+1:], list[i:])
	list[i] = s
	return list
}

// fold adds what c says to the merged candidate m.
func fold(m *Candidate, c Candidate, srcs []Source) {
	for _, s := range srcs {
		m.Sources = addSource(m.Sources, s)
	}
	m.Certificates = satAdd(m.Certificates, c.Certificates)
	if certLess(m.Latest, c.Latest) {
		m.Latest = c.Latest
	}
	m.Observations = satAdd(m.Observations, c.Observations)
	m.DNS.FirstSeen = earliest(m.DNS.FirstSeen, c.DNS.FirstSeen)
	m.DNS.LastSeen = latest(m.DNS.LastSeen, c.DNS.LastSeen)
	m.DNS.Roles = union(m.DNS.Roles, c.DNS.Roles)
	m.Registry.Roles = union(m.Registry.Roles, c.Registry.Roles)
}

// certLess orders certificate evidence by start of validity, then end, then
// issuer text, so the newest wins and a tie is settled the same way whatever
// the order of the inputs. Empty evidence is the lowest.
func certLess(a, b CertEvidence) bool {
	if !a.NotBefore.Equal(b.NotBefore) {
		return a.NotBefore.Before(b.NotBefore)
	}
	if !a.NotAfter.Equal(b.NotAfter) {
		return a.NotAfter.Before(b.NotAfter)
	}
	return a.Issuer < b.Issuer
}

// earliest and latest ignore a zero time, which means "not given".
func earliest(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

func latest(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.After(a)) {
		return b
	}
	return a
}

// union joins two sorted lists of roles without repeats.
func union(a, b []string) []string {
	if len(b) == 0 {
		return a
	}
	set := make(map[string]bool, len(a)+len(b))
	for _, s := range a {
		set[s] = true
	}
	for _, s := range b {
		set[s] = true
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// satAdd adds two counts without wrapping.
func satAdd(a, b int) int {
	if a < 0 || b < 0 {
		return a
	}
	if a > math.MaxInt-b {
		return math.MaxInt
	}
	return a + b
}
