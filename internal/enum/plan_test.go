package enum

import (
	"strings"
	"testing"

	"github.com/comasz/tessera/internal/discovery"
)

func TestAPlanHoldsTheWarrantsHostsThenDiscoveredNamesInOrder(t *testing.T) {
	scope := mustScope(t, "b.example.com", "a.example.com", "*.example.net", "192.0.2.0/24", "198.51.100.7")
	in := []discovery.Candidate{
		candidate("z.example.net", discovery.SourceCT),
		candidate("y.example.net", discovery.SourcePassiveDNS, discovery.SourceCT),
		// The warrant lists this host itself: one target, under the warrant, that
		// remembers who else named it.
		candidate("a.example.com", discovery.SourcePublicRecords),
	}
	plan := NewPlan(scope, in)
	if got := names(plan.Targets); got != "a.example.com,b.example.com,198.51.100.7,y.example.net,z.example.net" {
		t.Fatalf("targets = %s", got)
	}
	wantOrigin := []Origin{OriginWarrant, OriginWarrant, OriginWarrant, OriginDiscovered, OriginDiscovered}
	for i, tg := range plan.Targets {
		if tg.Origin != wantOrigin[i] {
			t.Errorf("%s: origin %q, want %q", tg.Name, tg.Origin, wantOrigin[i])
		}
	}
	if got := plan.Targets[0].Sources; len(got) != 1 || got[0] != discovery.SourcePublicRecords {
		t.Errorf("a.example.com sources = %v", got)
	}
	if got := plan.Targets[3].Sources; len(got) != 2 || got[0] != discovery.SourceCT || got[1] != discovery.SourcePassiveDNS {
		t.Errorf("y.example.net sources = %v, want certificate-transparency, passive-dns", got)
	}
	if plan.NotInScope != 0 || plan.Invalid != 0 {
		t.Errorf("counters = %+v", plan)
	}
}

func TestTheMarkOnACandidateIsNotBelieved(t *testing.T) {
	scope := mustScope(t, "*.example.com")
	forged := candidate("www.example.org", discovery.SourceCT)
	forged.InScope = true // a merge never wrote this, and no run reads it
	covered := candidate("www.example.com", discovery.SourceCT)
	covered.InScope = false // the scope covers it all the same
	plan := NewPlan(scope, []discovery.Candidate{forged, covered})
	if got := names(plan.Targets); got != "www.example.com" {
		t.Fatalf("targets = %s", got)
	}
	if plan.NotInScope != 1 {
		t.Errorf("NotInScope = %d, want the forged one counted", plan.NotInScope)
	}
}

func TestAWildcardOrARangeNamesNoHost(t *testing.T) {
	// Visiting every address of a range is a sweep, and a wildcard names nothing.
	plan := NewPlan(mustScope(t, "*.example.com", "192.0.2.0/24", "2001:db8::/32"), nil)
	if len(plan.Targets) != 0 {
		t.Fatalf("targets = %s", names(plan.Targets))
	}
	// A candidate under the wildcard is a name a source gave, so it is taken.
	plan = NewPlan(mustScope(t, "*.example.com"), []discovery.Candidate{
		candidate("api.example.com", discovery.SourceCT),
		candidate("example.com", discovery.SourceCT), // the apex is not under a single-label wildcard
		candidate("a.b.example.com", discovery.SourceCT),
	})
	if got := names(plan.Targets); got != "api.example.com" {
		t.Fatalf("targets = %s", got)
	}
	if plan.NotInScope != 2 {
		t.Errorf("NotInScope = %d", plan.NotInScope)
	}
}

func TestNamesThatAreNotAPlainNameNeverReachAPlan(t *testing.T) {
	scope := mustScope(t, "example.com", "*.example.com", "192.0.2.5")
	hostile := []string{
		"", " ", "www.example.com ", " www.example.com", "www.example.com\n", "www.exa\x00mple.com", "www.example.com/../x",
		"www.example.com:443", "http://www.example.com", "user@www.example.com", "www.example.com?x=1", "www.example.com#f",
		"ww w.example.com", "www.exämple.com", "www.example.com\u202e", "*.example.com", "..example.com", "a..example.com",
		".example.com", strings.Repeat("a", 300) + ".example.com", "[2001:db8::1]", "192.0.2.5%eth0",
		// An address is not a name a source can publish, even one the warrant covers.
		"192.0.2.5", "::ffff:192.0.2.5",
	}
	var in []discovery.Candidate
	for _, n := range hostile {
		in = append(in, candidate(n, discovery.SourceCT))
	}
	plan := NewPlan(scope, in)
	// Only the warrant's own hosts can be there.
	if got := names(plan.Targets); got != "example.com,192.0.2.5" {
		t.Fatalf("targets = %q", got)
	}
	if plan.Invalid+plan.NotInScope != len(hostile) {
		t.Errorf("counted %d invalid and %d not in scope of %d names", plan.Invalid, plan.NotInScope, len(hostile))
	}
	for _, tg := range plan.Targets {
		if !plainName(tg.Name) {
			t.Errorf("target %q is not a plain name", tg.Name)
		}
	}
}

func TestNearMissesOfAScopedNameAreNotInScope(t *testing.T) {
	scope := mustScope(t, "www.example.com", "*.apps.example.com")
	var in []discovery.Candidate
	for _, n := range []string{
		"badwww.example.com", "www.example.com.evil.example.net", "www.example.co", "example.com", "apps.example.com",
		"x.y.apps.example.com", "www-example.com", "wwwexample.com", "www.example.com.example.net",
	} {
		in = append(in, candidate(n, discovery.SourceCT))
	}
	plan := NewPlan(scope, in)
	if got := names(plan.Targets); got != "www.example.com" {
		t.Fatalf("targets = %s", got)
	}
	if plan.NotInScope != len(in) {
		t.Errorf("NotInScope = %d, want %d", plan.NotInScope, len(in))
	}
}

func TestSpellingsOfOneNameAreOneTarget(t *testing.T) {
	scope := mustScope(t, "WWW.Example.com.", "2001:db8::1")
	plan := NewPlan(scope, []discovery.Candidate{
		candidate("www.example.com", discovery.SourceCT),
		candidate("WWW.EXAMPLE.COM.", discovery.SourcePassiveDNS),
	})
	if got := names(plan.Targets); got != "www.example.com,2001:db8::1" {
		t.Fatalf("targets = %s", got)
	}
	if got := plan.Targets[0].Sources; len(got) != 2 {
		t.Errorf("sources = %v, want both", got)
	}
}

func TestAPlanWithoutAScopeCoversNothing(t *testing.T) {
	plan := NewPlan(nil, []discovery.Candidate{candidate("www.example.com", discovery.SourceCT)})
	if len(plan.Targets) != 0 || plan.NotInScope != 1 {
		t.Fatalf("plan = %+v", plan)
	}
}

// lyingScope lists a host that it does not itself contain.
type lyingScope struct{ hosts []string }

func (lyingScope) Contains(string) bool { return false }
func (l lyingScope) Hosts() []string    { return l.hosts }

func TestEveryNameInAPlanIsOneTheScopeContains(t *testing.T) {
	plan := NewPlan(lyingScope{hosts: []string{"a.example.com"}}, []discovery.Candidate{candidate("b.example.com", discovery.SourceCT)})
	if len(plan.Targets) != 0 || plan.NotInScope != 2 {
		t.Fatalf("plan = %+v: a name the scope does not contain was taken", plan)
	}
}

func TestOnlyKnownSourcesAreCarriedAndNothingIsShared(t *testing.T) {
	scope := mustScope(t, "*.example.com")
	srcs := []discovery.Source{discovery.SourcePassiveDNS, "an invented source", discovery.SourceCT, discovery.SourceCT, "", "passive-dns\n"}
	c := candidate("www.example.com", srcs...)
	plan := NewPlan(scope, []discovery.Candidate{c})
	got := plan.Targets[0].Sources
	if len(got) != 2 || got[0] != discovery.SourceCT || got[1] != discovery.SourcePassiveDNS {
		t.Fatalf("sources = %q", got)
	}
	got[0] = discovery.SourcePublicRecords
	if srcs[0] != discovery.SourcePassiveDNS || srcs[2] != discovery.SourceCT {
		t.Fatalf("the plan shares its sources with the candidate: %q", srcs)
	}
	// A candidate with only the single Source field set is read too.
	one := discovery.Candidate{Name: "api.example.com", Source: discovery.SourcePublicRecords}
	plan = NewPlan(scope, []discovery.Candidate{one})
	if got := plan.Targets[0].Sources; len(got) != 1 || got[0] != discovery.SourcePublicRecords {
		t.Fatalf("sources = %q", got)
	}
}

func TestBuildingAPlanLeavesItsInputsAlone(t *testing.T) {
	scope := mustScope(t, "*.example.com")
	in := []discovery.Candidate{candidate("z.example.com", discovery.SourceCT), candidate("a.example.com", discovery.SourceCT)}
	NewPlan(scope, in)
	if in[0].Name != "z.example.com" || in[1].Name != "a.example.com" {
		t.Fatalf("the candidates were reordered: %v, %v", in[0].Name, in[1].Name)
	}
}

func TestOnlyAPlainNameOrAddressIsOneAndAnAddressIsWrittenShort(t *testing.T) {
	for in, want := range map[string]string{
		"www.example.com":         "www.example.com",
		"WWW.Example.COM.":        "www.example.com",
		"under_score.example.com": "under_score.example.com",
		"192.0.2.7":               "192.0.2.7",
		"::ffff:192.0.2.7":        "192.0.2.7",
		"2001:DB8:0:0:0:0:0:1":    "2001:db8::1",
		"a":                       "a",
		strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61): strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61),
	} {
		if got, ok := canonical(in); !ok || got != want {
			t.Errorf("canonical(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{
		"", ".", "..", ".example.com", "a..example.com", "example.com..", "a b", "a/b", "a:80", "a@b", "a%b", "ex\u00e4mple.com",
		"www.example.com\n", "fe80::1%eth0", strings.Repeat("a", 254), strings.Repeat("a", 250) + ".com",
	} {
		if got, ok := canonical(in); ok {
			t.Errorf("canonical(%q) = %q: not a plain name", in, got)
		}
	}
}
