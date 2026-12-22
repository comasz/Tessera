package discovery

import (
	"math"
	"reflect"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
)

var _ Permit = (*authz.Scope)(nil)

func day(d int) time.Time { return time.Date(2024, 1, d, 0, 0, 0, 0, time.UTC) }

func ctResult() Result {
	return Result{
		Records: 3,
		Candidates: []Candidate{
			{Name: "www.example.com", Source: SourceCT, Status: StatusUnverified, Certificates: 2,
				Latest: CertEvidence{Issuer: "Issuer A", NotBefore: day(5), NotAfter: day(20)}},
			{Name: "only-ct.example.com", Source: SourceCT, Status: StatusUnverified, Certificates: 1},
		},
		Skipped: Skipped{Wildcards: 1, Outside: 2},
	}
}

func dnsResult() Result {
	return Result{
		Records:   4,
		Truncated: true,
		Candidates: []Candidate{
			{Name: "www.example.com", Source: SourcePassiveDNS, Status: StatusUnverified, Observations: 3,
				DNS: DNSEvidence{FirstSeen: day(2), LastSeen: day(9), Roles: []string{"A"}}},
			{Name: "mail.example.com", Source: SourcePassiveDNS, Status: StatusUnverified, Observations: 1,
				DNS: DNSEvidence{Roles: []string{"MX target"}}},
		},
		Skipped: Skipped{Invalid: 1, Outside: 1},
	}
}

func rdapResult() Result {
	return Result{
		Records: 1,
		Candidates: []Candidate{
			{Name: "example.com", Source: SourcePublicRecords, Status: StatusUnverified,
				Registry: RegistryEvidence{Roles: []string{"registered domain"}}},
			{Name: "www.example.com", Source: SourcePublicRecords, Status: StatusUnverified,
				Registry: RegistryEvidence{Roles: []string{"name server"}}},
		},
		Skipped: Skipped{Dropped: 2},
	}
}

func byName(t *testing.T, r Result, name string) Candidate {
	t.Helper()
	for _, c := range r.Candidates {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no candidate %q in %+v", name, r.Candidates)
	return Candidate{}
}

var bigLimits = Limits{MaxRecords: 100, MaxCandidates: 100}

func TestMergeKeepsEachSourcesEvidence(t *testing.T) {
	got := Merge(nil, bigLimits, ctResult(), dnsResult(), rdapResult())
	if len(got.Candidates) != 4 {
		t.Fatalf("want 4 names, got %+v", got.Candidates)
	}
	w := byName(t, got, "www.example.com")
	wantSources := []Source{SourceCT, SourcePassiveDNS, SourcePublicRecords}
	if !reflect.DeepEqual(w.Sources, wantSources) {
		t.Errorf("sources = %v, want %v", w.Sources, wantSources)
	}
	if w.Source != "" {
		t.Errorf("Source should be cleared, got %q", w.Source)
	}
	if w.Certificates != 2 || w.Latest.Issuer != "Issuer A" || !w.Latest.NotBefore.Equal(day(5)) {
		t.Errorf("CT evidence lost: %+v", w)
	}
	if w.Observations != 3 || !w.DNS.FirstSeen.Equal(day(2)) || !w.DNS.LastSeen.Equal(day(9)) ||
		!reflect.DeepEqual(w.DNS.Roles, []string{"A"}) {
		t.Errorf("passive DNS evidence lost: %+v", w)
	}
	if !reflect.DeepEqual(w.Registry.Roles, []string{"name server"}) {
		t.Errorf("registry evidence lost: %+v", w.Registry)
	}
	if w.Status != StatusUnverified {
		t.Errorf("status = %q", w.Status)
	}
	// A name only one source gave has only that source and no foreign evidence.
	o := byName(t, got, "only-ct.example.com")
	if !reflect.DeepEqual(o.Sources, []Source{SourceCT}) || o.Observations != 0 || len(o.Registry.Roles) != 0 {
		t.Errorf("only-ct = %+v", o)
	}
}

func TestMergeAddsCountersAndOrsTruncated(t *testing.T) {
	got := Merge(nil, bigLimits, ctResult(), dnsResult(), rdapResult())
	if got.Records != 8 {
		t.Errorf("records = %d", got.Records)
	}
	want := Skipped{Wildcards: 1, Outside: 3, Invalid: 1, Dropped: 2}
	if got.Skipped != want {
		t.Errorf("skipped = %+v, want %+v", got.Skipped, want)
	}
	if !got.Truncated {
		t.Error("one cut input must mark the merge truncated")
	}
	if Merge(nil, bigLimits, ctResult(), rdapResult()).Truncated {
		t.Error("nothing was cut, merge says truncated")
	}
}

func TestMergeSortsByNameAndIsOrderIndependent(t *testing.T) {
	a := Merge(nil, bigLimits, ctResult(), dnsResult(), rdapResult())
	b := Merge(nil, bigLimits, rdapResult(), dnsResult(), ctResult())
	if !reflect.DeepEqual(a, b) {
		t.Errorf("order changed the result:\n%+v\n%+v", a, b)
	}
	for i := 1; i < len(a.Candidates); i++ {
		if a.Candidates[i-1].Name >= a.Candidates[i].Name {
			t.Errorf("not sorted: %v", a.Candidates)
		}
	}
}

func TestMergeNewestCertificateWinsAndTiesAreStable(t *testing.T) {
	older := Result{Candidates: []Candidate{{Name: "a.example.com", Source: SourceCT, Certificates: 1,
		Latest: CertEvidence{Issuer: "Old", NotBefore: day(1), NotAfter: day(9)}}}}
	newer := Result{Candidates: []Candidate{{Name: "a.example.com", Source: SourceCT, Certificates: 1,
		Latest: CertEvidence{Issuer: "New", NotBefore: day(3), NotAfter: day(9)}}}}
	tie := Result{Candidates: []Candidate{{Name: "a.example.com", Source: SourceCT, Certificates: 1,
		Latest: CertEvidence{Issuer: "Zed", NotBefore: day(3), NotAfter: day(9)}}}}
	g := byName(t, Merge(nil, bigLimits, older, newer), "a.example.com")
	if g.Latest.Issuer != "New" || g.Certificates != 2 {
		t.Errorf("got %+v", g)
	}
	x := Merge(nil, bigLimits, newer, tie, older)
	y := Merge(nil, bigLimits, tie, older, newer)
	if !reflect.DeepEqual(x, y) {
		t.Errorf("tie settled differently: %+v vs %+v", x, y)
	}
}

func TestMergeWidensDNSTimesAndIgnoresZeroTimes(t *testing.T) {
	mk := func(first, last time.Time, roles ...string) Result {
		return Result{Candidates: []Candidate{{Name: "a.example.com", Source: SourcePassiveDNS, Observations: 1,
			DNS: DNSEvidence{FirstSeen: first, LastSeen: last, Roles: roles}}}}
	}
	got := byName(t, Merge(nil, bigLimits, mk(day(5), day(6), "NS target"), mk(time.Time{}, time.Time{}, "A"), mk(day(2), day(4), "A")), "a.example.com")
	if !got.DNS.FirstSeen.Equal(day(2)) || !got.DNS.LastSeen.Equal(day(6)) {
		t.Errorf("times = %v..%v", got.DNS.FirstSeen, got.DNS.LastSeen)
	}
	if !reflect.DeepEqual(got.DNS.Roles, []string{"A", "NS target"}) || got.Observations != 3 {
		t.Errorf("got %+v", got)
	}
	none := byName(t, Merge(nil, bigLimits, mk(time.Time{}, time.Time{})), "a.example.com")
	if !none.DNS.FirstSeen.IsZero() || !none.DNS.LastSeen.IsZero() {
		t.Errorf("zero times became %+v", none.DNS)
	}
}

func TestMergeMarksWhatTheScopeWouldPermit(t *testing.T) {
	scope, err := authz.ParseScope([]string{"www.example.com", "*.apps.example.com"}, authz.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	in := Result{Candidates: []Candidate{
		{Name: "www.example.com", Source: SourceCT},
		{Name: "x.apps.example.com", Source: SourceCT},
		{Name: "apps.example.com", Source: SourceCT},
		{Name: "a.b.apps.example.com", Source: SourceCT},
		{Name: "mail.example.com", Source: SourceCT},
	}}
	got := Merge(scope, bigLimits, in)
	want := map[string]bool{"www.example.com": true, "x.apps.example.com": true}
	for _, c := range got.Candidates {
		if c.InScope != want[c.Name] {
			t.Errorf("%s InScope = %v", c.Name, c.InScope)
		}
		if c.Status != StatusUnverified {
			t.Errorf("%s status %q", c.Name, c.Status)
		}
	}
	for _, c := range Merge(nil, bigLimits, in).Candidates {
		if c.InScope {
			t.Errorf("a nil permit marked %s", c.Name)
		}
	}
	// A claim made by the input is never trusted.
	forged := Result{Candidates: []Candidate{{Name: "mail.example.com", Source: SourceCT, InScope: true}}}
	if Merge(scope, bigLimits, forged).Candidates[0].InScope {
		t.Error("InScope on the input was kept")
	}
}

func TestMergeForcesUnverifiedAndRefusesBadInput(t *testing.T) {
	in := Result{Candidates: []Candidate{
		{Name: "ok.example.com", Source: SourceCT, Status: "verified"},
		{Name: "Upper.Example.com.", Source: SourcePassiveDNS},
		{Name: "bad name.example.com", Source: SourceCT},
		{Name: "192.0.2.1", Source: SourceCT},
		{Name: "nosource.example.com"},
		{Name: "odd.example.com", Source: "made-up"},
		{Name: "multi.example.com", Sources: []Source{SourcePublicRecords, SourceCT, SourceCT, "made-up"}},
	}}
	got := Merge(nil, bigLimits, in)
	if got.Skipped.Invalid != 4 {
		t.Errorf("invalid = %d, candidates %+v", got.Skipped.Invalid, got.Candidates)
	}
	var names []string
	for _, c := range got.Candidates {
		names = append(names, c.Name)
		if c.Status != StatusUnverified {
			t.Errorf("%s status %q", c.Name, c.Status)
		}
	}
	if !reflect.DeepEqual(names, []string{"multi.example.com", "ok.example.com", "upper.example.com"}) {
		t.Errorf("names = %v", names)
	}
	if m := byName(t, got, "multi.example.com"); !reflect.DeepEqual(m.Sources, []Source{SourceCT, SourcePublicRecords}) {
		t.Errorf("multi sources = %v", m.Sources)
	}
}

func TestMergeKeepsAtMostTheCandidateLimitInNameOrder(t *testing.T) {
	got := Merge(nil, Limits{MaxRecords: 1, MaxCandidates: 2}, dnsResult(), ctResult(), rdapResult())
	var names []string
	for _, c := range got.Candidates {
		names = append(names, c.Name)
	}
	if !reflect.DeepEqual(names, []string{"example.com", "mail.example.com"}) {
		t.Errorf("names = %v", names)
	}
	// 4 distinct names, 2 kept; the inputs' own Dropped (2) is added.
	if got.Skipped.Dropped != 4 {
		t.Errorf("dropped = %d", got.Skipped.Dropped)
	}
}

func TestMergeDoesNotShareSlicesWithItsInput(t *testing.T) {
	in := dnsResult()
	got := Merge(nil, bigLimits, in)
	byName(t, got, "www.example.com").DNS.Roles[0] = "changed"
	if in.Candidates[0].DNS.Roles[0] != "A" {
		t.Error("merge handed out the input's own slice")
	}
}

func TestMergeOfNothingIsEmpty(t *testing.T) {
	got := Merge(nil, bigLimits)
	if len(got.Candidates) != 0 || got.Records != 0 || got.Truncated || got.Skipped != (Skipped{}) {
		t.Errorf("got %+v", got)
	}
}

func TestMergeIsStableWhenRepeatedOnOneResult(t *testing.T) {
	once := Merge(nil, bigLimits, ctResult(), dnsResult(), rdapResult())
	twice := Merge(nil, bigLimits, once)
	if !reflect.DeepEqual(once.Candidates, twice.Candidates) {
		t.Errorf("merging a merged set changed it:\n%+v\n%+v", once.Candidates, twice.Candidates)
	}
}

func TestMergeCountsDoNotWrap(t *testing.T) {
	big := Result{Records: math.MaxInt, Candidates: []Candidate{{Name: "a.example.com", Source: SourceCT, Certificates: math.MaxInt}}}
	got := Merge(nil, bigLimits, big, big)
	if got.Records != math.MaxInt || got.Candidates[0].Certificates != math.MaxInt {
		t.Errorf("wrapped: %d %d", got.Records, got.Candidates[0].Certificates)
	}
}

func FuzzMerge(f *testing.F) {
	f.Add("a.example.com", "b.example.com", uint8(1), uint8(3), int64(5))
	f.Fuzz(func(t *testing.T, n1, n2 string, s1, s2 uint8, secs int64) {
		srcs := []Source{SourceCT, SourcePassiveDNS, SourcePublicRecords, "other"}
		ts := time.Unix(secs%4_000_000_000, 0).UTC()
		x := Result{Candidates: []Candidate{{Name: n1, Source: srcs[int(s1)%4], DNS: DNSEvidence{FirstSeen: ts}}}}
		y := Result{Candidates: []Candidate{{Name: n2, Source: srcs[int(s2)%4], Latest: CertEvidence{NotBefore: ts}}, {Name: n1, Source: srcs[int(s2)%4]}}}
		a := Merge(nil, bigLimits, x, y)
		b := Merge(nil, bigLimits, y, x)
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("order matters: %+v vs %+v", a, b)
		}
		for i, c := range a.Candidates {
			if _, err := normalizeName(c.Name); err != nil || c.Name != func() string { n, _ := normalizeName(c.Name); return n }() {
				t.Fatalf("bad name %q", c.Name)
			}
			if c.Status != StatusUnverified || c.Source != "" || len(c.Sources) == 0 || c.InScope {
				t.Fatalf("bad candidate %+v", c)
			}
			if i > 0 && a.Candidates[i-1].Name >= c.Name {
				t.Fatalf("not sorted")
			}
		}
	})
}

func TestOnlyTheThreeSourcesAreKnown(t *testing.T) {
	for _, s := range []Source{SourceCT, SourcePassiveDNS, SourcePublicRecords} {
		if !s.Known() {
			t.Errorf("%q should be known", s)
		}
	}
	for _, s := range []Source{"", "dns", "Certificate-Transparency", "certificate-transparency ", "public-records\n", "an invented source"} {
		if s.Known() {
			t.Errorf("%q should not be known", s)
		}
	}
}
