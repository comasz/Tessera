package transport_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/discovery"
	"github.com/comasz/tessera/internal/transport"
)

// These run the whole passive path: the real layer, engine and audit log, the
// collector, and a local server that plays the source. They sit here, beside
// the layer's own tests, because the layer's test seam is not visible from the
// discovery package.

// The warrants here name example.com alone. A scope that also had *.example.com
// would cover the source's host, ct.example.com, and the transport refuses to
// ask a source the warrant covers (see the source tests).
var limits = discovery.Limits{MaxRecords: 1000, MaxCandidates: 1000}

func names(res discovery.Result) string {
	var n []string
	for _, c := range res.Candidates {
		n = append(n, c.Name)
	}
	return strings.Join(n, ",")
}

func TestACollectionMakesOneRequestAndOneRecord(t *testing.T) {
	f := transport.NewSourceFixture(t, []string{"example.com"}, transport.FixtureOptions{})
	f.Serve(200, `[{"name_value":"www.example.com\nmail.example.com","issuer_name":"O=Example CA","not_before":"2026-01-01T00:00:00","not_after":"2026-04-01T00:00:00"}]`)

	res, err := discovery.CollectCT(t.Context(), f.Sources("example.com"), limits)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(res); got != "mail.example.com,www.example.com" {
		t.Errorf("candidates = %s", got)
	}
	for _, c := range res.Candidates {
		if c.Status != discovery.StatusUnverified || c.Certificates != 1 || c.Latest.Issuer != "O=Example CA" {
			t.Errorf("candidate = %+v", c)
		}
	}

	if f.Requests() != 1 || len(f.Dials()) != 1 {
		t.Errorf("requests = %d, dials = %v", f.Requests(), f.Dials())
	}
	// Only the source was looked up: nothing the answer names was resolved.
	if l := f.Lookups(); len(l) != 1 || l[0] != "ct.example.com" {
		t.Errorf("looked up %v", l)
	}
	recs := f.Records()
	if len(recs) != 1 || recs[0].Entry.Outcome != authz.OutcomeAllowed || recs[0].Entry.Target != "example.com" {
		t.Fatalf("records = %+v", recs)
	}
}

func TestWhatAnAnswerSaysNeverLeadsAnywhere(t *testing.T) {
	f := transport.NewSourceFixture(t, []string{"example.com"}, transport.FixtureOptions{})
	// A hostile answer: other domains, a look-alike, a wildcard, an address, a
	// line that tries to start another record, and a name aimed at a metadata
	// host in the way a URL would be.
	f.Serve(200, `[{"name_value":"ok.example.com\nbadexample.com\n*.example.com\n192.0.2.7\nx.example.com.evil.example.net\nhttp://169.254.169.254/\nexample.com:8443\nlocalhost"},
		{"name_value":"deep.sub.example.com"}]`)

	res, err := discovery.CollectCT(t.Context(), f.Sources("example.com"), limits)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(res); got != "deep.sub.example.com,ok.example.com" {
		t.Errorf("candidates = %s", got)
	}
	// Still one request, one connection, one lookup: the source's. No candidate
	// was contacted or resolved because it was found.
	if f.Requests() != 1 || len(f.Dials()) != 1 || len(f.Lookups()) != 1 || len(f.Records()) != 1 {
		t.Errorf("requests %d, dials %v, lookups %v, records %d", f.Requests(), f.Dials(), f.Lookups(), len(f.Records()))
	}
}

func TestACutAnswerIsReadAsFarAsItGoes(t *testing.T) {
	f := transport.NewSourceFixture(t, []string{"example.com"}, transport.FixtureOptions{MaxBody: 1024})
	var b strings.Builder
	b.WriteString("[")
	for i := range 200 {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"name_value":"h%d.example.com"}`, i)
	}
	b.WriteString("]")
	f.Serve(200, b.String())

	res, err := discovery.CollectCT(t.Context(), f.Sources("example.com"), limits)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated || len(res.Candidates) == 0 || len(res.Candidates) >= 200 {
		t.Errorf("truncated = %v, %d candidates", res.Truncated, len(res.Candidates))
	}
}

func TestASubjectOutsideTheWarrantSendsNothing(t *testing.T) {
	f := transport.NewSourceFixture(t, []string{"example.com"}, transport.FixtureOptions{})
	f.Serve(200, `[{"name_value":"www.example.net"}]`)

	res, err := discovery.CollectCT(t.Context(), f.Sources("example.net"), limits)
	if !errors.Is(err, transport.ErrRefused) {
		t.Fatalf("err = %v", err)
	}
	if len(res.Candidates) != 0 || f.Requests() != 0 || len(f.Dials()) != 0 || len(f.Lookups()) != 0 {
		t.Errorf("candidates %d, requests %d, dials %v, lookups %v", len(res.Candidates), f.Requests(), f.Dials(), f.Lookups())
	}
	recs := f.Records()
	if len(recs) != 1 || recs[0].Entry.Outcome == authz.OutcomeAllowed {
		t.Errorf("records = %+v", recs)
	}
}

func TestASourceThatResolvesToAPrivateAddressIsRefusedAfterOneRecordMore(t *testing.T) {
	f := transport.NewSourceFixture(t, []string{"example.com"}, transport.FixtureOptions{SourceAddr: "10.0.0.5"})
	f.Serve(200, `[{"name_value":"www.example.com"}]`)

	res, err := discovery.CollectCT(t.Context(), f.Sources("example.com"), limits)
	if !errors.Is(err, transport.ErrRefused) {
		t.Fatalf("err = %v", err)
	}
	if len(res.Candidates) != 0 || f.Requests() != 0 || len(f.Dials()) != 0 {
		t.Errorf("candidates %d, requests %d, dials %v", len(res.Candidates), f.Requests(), f.Dials())
	}
	// The lookup was decided (allowed) and then its address was refused.
	recs := f.Records()
	if len(recs) != 2 || recs[0].Entry.Outcome != authz.OutcomeAllowed || recs[1].Entry.Outcome == authz.OutcomeAllowed || recs[1].Entry.Action != "dns-recheck" {
		t.Errorf("records = %+v", recs)
	}
}

func TestAnErrorAnswerGivesNoCandidates(t *testing.T) {
	for _, status := range []int{404, 429, 500, 302} {
		f := transport.NewSourceFixture(t, []string{"example.com"}, transport.FixtureOptions{})
		f.Serve(status, `[{"name_value":"www.example.com"}]`)
		res, err := discovery.CollectCT(t.Context(), f.Sources("example.com"), limits)
		if !errors.Is(err, transport.ErrSourceAnswer) || len(res.Candidates) != 0 {
			t.Errorf("status %d: err = %v, candidates = %d", status, err, len(res.Candidates))
		}
		if len(f.Records()) != 1 || f.Requests() != 1 {
			t.Errorf("status %d: records %d, requests %d", status, len(f.Records()), f.Requests())
		}
	}
}

func TestASourceInsideTheWarrantIsNotAsked(t *testing.T) {
	f := transport.NewSourceFixture(t, []string{"example.com", "*.example.com"}, transport.FixtureOptions{})
	f.Serve(200, `[{"name_value":"www.example.com"}]`)

	res, err := discovery.CollectCT(t.Context(), f.Sources("example.com"), limits)
	if !errors.Is(err, transport.ErrRefused) {
		t.Fatalf("err = %v", err)
	}
	if len(res.Candidates) != 0 || f.Requests() != 0 || len(f.Dials()) != 0 || len(f.Lookups()) != 0 {
		t.Errorf("candidates %d, requests %d, dials %v, lookups %v", len(res.Candidates), f.Requests(), f.Dials(), f.Lookups())
	}
}
