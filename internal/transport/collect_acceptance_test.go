package transport_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/discovery"
	"github.com/comasz/tessera/internal/settings"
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

// The same path for passive DNS: the real layer, engine and audit log, the
// collector, and a local server that plays a passive DNS source.

func pdnsFixture(t *testing.T, scope []string, o transport.FixtureOptions) *transport.SourceFixture {
	t.Helper()
	o.Sources = []string{settings.SourcePassiveDNS}
	return transport.NewSourceFixture(t, scope, o)
}

const pdnsOK = `{"rrname":"www.example.com.","rrtype":"A","rdata":"192.0.2.10","time_first":1704067200,"time_last":1706745600}
{"rrname":"example.com.","rrtype":"MX","rdata":"10 mail.example.com.","time_first":1704067200,"time_last":1709251200}
`

func TestAPassiveDNSCollectionMakesOneRequestAndOneRecord(t *testing.T) {
	f := pdnsFixture(t, []string{"example.com"}, transport.FixtureOptions{})
	f.Serve(200, pdnsOK)

	res, err := discovery.CollectPassiveDNS(t.Context(), f.Sources("example.com"), limits)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(res); got != "mail.example.com,www.example.com" {
		t.Errorf("candidates = %s", got)
	}
	for _, c := range res.Candidates {
		if c.Status != discovery.StatusUnverified || c.Source != discovery.SourcePassiveDNS || c.Observations != 1 || c.DNS.FirstSeen.IsZero() {
			t.Errorf("candidate = %+v", c)
		}
	}

	// The one fixed question, the one connection, the one lookup (the source's).
	if got := strings.Join(f.Asked(), ";"); got != "GET /pdns/query?name=%2A.example.com" {
		t.Errorf("the source was asked %q", got)
	}
	if f.Requests() != 1 || len(f.Dials()) != 1 {
		t.Errorf("requests = %d, dials = %v", f.Requests(), f.Dials())
	}
	if l := f.Lookups(); len(l) != 1 || l[0] != "ct.example.com" {
		t.Errorf("looked up %v", l)
	}
	recs := f.Records()
	if len(recs) != 1 || recs[0].Entry.Outcome != authz.OutcomeAllowed || recs[0].Entry.Target != "example.com" ||
		recs[0].Entry.Tier != "passive" || !strings.Contains(recs[0].Entry.Detail, "source passive-dns") {
		t.Fatalf("records = %+v", recs)
	}
}

func TestWhatAPassiveDNSAnswerSaysNeverLeadsAnywhere(t *testing.T) {
	f := pdnsFixture(t, []string{"example.com"}, transport.FixtureOptions{})
	// A hostile answer: addresses that are loopback, private and the cloud
	// metadata address, as data and as names; names under other domains and a
	// look-alike; a wildcard; a name that is a URL; a record that aims a CNAME at
	// a name inside and one outside.
	f.Serve(200, `{"rrname":"ok.example.com.","rrtype":"A","rdata":"169.254.169.254"}
{"rrname":"ok2.example.com.","rrtype":"AAAA","rdata":"::1"}
{"rrname":"ok3.example.com.","rrtype":"A","rdata":"10.0.0.1"}
{"rrname":"badexample.com.","rrtype":"A","rdata":"192.0.2.7"}
{"rrname":"*.example.com.","rrtype":"A","rdata":"192.0.2.8"}
{"rrname":"http://169.254.169.254/.example.com.","rrtype":"A","rdata":"192.0.2.9"}
{"rrname":"x.example.com.evil.example.net.","rrtype":"A","rdata":"192.0.2.9"}
{"rrname":"alias.example.com.","rrtype":"CNAME","rdata":"internal.example.net."}
{"rrname":"localhost.example.com.","rrtype":"CNAME","rdata":"deep.sub.example.com."}
{"rrname":"192.0.2.7","rrtype":"A","rdata":"192.0.2.7"}
`)

	res, err := discovery.CollectPassiveDNS(t.Context(), f.Sources("example.com"), limits)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(res); got != "alias.example.com,deep.sub.example.com,localhost.example.com,ok.example.com,ok2.example.com,ok3.example.com" {
		t.Errorf("candidates = %s", got)
	}
	// Still one request, one connection, one lookup, one record: nothing the
	// answer names, as a host or as an address, was resolved or contacted.
	if f.Requests() != 1 || len(f.Dials()) != 1 || len(f.Lookups()) != 1 || len(f.Records()) != 1 {
		t.Errorf("requests %d, dials %v, lookups %v, records %d", f.Requests(), f.Dials(), f.Lookups(), len(f.Records()))
	}
	for _, d := range f.Dials() {
		if d != "192.0.2.50:443" {
			t.Errorf("connected to %s", d)
		}
	}
}

func TestACutPassiveDNSAnswerIsReadAsFarAsItGoes(t *testing.T) {
	f := pdnsFixture(t, []string{"example.com"}, transport.FixtureOptions{MaxBody: 1024})
	var b strings.Builder
	for i := range 200 {
		fmt.Fprintf(&b, `{"rrname":"h%d.example.com.","rrtype":"A","rdata":"192.0.2.10"}`+"\n", i)
	}
	f.Serve(200, b.String())

	res, err := discovery.CollectPassiveDNS(t.Context(), f.Sources("example.com"), limits)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated || len(res.Candidates) == 0 || len(res.Candidates) >= 200 {
		t.Errorf("truncated = %v, %d candidates", res.Truncated, len(res.Candidates))
	}
	// A half record at the cut is not a name: every candidate is a whole one.
	for _, c := range res.Candidates {
		if !strings.HasPrefix(c.Name, "h") || !strings.HasSuffix(c.Name, ".example.com") {
			t.Errorf("candidate %q", c.Name)
		}
	}
}

func TestAPassiveDNSSubjectOutsideTheWarrantSendsNothing(t *testing.T) {
	f := pdnsFixture(t, []string{"example.com"}, transport.FixtureOptions{})
	f.Serve(200, pdnsOK)

	res, err := discovery.CollectPassiveDNS(t.Context(), f.Sources("example.net"), limits)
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

func TestAPassiveDNSSourceInsideTheWarrantOrAtAPrivateAddressIsNotAsked(t *testing.T) {
	// Covered by the warrant: asking it would be contacting the target. Refused at
	// the decision, before the source is looked up.
	f := pdnsFixture(t, []string{"example.com", "*.example.com"}, transport.FixtureOptions{})
	f.Serve(200, pdnsOK)
	res, err := discovery.CollectPassiveDNS(t.Context(), f.Sources("example.com"), limits)
	if !errors.Is(err, transport.ErrRefused) {
		t.Fatalf("err = %v", err)
	}
	if len(res.Candidates) != 0 || f.Requests() != 0 || len(f.Dials()) != 0 || len(f.Lookups()) != 0 {
		t.Errorf("candidates %d, requests %d, dials %v, lookups %v", len(res.Candidates), f.Requests(), f.Dials(), f.Lookups())
	}

	// Resolving to a private address: the lookup is decided, then its address is
	// refused, one record more and no connection.
	f = pdnsFixture(t, []string{"example.com"}, transport.FixtureOptions{SourceAddr: "10.0.0.5"})
	f.Serve(200, pdnsOK)
	res, err = discovery.CollectPassiveDNS(t.Context(), f.Sources("example.com"), limits)
	if !errors.Is(err, transport.ErrRefused) {
		t.Fatalf("err = %v", err)
	}
	if len(res.Candidates) != 0 || f.Requests() != 0 || len(f.Dials()) != 0 {
		t.Errorf("candidates %d, requests %d, dials %v", len(res.Candidates), f.Requests(), f.Dials())
	}
	recs := f.Records()
	if len(recs) != 2 || recs[0].Entry.Outcome != authz.OutcomeAllowed || recs[1].Entry.Outcome == authz.OutcomeAllowed || recs[1].Entry.Action != "dns-recheck" {
		t.Errorf("records = %+v", recs)
	}
}

func TestAPassiveDNSErrorAnswerGivesNoCandidates(t *testing.T) {
	for _, status := range []int{404, 429, 500, 302} {
		f := pdnsFixture(t, []string{"example.com"}, transport.FixtureOptions{})
		f.Serve(status, pdnsOK)
		res, err := discovery.CollectPassiveDNS(t.Context(), f.Sources("example.com"), limits)
		if !errors.Is(err, transport.ErrSourceAnswer) || len(res.Candidates) != 0 {
			t.Errorf("status %d: err = %v, candidates = %d", status, err, len(res.Candidates))
		}
		if len(f.Records()) != 1 || f.Requests() != 1 {
			t.Errorf("status %d: records %d, requests %d", status, len(f.Records()), f.Requests())
		}
	}
}

func TestAPassiveDNSAnswerInTheWrongFormIsAnErrorNotAnEmptyResult(t *testing.T) {
	for name, body := range map[string]string{
		"a list of certificates": `[{"name_value":"www.example.com"}]`,
		"a page of markup":       `<html>Too many requests</html>`,
		"a JSON error":           `{"error":"rate limited"}`,
	} {
		f := pdnsFixture(t, []string{"example.com"}, transport.FixtureOptions{})
		f.Serve(200, body)
		res, err := discovery.CollectPassiveDNS(t.Context(), f.Sources("example.com"), limits)
		if err == nil || len(res.Candidates) != 0 {
			t.Errorf("%s: err = %v, candidates = %d", name, err, len(res.Candidates))
		}
		if f.Requests() != 1 || len(f.Records()) != 1 {
			t.Errorf("%s: requests %d, records %d", name, f.Requests(), len(f.Records()))
		}
	}

	// An empty answer is the source saying it knows nothing.
	f := pdnsFixture(t, []string{"example.com"}, transport.FixtureOptions{})
	f.Serve(200, "")
	res, err := discovery.CollectPassiveDNS(t.Context(), f.Sources("example.com"), limits)
	if err != nil || len(res.Candidates) != 0 || res.Truncated {
		t.Errorf("empty answer: result %+v, err = %v", res, err)
	}
}

func TestCollectingFromBothSourcesIsTwoRequestsAndTwoRecords(t *testing.T) {
	f := transport.NewSourceFixture(t, []string{"example.com"}, transport.FixtureOptions{
		Sources: []string{settings.SourceCertificateTransparency, settings.SourcePassiveDNS},
	})
	f.ServeByPath(map[string]string{
		"/":           `[{"name_value":"www.example.com\nct-only.example.com"}]`,
		"/pdns/query": pdnsOK,
	})
	s := f.Sources("example.com")

	ct, err := discovery.CollectCT(t.Context(), s, limits)
	if err != nil {
		t.Fatal(err)
	}
	pd, err := discovery.CollectPassiveDNS(t.Context(), s, limits)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(ct); got != "ct-only.example.com,www.example.com" {
		t.Errorf("certificate candidates = %s", got)
	}
	if got := names(pd); got != "mail.example.com,www.example.com" {
		t.Errorf("passive DNS candidates = %s", got)
	}
	// Each came from the source that said it.
	for _, c := range ct.Candidates {
		if c.Source != discovery.SourceCT {
			t.Errorf("%s came from %s", c.Name, c.Source)
		}
	}
	for _, c := range pd.Candidates {
		if c.Source != discovery.SourcePassiveDNS {
			t.Errorf("%s came from %s", c.Name, c.Source)
		}
	}
	want := "GET /?output=json&q=%25.example.com;GET /pdns/query?name=%2A.example.com"
	if got := strings.Join(f.Asked(), ";"); got != want {
		t.Errorf("the source was asked %q, want %q", got, want)
	}
	if len(f.Dials()) != 2 || len(f.Lookups()) != 2 {
		t.Errorf("dials %v, lookups %v", f.Dials(), f.Lookups())
	}
	for _, l := range f.Lookups() {
		if l != "ct.example.com" {
			t.Errorf("looked up %s", l)
		}
	}
	recs := f.Records()
	if len(recs) != 2 {
		t.Fatalf("records = %+v", recs)
	}
	for i, source := range []string{"source certificate-transparency", "source passive-dns"} {
		if recs[i].Entry.Outcome != authz.OutcomeAllowed || recs[i].Entry.Target != "example.com" || !strings.Contains(recs[i].Entry.Detail, source) {
			t.Errorf("record %d = %+v", i, recs[i].Entry)
		}
	}
}
