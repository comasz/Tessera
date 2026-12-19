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

func TestCollectingFromEverySourceIsOneRequestAndOneRecordEach(t *testing.T) {
	f := transport.NewSourceFixture(t, []string{"example.com"}, transport.FixtureOptions{
		Sources: settings.KnownSources(),
	})
	f.ServeByPath(map[string]string{
		"/":                        `[{"name_value":"www.example.com\nct-only.example.com"}]`,
		"/pdns/query":              pdnsOK,
		"/rdap/domain/example.com": rdapOK,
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
	pr, err := discovery.CollectPublicRecords(t.Context(), s, limits)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(ct); got != "ct-only.example.com,www.example.com" {
		t.Errorf("certificate candidates = %s", got)
	}
	if got := names(pd); got != "mail.example.com,www.example.com" {
		t.Errorf("passive DNS candidates = %s", got)
	}
	if got := names(pr); got != "example.com,ns1.example.com,ns2.example.com" {
		t.Errorf("registration candidates = %s", got)
	}
	// Each came from the source that said it.
	for source, res := range map[discovery.Source]discovery.Result{discovery.SourceCT: ct, discovery.SourcePassiveDNS: pd, discovery.SourcePublicRecords: pr} {
		for _, c := range res.Candidates {
			if c.Source != source {
				t.Errorf("%s came from %s, want %s", c.Name, c.Source, source)
			}
		}
	}
	want := "GET /?output=json&q=%25.example.com;GET /pdns/query?name=%2A.example.com;GET /rdap/domain/example.com?"
	if got := strings.Join(f.Asked(), ";"); got != want {
		t.Errorf("the source was asked %q, want %q", got, want)
	}
	if len(f.Dials()) != 3 || len(f.Lookups()) != 3 {
		t.Errorf("dials %v, lookups %v", f.Dials(), f.Lookups())
	}
	for _, l := range f.Lookups() {
		if l != "ct.example.com" {
			t.Errorf("looked up %s", l)
		}
	}
	recs := f.Records()
	if len(recs) != 3 {
		t.Fatalf("records = %+v", recs)
	}
	for i, source := range []string{"source certificate-transparency", "source passive-dns", "source public-records"} {
		if recs[i].Entry.Outcome != authz.OutcomeAllowed || recs[i].Entry.Target != "example.com" || !strings.Contains(recs[i].Entry.Detail, source) {
			t.Errorf("record %d = %+v", i, recs[i].Entry)
		}
	}
}

// The same path for public records: the real layer, engine and audit log, the
// collector, and a local server that plays a source of registration records.

func rdapFixture(t *testing.T, scope []string, o transport.FixtureOptions) *transport.SourceFixture {
	t.Helper()
	o.Sources = []string{settings.SourcePublicRecords}
	return transport.NewSourceFixture(t, scope, o)
}

// rdapOK is a registration record as a registry would publish it, with the
// parts that must never be kept: a registrant's contact details, name server
// addresses, links and notices.
const rdapOK = `{
  "objectClassName": "domain",
  "handle": "EXAMPLE-1",
  "ldhName": "example.com",
  "status": ["active"],
  "entities": [{
    "objectClassName": "entity", "handle": "REG-1", "roles": ["registrant"],
    "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registrant"],
      ["email", {}, "text", "registrant@example.com"], ["tel", {"type": "voice"}, "uri", "tel:+1-555-0100"],
      ["adr", {}, "text", ["", "", "1 Example Street", "Exampletown", "", "00000", "Exampleland"]]]]
  }],
  "nameservers": [
    {"objectClassName": "nameserver", "ldhName": "NS1.EXAMPLE.COM", "ipAddresses": {"v4": ["192.0.2.53"], "v6": ["2001:db8::53"]}},
    {"objectClassName": "nameserver", "ldhName": "ns2.example.com"},
    {"objectClassName": "nameserver", "ldhName": "ns.example.org"}
  ],
  "links": [{"rel": "self", "href": "https://rdap.example.net/domain/example.com"}],
  "notices": [{"title": "Terms", "description": ["Example terms of use."]}]
}`

// personal is what a record says about people. None of it may come out of a
// collection, in a candidate, an error or the audit log.
var personal = []string{"Example Registrant", "registrant@example.com", "+1-555-0100", "1 Example Street", "Exampletown", "REG-1", "EXAMPLE-1"}

func nothingPersonal(t *testing.T, where string, text string) {
	t.Helper()
	for _, p := range personal {
		if strings.Contains(strings.ToLower(text), strings.ToLower(p)) {
			t.Errorf("%s carries %q: %s", where, p, text)
		}
	}
}

func TestAPublicRecordsCollectionMakesOneRequestAndOneRecord(t *testing.T) {
	f := rdapFixture(t, []string{"example.com"}, transport.FixtureOptions{})
	f.Serve(200, rdapOK)

	res, err := discovery.CollectPublicRecords(t.Context(), f.Sources("example.com"), limits)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(res); got != "example.com,ns1.example.com,ns2.example.com" {
		t.Errorf("candidates = %s", got)
	}
	if res.Skipped.Outside != 1 || res.Truncated {
		t.Errorf("result = %+v", res)
	}
	for _, c := range res.Candidates {
		if c.Status != discovery.StatusUnverified || c.Source != discovery.SourcePublicRecords || len(c.Registry.Roles) == 0 {
			t.Errorf("candidate = %+v", c)
		}
	}
	nothingPersonal(t, "the result", fmt.Sprintf("%+v", res))

	// The one fixed question, the one connection, the one lookup (the source's).
	if got := strings.Join(f.Asked(), ";"); got != "GET /rdap/domain/example.com?" {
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
		recs[0].Entry.Tier != "passive" || recs[0].Entry.Detail != "source public-records: GET https://ct.example.com/rdap/domain/example.com" {
		t.Fatalf("records = %+v", recs)
	}
	nothingPersonal(t, "the audit record", fmt.Sprintf("%+v", recs[0].Entry))
}

func TestWhatARegistrationRecordSaysNeverLeadsAnywhere(t *testing.T) {
	f := rdapFixture(t, []string{"example.com"}, transport.FixtureOptions{})
	// A hostile record: name servers that are loopback, metadata and private
	// addresses as names, a look-alike, a wildcard, a URL, a name under another
	// domain that starts like ours; addresses in every place a record has one;
	// links and remarks that point at the metadata service; and the personal
	// details a record normally carries.
	f.Serve(200, `{
  "objectClassName": "domain", "ldhName": "example.com",
  "entities": [{"objectClassName": "entity", "handle": "REG-1", "roles": ["registrant"],
    "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrant"], ["email", {}, "text", "registrant@example.com"],
      ["tel", {}, "uri", "tel:+1-555-0100"], ["adr", {}, "text", ["", "", "1 Example Street", "Exampletown"]]]],
    "links": [{"rel": "about", "href": "http://169.254.169.254/latest/meta-data/"}]}],
  "nameservers": [
    {"ldhName": "ns1.example.com", "ipAddresses": {"v4": ["169.254.169.254", "10.0.0.1", "127.0.0.1"], "v6": ["::1", "fe80::1"]}},
    {"ldhName": "169.254.169.254"}, {"ldhName": "localhost"}, {"ldhName": "badexample.com"}, {"ldhName": "*.example.com"},
    {"ldhName": "http://169.254.169.254/.example.com"}, {"ldhName": "ns.example.com.evil.example.net"},
    {"ldhName": "example.com:8443"}, {"ldhName": "ns2.example.com", "links": [{"href": "http://10.0.0.1/"}]}],
  "links": [{"rel": "self", "href": "http://127.0.0.1:8080/domain/example.com"}],
  "remarks": [{"description": ["visit http://192.0.2.7/ for the contact Example Registrant"]}],
  "notices": [{"links": [{"href": "http://[::1]/terms"}]}]
}`)

	res, err := discovery.CollectPublicRecords(t.Context(), f.Sources("example.com"), limits)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(res); got != "example.com,ns1.example.com,ns2.example.com" {
		t.Errorf("candidates = %s", got)
	}
	nothingPersonal(t, "the result", fmt.Sprintf("%+v", res))
	// Still one request, one connection, one lookup, one record: nothing the
	// record names, as a host or as an address, was resolved or contacted.
	if f.Requests() != 1 || len(f.Dials()) != 1 || len(f.Lookups()) != 1 || len(f.Records()) != 1 {
		t.Errorf("requests %d, dials %v, lookups %v, records %d", f.Requests(), f.Dials(), f.Lookups(), len(f.Records()))
	}
	for _, d := range f.Dials() {
		if d != "192.0.2.50:443" {
			t.Errorf("connected to %s", d)
		}
	}
	nothingPersonal(t, "the audit record", fmt.Sprintf("%+v", f.Records()))
}

func TestACutRegistrationRecordIsReadAsFarAsItGoes(t *testing.T) {
	// The record says who it is about, then a long run of contacts, then the name
	// servers. The size limit cuts it in the contacts: the domain is kept, the
	// name servers that were never read are not, and the result says it was cut.
	f := rdapFixture(t, []string{"example.com"}, transport.FixtureOptions{MaxBody: 1024})
	var b strings.Builder
	b.WriteString(`{"objectClassName":"domain","ldhName":"example.com","entities":[`)
	for i := range 200 {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"objectClassName":"entity","handle":"REG-%d","roles":["registrant"]}`, i)
	}
	b.WriteString(`],"nameservers":[{"ldhName":"ns1.example.com"}]}`)
	f.Serve(200, b.String())

	res, err := discovery.CollectPublicRecords(t.Context(), f.Sources("example.com"), limits)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(res); !res.Truncated || got != "example.com" {
		t.Errorf("truncated = %v, candidates = %s", res.Truncated, got)
	}
	nothingPersonal(t, "the result", fmt.Sprintf("%+v", res))

	// Cut before the record says which domain it is about: nothing is filed, and
	// that is not an error.
	f = rdapFixture(t, []string{"example.com"}, transport.FixtureOptions{MaxBody: 1024})
	f.Serve(200, `{"remarks":[{"description":["`+strings.Repeat("x", 5000)+`"]}],"objectClassName":"domain","ldhName":"example.com"}`)
	res, err = discovery.CollectPublicRecords(t.Context(), f.Sources("example.com"), limits)
	if err != nil || !res.Truncated || len(res.Candidates) != 0 {
		t.Errorf("cut early: result %+v, err = %v", res, err)
	}

	// Cut inside the list of name servers: every candidate is a whole name.
	f = rdapFixture(t, []string{"example.com"}, transport.FixtureOptions{MaxBody: 1024})
	b.Reset()
	b.WriteString(`{"objectClassName":"domain","ldhName":"example.com","nameservers":[`)
	for i := range 200 {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"ldhName":"ns%d.example.com"}`, i)
	}
	b.WriteString("]}")
	f.Serve(200, b.String())
	res, err = discovery.CollectPublicRecords(t.Context(), f.Sources("example.com"), limits)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated || len(res.Candidates) < 2 || len(res.Candidates) >= 200 {
		t.Errorf("truncated = %v, %d candidates", res.Truncated, len(res.Candidates))
	}
	for _, c := range res.Candidates {
		if c.Name != "example.com" && (!strings.HasPrefix(c.Name, "ns") || !strings.HasSuffix(c.Name, ".example.com")) {
			t.Errorf("candidate %q", c.Name)
		}
	}
}

func TestAPublicRecordsSubjectOutsideTheWarrantSendsNothing(t *testing.T) {
	f := rdapFixture(t, []string{"example.com"}, transport.FixtureOptions{})
	f.Serve(200, `{"objectClassName":"domain","ldhName":"example.net"}`)

	res, err := discovery.CollectPublicRecords(t.Context(), f.Sources("example.net"), limits)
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

func TestAPublicRecordsSourceInsideTheWarrantOrAtAPrivateAddressIsNotAsked(t *testing.T) {
	// Covered by the warrant: asking it would be contacting the target. Refused at
	// the decision, before the source is looked up.
	f := rdapFixture(t, []string{"example.com", "*.example.com"}, transport.FixtureOptions{})
	f.Serve(200, rdapOK)
	res, err := discovery.CollectPublicRecords(t.Context(), f.Sources("example.com"), limits)
	if !errors.Is(err, transport.ErrRefused) {
		t.Fatalf("err = %v", err)
	}
	if len(res.Candidates) != 0 || f.Requests() != 0 || len(f.Dials()) != 0 || len(f.Lookups()) != 0 {
		t.Errorf("candidates %d, requests %d, dials %v, lookups %v", len(res.Candidates), f.Requests(), f.Dials(), f.Lookups())
	}

	// Resolving to a private, metadata or covered address: the lookup is decided,
	// then its address is refused, one record more and no connection.
	for _, addr := range []string{"10.0.0.5", "169.254.169.254", "127.0.0.1", "64:ff9b::a9fe:a9fe"} {
		f = rdapFixture(t, []string{"example.com"}, transport.FixtureOptions{SourceAddr: addr})
		f.Serve(200, rdapOK)
		res, err = discovery.CollectPublicRecords(t.Context(), f.Sources("example.com"), limits)
		if !errors.Is(err, transport.ErrRefused) {
			t.Fatalf("%s: err = %v", addr, err)
		}
		if len(res.Candidates) != 0 || f.Requests() != 0 || len(f.Dials()) != 0 {
			t.Errorf("%s: candidates %d, requests %d, dials %v", addr, len(res.Candidates), f.Requests(), f.Dials())
		}
		recs := f.Records()
		if len(recs) != 2 || recs[0].Entry.Outcome != authz.OutcomeAllowed || recs[1].Entry.Outcome == authz.OutcomeAllowed || recs[1].Entry.Action != "dns-recheck" {
			t.Errorf("%s: records = %+v", addr, recs)
		}
	}
}

func TestAPublicRecordsErrorAnswerGivesNoCandidates(t *testing.T) {
	for _, status := range []int{204, 301, 302, 307, 404, 429, 500} {
		f := rdapFixture(t, []string{"example.com"}, transport.FixtureOptions{})
		f.Serve(status, rdapOK)
		res, err := discovery.CollectPublicRecords(t.Context(), f.Sources("example.com"), limits)
		if !errors.Is(err, transport.ErrSourceAnswer) || len(res.Candidates) != 0 {
			t.Errorf("status %d: err = %v, candidates = %d", status, err, len(res.Candidates))
		}
		if len(f.Records()) != 1 || f.Requests() != 1 {
			t.Errorf("status %d: records %d, requests %d", status, len(f.Records()), f.Requests())
		}
	}
}

func TestAPublicRecordsAnswerInTheWrongFormOrAboutAnotherDomainIsAnError(t *testing.T) {
	for name, body := range map[string]string{
		"a list of certificates":            `[{"name_value":"www.example.com"}]`,
		"passive DNS records":               pdnsOK,
		"a page of markup":                  `<html>Too many requests</html>`,
		"a JSON error":                      `{"errorCode":429,"title":"Rate limited"}`,
		"an empty body":                     ``,
		"a list of records":                 `[` + rdapOK + `]`,
		"a name server object":              `{"objectClassName":"nameserver","ldhName":"ns1.example.com"}`,
		"a record for the TLD":              `{"objectClassName":"domain","ldhName":"com"}`,
		"a record for a sibling":            strings.Replace(rdapOK, `"ldhName": "example.com",`, `"ldhName": "example.net",`, 1),
		"a record for a child":              strings.Replace(rdapOK, `"ldhName": "example.com",`, `"ldhName": "www.example.com",`, 1),
		"a record twice":                    rdapOK + rdapOK,
		"a record with its name an address": strings.Replace(rdapOK, `"ldhName": "example.com",`, `"ldhName": "192.0.2.1",`, 1),
	} {
		f := rdapFixture(t, []string{"example.com"}, transport.FixtureOptions{})
		f.Serve(200, body)
		res, err := discovery.CollectPublicRecords(t.Context(), f.Sources("example.com"), limits)
		if err == nil || len(res.Candidates) != 0 {
			t.Errorf("%s: err = %v, candidates = %d", name, err, len(res.Candidates))
			continue
		}
		// The error says what was wrong, and never repeats the record's contents.
		nothingPersonal(t, name+": the error", err.Error())
		if f.Requests() != 1 || len(f.Records()) != 1 || len(f.Lookups()) != 1 {
			t.Errorf("%s: requests %d, records %d, lookups %v", name, f.Requests(), len(f.Records()), f.Lookups())
		}
	}
}

func TestAPublicRecordsSourceIsAskedAboutTheSubjectOnly(t *testing.T) {
	// The record of a domain is a path under the source. A collector for one
	// subject can only ever put that subject there, and a subject in capitals or
	// with a trailing dot is asked about in its plain form.
	f := rdapFixture(t, []string{"example.com", "example.net"}, transport.FixtureOptions{})
	f.ServeByPath(map[string]string{"/rdap/domain/example.com": rdapOK, "/rdap/domain/example.net": `{"objectClassName":"domain","ldhName":"example.net"}`})

	res, err := discovery.CollectPublicRecords(t.Context(), f.Sources("Example.COM."), limits)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(res); got != "example.com,ns1.example.com,ns2.example.com" {
		t.Errorf("candidates = %s", got)
	}
	if got := strings.Join(f.Asked(), ";"); got != "GET /rdap/domain/example.com?" {
		t.Errorf("the source was asked %q", got)
	}
	if recs := f.Records(); len(recs) != 1 || recs[0].Entry.Target != "example.com" {
		t.Errorf("records = %+v", recs)
	}

	// A subject that is not a plain domain never gets as far as a request.
	for _, subject := range []string{"example.com/../example.net", "example.com?x=1", "example.com#x", "example.com%2Fx", "..", "example.com\\x", "example.net/", ""} {
		if _, err := f.SourcesFor(subject); err == nil {
			t.Errorf("a lookup about %q was built", subject)
		}
	}
	if f.Requests() != 1 || len(f.Records()) != 1 {
		t.Errorf("requests %d, records %d", f.Requests(), len(f.Records()))
	}
}
