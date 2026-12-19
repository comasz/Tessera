package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
)

// A passive lookup asks a third party, never the target. The source is listed in
// the settings as ct.example.com. The stand-in for its server is a local TLS
// server, and the layer is told to reach it whenever it connects to the
// documentation address the fake resolver gives the source, so nothing leaves
// the machine and the address checks see an address they would accept.

const (
	srcName = settings.SourceCertificateTransparency
	srcHost = "ct.example.com"
	srcAddr = "192.0.2.50"
)

type sourceEnv struct {
	*env
	mu     sync.Mutex
	dialed []string
}

// newSourceEnv is an env with one source listed and no server behind it: any
// connection fails the test unless route is called.
func newSourceEnv(t testing.TB, tier authz.Tier, scope []string, opts ...envOption) *sourceEnv {
	t.Helper()
	base := []envOption{
		withSettings(func(s *settings.Settings) { s.Discovery.Sources = map[string]string{srcName: srcHost} }),
		withDNS(map[string]string{srcHost: srcAddr}),
	}
	se := &sourceEnv{env: newEnv(t, scope, tier, append(base, opts...)...)}
	se.layer.dial = func(_ context.Context, _ *net.Dialer, address string) (net.Conn, error) {
		se.note(address)
		return nil, errors.New("test: no server is routed for this address")
	}
	return se
}

func (se *sourceEnv) note(address string) {
	se.mu.Lock()
	defer se.mu.Unlock()
	se.dialed = append(se.dialed, address)
}

func (se *sourceEnv) dials() []string {
	se.mu.Lock()
	defer se.mu.Unlock()
	return append([]string(nil), se.dialed...)
}

// route sends every connection the layer makes to srv, and notes the address it
// asked for.
func (se *sourceEnv) route(srv *target) {
	se.layer.dial = func(ctx context.Context, _ *net.Dialer, address string) (net.Conn, error) {
		se.note(address)
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
}

func (se *sourceEnv) sourcesFor(subject string) *Sources {
	se.t.Helper()
	s, err := se.layer.Sources(PassiveCheck{WarrantID: "w-1", RunID: "run-1", Subject: subject})
	if err != nil {
		se.t.Fatal(err)
	}
	return s
}

func (se *sourceEnv) sources() *Sources { return se.sourcesFor("example.com") }

// seenRequest is what the stand-in server was sent.
type seenRequest struct {
	method, host, path, query string
	header                    http.Header
}

type seenLog struct {
	mu   sync.Mutex
	reqs []seenRequest
}

// note records one request the stand-in server was sent.
func (l *seenLog) note(r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reqs = append(l.reqs, seenRequest{r.Method, r.Host, r.URL.Path, r.URL.RawQuery, r.Header.Clone()})
}

func (l *seenLog) handler(status int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		l.note(r)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

func (l *seenLog) all() []seenRequest {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]seenRequest(nil), l.reqs...)
}

func TestAPassiveLookupAsksTheSourceOneFixedQuestion(t *testing.T) {
	se := newSourceEnv(t, authz.TierPassive, []string{"example.com"})
	var seen seenLog
	srv := se.serveTLS(seen.handler(200, `[{"name_value":"www.example.com"}]`))
	se.route(srv)

	ans, err := se.sources().Fetch(t.Context(), srcName)
	if err != nil {
		t.Fatal(err)
	}
	if ans.Source != srcName || string(ans.Body) != `[{"name_value":"www.example.com"}]` || ans.Truncated {
		t.Fatalf("answer = %+v", ans)
	}

	reqs := seen.all()
	if len(reqs) != 1 {
		t.Fatalf("the source was sent %d requests", len(reqs))
	}
	got := reqs[0]
	if got.method != "GET" || got.host != srcHost || got.path != "/" || got.query != "output=json&q=%25.example.com" {
		t.Errorf("the source was sent %+v", got)
	}
	// Only the headers a request may carry, and nothing that identifies the
	// operator, carries a credential or remembers anything.
	for k := range got.header {
		switch k {
		case "Accept", "User-Agent", "Connection":
		default:
			t.Errorf("the request carried a %s header", k)
		}
	}
	if got.header.Get("Accept") != "application/json" || got.header.Get("User-Agent") != "Tessera" {
		t.Errorf("headers = %v", got.header)
	}

	// The connection went to the source's address on port 443, and the only name
	// looked up was the source's: the subject's own hosts are never resolved.
	if d := se.dials(); len(d) != 1 || d[0] != srcAddr+":443" {
		t.Errorf("connected to %v", d)
	}
	if calls := se.resolver.Calls(); len(calls) != 1 || calls[0] != srcHost {
		t.Errorf("looked up %v, want only the source", calls)
	}

	recs := se.records()
	if len(recs) != 1 {
		t.Fatalf("records: %+v", recs)
	}
	r := recs[0].Entry
	if r.Outcome != authz.OutcomeAllowed || r.Action != "passive-lookup" || r.Target != "example.com" ||
		r.Tier != "passive" || r.WarrantID != "w-1" || r.RunID != "run-1" {
		t.Errorf("record = %+v", r)
	}
	for _, want := range []string{"source " + srcName, srcHost, "<query omitted>"} {
		if !strings.Contains(r.Detail, want) {
			t.Errorf("the record's detail %q lacks %q", r.Detail, want)
		}
	}
	if strings.Contains(r.Detail, "output=") || strings.Contains(r.Detail, "q=") {
		t.Errorf("the record carries the query: %q", r.Detail)
	}
}

func TestASubjectIsLowerCasedAndRecordedAsTheTarget(t *testing.T) {
	se := newSourceEnv(t, authz.TierPassive, []string{"example.com"})
	var seen seenLog
	se.route(se.serveTLS(seen.handler(200, "[]")))

	if _, err := se.sourcesFor("Example.COM.").Fetch(t.Context(), srcName); err != nil {
		t.Fatal(err)
	}
	if q := seen.all()[0].query; q != "output=json&q=%25.example.com" {
		t.Errorf("query = %q", q)
	}
	if got := se.records()[0].Entry.Target; got != "example.com" {
		t.Errorf("target = %q", got)
	}
}

func TestALookupIsPassiveWhateverTheWarrantPermits(t *testing.T) {
	for _, tier := range []authz.Tier{authz.TierPassive, authz.TierActiveSafe, authz.TierIntrusive} {
		se := newSourceEnv(t, tier, []string{"example.com"})
		se.route(se.serveTLS(new(seenLog).handler(200, "[]")))
		if _, err := se.sources().Fetch(t.Context(), srcName); err != nil {
			t.Fatalf("warrant at %s: %v", tier, err)
		}
		if got := se.records()[0].Entry.Tier; got != "passive" {
			t.Errorf("warrant at %s: recorded at tier %q", tier, got)
		}
	}
}

func TestEachLookupIsOneRecordAndOneContact(t *testing.T) {
	se := newSourceEnv(t, authz.TierPassive, []string{"example.com"})
	var seen seenLog
	se.route(se.serveTLS(seen.handler(200, "[]")))
	s := se.sources()

	check := func(step string, wantRecords, wantContacts int) {
		t.Helper()
		if n := len(se.records()); n != wantRecords {
			t.Errorf("%s: %d records, want %d", step, n, wantRecords)
		}
		if n := len(seen.all()); n != wantContacts {
			t.Errorf("%s: the source was contacted %d times, want %d", step, n, wantContacts)
		}
	}
	for i := range 3 {
		if _, err := s.Fetch(t.Context(), srcName); err != nil {
			t.Fatal(err)
		}
		check(fmt.Sprintf("lookup %d", i+1), i+1, i+1)
	}

	// The answer is refused after the decision: one more record, no contact.
	se.resolver.fn = func(string, int) ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil }
	_, err := s.Fetch(t.Context(), srcName)
	wantRefused(t, err, authz.ErrAddressNotPermitted)
	check("refused answer", 5, 3)

	// The warrant ends: the decision itself is refused, one record, no contact.
	se.resolver.fn = nil
	if err := se.store.Revoke("w-1", testNow); err != nil {
		t.Fatal(err)
	}
	_, err = s.Fetch(t.Context(), srcName)
	wantRefused(t, err, authz.ErrNotActive)
	check("revoked", 6, 3)

	recs := se.records()
	for i, want := range []string{"passive-lookup", "passive-lookup", "passive-lookup", "passive-lookup", authz.ActionDNSRecheck, "passive-lookup"} {
		if recs[i].Entry.Action != want {
			t.Errorf("record %d is %q, want %q", i, recs[i].Entry.Action, want)
		}
	}
}

func TestALookupTheWarrantDoesNotAllowSendsAndResolvesNothing(t *testing.T) {
	type tc struct {
		name  string
		scope []string
		now   func() envOption
		want  error
	}
	cases := []tc{
		{"a subject the warrant does not cover", []string{"example.net"}, nil, authz.ErrOutOfScope},
		{"a name below the subject", []string{"www.example.com"}, nil, authz.ErrOutOfScope},
		{"an address range is not a domain", []string{"192.0.2.0/24"}, nil, authz.ErrOutOfScope},
		{"the warrant has not started", []string{"example.com"}, func() envOption { return withNow(windowStart.Add(-time.Minute)) }, authz.ErrNotActive},
		{"the warrant has ended", []string{"example.com"}, func() envOption { return withNow(windowEnd.Add(time.Second)) }, authz.ErrNotActive},
		{"the source's host is in the scope", []string{"example.com", srcHost}, nil, authz.ErrSourceInScope},
		{"the source's host is under a wildcard", []string{"example.com", "*.example.com"}, nil, authz.ErrSourceInScope},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var opts []envOption
			if c.now != nil {
				opts = append(opts, c.now())
			}
			se := newSourceEnv(t, authz.TierPassive, c.scope, opts...)
			srv := se.serveTLS(new(seenLog).handler(200, "[]"))
			se.route(srv)

			_, err := se.sources().Fetch(t.Context(), srcName)
			wantRefused(t, err, c.want)
			if srv.Hits() != 0 || len(se.dials()) != 0 {
				t.Fatal("a refused lookup reached the network")
			}
			if calls := se.resolver.Calls(); len(calls) != 0 {
				t.Fatalf("a refused lookup looked up %v: the decision comes before any name is resolved", calls)
			}
			recs := se.records()
			if len(recs) != 1 || recs[0].Entry.Outcome != authz.OutcomeRefused || recs[0].Entry.Reason == "" ||
				recs[0].Entry.Action != "passive-lookup" || recs[0].Entry.Tier != "passive" {
				t.Fatalf("records: %+v", recs)
			}
		})
	}
}

func TestARevokedOrUnknownWarrantStopsALookup(t *testing.T) {
	se := newSourceEnv(t, authz.TierPassive, []string{"example.com"})
	srv := se.serveTLS(new(seenLog).handler(200, "[]"))
	se.route(srv)

	s, err := se.layer.Sources(PassiveCheck{WarrantID: "nope", RunID: "run-1", Subject: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Fetch(t.Context(), srcName)
	wantRefused(t, err, authz.ErrWarrantNotFound)

	if err := se.store.Revoke("w-1", testNow); err != nil {
		t.Fatal(err)
	}
	_, err = se.sources().Fetch(t.Context(), srcName)
	wantRefused(t, err, authz.ErrNotActive)

	if srv.Hits() != 0 || len(se.dials()) != 0 || len(se.resolver.Calls()) != 0 {
		t.Fatal("a refused lookup went further than the decision")
	}
}

func TestASourceAtAnAddressItMustNotUseIsNotContacted(t *testing.T) {
	// The decision passes (the subject is covered, the source is not), so the
	// source's name is looked up, and its answer is what is refused. Naming an
	// address in the scope does not make it acceptable for a source, and an
	// address the scope covers is refused because it would be the target.
	answers := map[string]struct {
		scope  []string
		answer string
		also   error
	}{
		"loopback":                         {nil, "127.0.0.1", nil},
		"IPv6 loopback":                    {nil, "::1", nil},
		"IPv4-mapped loopback":             {nil, "::ffff:127.0.0.1", nil},
		"private":                          {nil, "10.1.2.3", nil},
		"private 192.168/16":               {nil, "192.168.1.1", nil},
		"cloud metadata":                   {nil, "169.254.169.254", nil},
		"IPv6 link-local":                  {nil, "fe80::1", nil},
		"IPv6 unique local":                {nil, "fd00::1", nil},
		"shared address space":             {nil, "100.64.0.1", nil},
		"unspecified":                      {nil, "0.0.0.0", nil},
		"multicast":                        {nil, "224.0.0.1", nil},
		"benchmarking":                     {nil, "198.18.0.1", nil},
		"unassigned IPv6 space":            {nil, "4000::1", nil},
		"NAT64 loopback":                   {nil, "64:ff9b::7f00:1", nil},
		"NAT64 cloud metadata":             {nil, "64:ff9b::a9fe:a9fe", nil},
		"6to4 private":                     {nil, "2002:a00:1::1", nil},
		"public then loopback":             {nil, "192.0.2.10 127.0.0.1", nil},
		"loopback then public":             {nil, "127.0.0.1 192.0.2.10", nil},
		"public then NAT64 private":        {nil, "192.0.2.10 64:ff9b::a00:1", nil},
		"private, and the scope names it":  {[]string{"example.com", "10.0.0.0/24"}, "10.0.0.9", nil},
		"loopback, and the scope names it": {[]string{"example.com", "127.0.0.1"}, "127.0.0.1", nil},
		"public, and the scope covers it":  {[]string{"example.com", "192.0.2.0/24"}, srcAddr, authz.ErrSourceInScope},
		"public IPv6, scope covers it":     {[]string{"example.com", "2001:db8::/48"}, "2001:db8::50", authz.ErrSourceInScope},
		"covered address behind NAT64":     {[]string{"example.com", "192.0.2.0/24"}, "64:ff9b::c000:232", authz.ErrSourceInScope},
		"covered address behind 6to4":      {[]string{"example.com", "192.0.2.0/24"}, "2002:c000:232::1", authz.ErrSourceInScope},
		"covered address, one of several":  {[]string{"example.com", "192.0.2.0/24"}, "203.0.113.5 192.0.2.50", authz.ErrSourceInScope},
	}
	for name, c := range answers {
		t.Run(name, func(t *testing.T) {
			scope := c.scope
			if scope == nil {
				scope = []string{"example.com"}
			}
			se := newSourceEnv(t, authz.TierPassive, scope, withDNS(map[string]string{srcHost: c.answer}))
			srv := se.serveTLS(new(seenLog).handler(200, "[]"))
			se.route(srv)

			_, err := se.sources().Fetch(t.Context(), srcName)
			wantRefused(t, err, authz.ErrAddressNotPermitted)
			if c.also != nil && !errors.Is(err, c.also) {
				t.Errorf("the refusal does not say %q: %v", c.also, err)
			}
			if srv.Hits() != 0 || len(se.dials()) != 0 {
				t.Fatal("a source at an address it must not use was contacted")
			}
			if calls := se.resolver.Calls(); len(calls) != 1 || calls[0] != srcHost {
				t.Fatalf("lookups = %v, want exactly the source's", calls)
			}
			// The lookup was decided by name, which is on record; then the answer
			// was refused, which is on record too.
			recs := se.records()
			if len(recs) != 2 {
				t.Fatalf("records: %+v", recs)
			}
			if recs[0].Entry.Action != "passive-lookup" || recs[0].Entry.Outcome != authz.OutcomeAllowed {
				t.Errorf("first record: %+v", recs[0].Entry)
			}
			ref := recs[1].Entry
			if ref.Action != authz.ActionDNSRecheck || ref.Outcome != authz.OutcomeRefused || ref.Target != srcHost ||
				ref.Tier != "passive" || ref.WarrantID != "w-1" || ref.RunID != "run-1" || ref.Reason == "" ||
				!strings.Contains(ref.Detail, srcName) {
				t.Errorf("second record: %+v", ref)
			}
		})
	}
}

func TestAnEmptyOrFailedLookupOfTheSourceSendsNothing(t *testing.T) {
	for name, fn := range map[string]func(string, int) ([]netip.Addr, error){
		"no addresses":   func(string, int) ([]netip.Addr, error) { return nil, nil },
		"a lookup error": func(string, int) ([]netip.Addr, error) { return nil, errors.New("no such host") },
	} {
		t.Run(name, func(t *testing.T) {
			se := newSourceEnv(t, authz.TierPassive, []string{"example.com"})
			srv := se.serveTLS(new(seenLog).handler(200, "[]"))
			se.route(srv)
			se.resolver.fn = fn
			if _, err := se.sources().Fetch(t.Context(), srcName); err == nil {
				t.Fatal("the lookup went ahead")
			}
			if srv.Hits() != 0 || len(se.dials()) != 0 {
				t.Fatal("something was sent")
			}
		})
	}
}

func TestARedirectFromASourceIsNeverFollowed(t *testing.T) {
	for name, location := range map[string]string{
		"to the same host":    "https://" + srcHost + "/elsewhere",
		"to another host":     "https://other.example.net/",
		"to the subject":      "https://www.example.com/",
		"to a plain http URL": "http://" + srcHost + "/",
		"to a relative path":  "/next",
		"to an address":       "https://127.0.0.1/",
	} {
		t.Run(name, func(t *testing.T) {
			se := newSourceEnv(t, authz.TierPassive, []string{"example.com"})
			var hits int
			var mu sync.Mutex
			srv := se.serveTLS(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				hits++
				mu.Unlock()
				http.Redirect(w, r, location, http.StatusFound)
			})
			se.route(srv)

			_, err := se.sources().Fetch(t.Context(), srcName)
			if !errors.Is(err, ErrSourceAnswer) || errors.Is(err, ErrRefused) {
				t.Fatalf("error = %v, want an unusable answer", err)
			}
			if !strings.Contains(err.Error(), "redirect") || !strings.Contains(err.Error(), "302") || strings.Contains(err.Error(), location) {
				t.Errorf("the error should say it was a redirect, give the status and not repeat where it pointed: %v", err)
			}
			if srv.Hits() != 1 || len(se.dials()) != 1 {
				t.Fatalf("the source was contacted %d times over %d connections, want one", srv.Hits(), len(se.dials()))
			}
			if calls := se.resolver.Calls(); len(calls) != 1 {
				t.Fatalf("a redirect led to a lookup of %v", calls)
			}
			if n := len(se.records()); n != 1 {
				t.Fatalf("%d records for one request", n)
			}
		})
	}
}

func TestOnlyAnOKAnswerIsReturned(t *testing.T) {
	for _, status := range []int{204, 301, 304, 400, 401, 403, 404, 429, 500, 503} {
		se := newSourceEnv(t, authz.TierPassive, []string{"example.com"})
		se.route(se.serveTLS(new(seenLog).handler(status, "something")))
		ans, err := se.sources().Fetch(t.Context(), srcName)
		if !errors.Is(err, ErrSourceAnswer) || ans != nil {
			t.Errorf("status %d: answer %v, error %v", status, ans, err)
		} else if !strings.Contains(err.Error(), fmt.Sprint(status)) {
			t.Errorf("status %d is not in the error: %v", status, err)
		}
	}
}

func TestAnAnswerIsCutAtTheConfiguredSize(t *testing.T) {
	se := newSourceEnv(t, authz.TierPassive, []string{"example.com"},
		withSettings(func(s *settings.Settings) {
			s.Discovery.Sources = map[string]string{srcName: srcHost}
			s.HTTP.MaxBodyBytes = 1024
		}))
	se.route(se.serveTLS(new(seenLog).handler(200, strings.Repeat("x", 5000))))
	ans, err := se.sources().Fetch(t.Context(), srcName)
	if err != nil {
		t.Fatal(err)
	}
	if len(ans.Body) != 1024 || !ans.Truncated {
		t.Fatalf("body of %d bytes, truncated=%v", len(ans.Body), ans.Truncated)
	}
}

func TestNothingIsRememberedBetweenLookups(t *testing.T) {
	se := newSourceEnv(t, authz.TierPassive, []string{"example.com"})
	var seen seenLog
	// A server that tries to set a cookie on every answer.
	srv := se.serveTLS(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "synthetic", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		seen.handler(200, "[]")(w, r)
	})
	se.route(srv)
	s := se.sources()
	for range 2 {
		if _, err := s.Fetch(t.Context(), srcName); err != nil {
			t.Fatal(err)
		}
	}
	reqs := seen.all()
	if len(reqs) != 2 {
		t.Fatalf("%d requests", len(reqs))
	}
	for i, r := range reqs {
		if c := r.header.Get("Cookie"); c != "" {
			t.Errorf("request %d carried the cookie %q", i+1, c)
		}
	}
}

func TestTheSourceMustPresentACertificateWeTrust(t *testing.T) {
	t.Run("an untrusted certificate", func(t *testing.T) {
		se := newSourceEnv(t, authz.TierPassive, []string{"example.com"})
		srv := se.serveUntrusted(new(seenLog).handler(200, "[]"))
		se.route(srv)
		_, err := se.sources().Fetch(t.Context(), srcName)
		if err == nil || errors.Is(err, ErrRefused) {
			t.Fatalf("error = %v, want a certificate failure", err)
		}
		if srv.Hits() != 0 {
			t.Fatal("a request was sent to a source that could not be authenticated")
		}
	})
	t.Run("a certificate for another name", func(t *testing.T) {
		// The shared test certificate covers example.com names, not example.net.
		se := newSourceEnv(t, authz.TierPassive, []string{"example.com"},
			withSettings(func(s *settings.Settings) { s.Discovery.Sources = map[string]string{srcName: "ct.example.net"} }),
			withDNS(map[string]string{"ct.example.net": srcAddr}))
		srv := se.serveTLS(new(seenLog).handler(200, "[]"))
		se.route(srv)
		_, err := se.sources().Fetch(t.Context(), srcName)
		if err == nil || errors.Is(err, ErrRefused) {
			t.Fatalf("error = %v, want a certificate failure", err)
		}
		if srv.Hits() != 0 {
			t.Fatal("a request was sent to a source whose certificate is for another name")
		}
	})
}

func TestALookupThatCannotBeRecordedSendsNothing(t *testing.T) {
	se := newSourceEnv(t, authz.TierPassive, []string{"example.com"}, withSink(&failingSink{after: 0}))
	srv := se.serveTLS(new(seenLog).handler(200, "[]"))
	se.route(srv)
	_, err := se.sources().Fetch(t.Context(), srcName)
	if err == nil {
		t.Fatal("a lookup that could not be recorded went ahead")
	}
	if srv.Hits() != 0 || len(se.dials()) != 0 || len(se.resolver.Calls()) != 0 {
		t.Fatal("something was done without a record")
	}
}

func TestACancelledLookupIsNotRecorded(t *testing.T) {
	se := newSourceEnv(t, authz.TierPassive, []string{"example.com"})
	se.route(se.serveTLS(new(seenLog).handler(200, "[]")))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := se.sources().Fetch(ctx, srcName); !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v", err)
	}
	if n := len(se.records()); n != 0 {
		t.Fatalf("%d records for a lookup that was never attempted", n)
	}
}

func TestTheSourceIsRateLimitedLikeAnyOtherHost(t *testing.T) {
	se := newSourceEnv(t, authz.TierPassive, []string{"example.com"},
		withSettings(func(s *settings.Settings) {
			s.Discovery.Sources = map[string]string{srcName: srcHost}
			s.RateLimit = addrRates(1000, 1, 1000, 1)
		}))
	se.route(se.serveTLS(new(seenLog).handler(200, "[]")))
	s := se.sources()
	for range 2 {
		if _, err := s.Fetch(t.Context(), srcName); err != nil {
			t.Fatal(err)
		}
	}
	// The second lookup had to wait a second for the source's host.
	if got := longSleeps(se.clock); len(got) != 1 || !nearSecond(got[0]) {
		t.Fatalf("waits of a tenth of a second or more: %v, want one of about a second", got)
	}
	// The limiter knows the source's host and address, never the subject.
	lim := se.layer.limiter
	lim.mu.Lock()
	defer lim.mu.Unlock()
	if _, ok := lim.hosts.m[srcHost]; !ok {
		t.Errorf("the source's host has no bucket: %v", keys(lim.hosts.m))
	}
	if _, ok := lim.hosts.m["example.com"]; ok {
		t.Error("the subject was rate limited as if it had been contacted")
	}
	if _, ok := lim.addrs.m[srcAddr]; !ok {
		t.Errorf("the source's address has no bucket: %v", keys(lim.addrs.m))
	}
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestSeveralLookupsAtOnceAreEachDecidedAndRecorded(t *testing.T) {
	se := newSourceEnv(t, authz.TierPassive, []string{"example.com"})
	var seen seenLog
	se.route(se.serveTLS(seen.handler(200, "[]")))
	s := se.sources()
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.Fetch(t.Context(), srcName)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := len(se.records()); n != 8 {
		t.Fatalf("%d records for 8 lookups", n)
	}
	if n := len(seen.all()); n != 8 {
		t.Fatalf("%d contacts for 8 lookups", n)
	}
}

// Building a lookup.

func TestALookupMustBeWellFormed(t *testing.T) {
	se := newSourceEnv(t, authz.TierPassive, []string{"example.com"})
	for name, subject := range map[string]string{
		"empty":                 "",
		"one label":             "example",
		"a path":                "example.com/",
		"a path below":          "example.com/x",
		"a query":               "example.com?x=1",
		"a fragment":            "example.com#x",
		"userinfo":              "user@example.com",
		"a port":                "example.com:443",
		"a space":               "exa mple.com",
		"a leading space":       " example.com",
		"a trailing space":      "example.com ",
		"a tab":                 "example.com\t",
		"a newline":             "example.com\n",
		"a CRLF injection":      "example.com\r\nX-Evil: 1",
		"a percent escape":      "example%2ecom",
		"an ampersand":          "example.com&output=xml",
		"a semicolon":           "example.com;x",
		"a wildcard":            "*.example.com",
		"an IPv4 address":       "192.0.2.1",
		"an IPv6 address":       "2001:db8::1",
		"a bracketed address":   "[2001:db8::1]",
		"a mapped address":      "::ffff:192.0.2.1",
		"an empty label":        "example..com",
		"a leading dot":         ".example.com",
		"two trailing dots":     "example.com..",
		"a leading hyphen":      "-example.com",
		"a trailing hyphen":     "example-.com",
		"an underscore":         "ex_ample.com",
		"non-ASCII":             "exämple.com",
		"a numeric last label":  "example.123",
		"a very long name":      strings.Repeat("a.", 130) + "com",
		"a very long label":     strings.Repeat("a", 64) + ".com",
		"a NUL byte":            "example.com\x00",
		"a backslash":           `example.com\x`,
		"a dot-dot":             "example.com/..",
		"a lookalike full stop": "example。com",
	} {
		_, err := se.layer.Sources(PassiveCheck{WarrantID: "w-1", RunID: "run-1", Subject: subject})
		if !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%s (%q): error = %v, want it to be refused as an invalid request", name, subject, err)
		}
	}
	if n := len(se.records()); n != 0 {
		t.Errorf("%d records for lookups that were never built", n)
	}
	if calls := se.resolver.Calls(); len(calls) != 0 {
		t.Errorf("looked up %v", calls)
	}
}

func TestALookupNeedsAWarrantARunAndASource(t *testing.T) {
	se := newSourceEnv(t, authz.TierPassive, []string{"example.com"})
	for name, c := range map[string]PassiveCheck{
		"no warrant": {RunID: "run-1", Subject: "example.com"},
		"no run":     {WarrantID: "w-1", Subject: "example.com"},
		"blank ids":  {WarrantID: " ", RunID: "\t", Subject: "example.com"},
	} {
		if _, err := se.layer.Sources(c); err == nil {
			t.Errorf("%s: a lookup was built", name)
		}
	}

	none := newEnv(t, []string{"example.com"}, authz.TierPassive)
	_, err := none.layer.Sources(PassiveCheck{WarrantID: "w-1", RunID: "run-1", Subject: "example.com"})
	if err == nil || !strings.Contains(err.Error(), "discovery.sources") {
		t.Errorf("with no source listed: %v", err)
	}

	s := se.sources()
	if got := s.Names(); len(got) != 1 || got[0] != srcName {
		t.Errorf("names = %v", got)
	}
	for _, name := range []string{"", "other", "Certificate-Transparency", srcName + " ", "https://" + srcHost, srcHost} {
		if _, err := s.Fetch(t.Context(), name); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("a source named %q: %v", name, err)
		}
	}
	if n := len(se.records()); n != 0 {
		t.Errorf("%d records for lookups that were never attempted", n)
	}
}

func TestAPassiveCheckStillGetsNoClientAndTheErrorSaysWhereToGo(t *testing.T) {
	se := newSourceEnv(t, authz.TierPassive, []string{"example.com"})
	_, err := se.layer.Client(Check{WarrantID: "w-1", RunID: "run-1", Tier: authz.TierPassive})
	if err == nil || !strings.Contains(err.Error(), "Sources") {
		t.Fatalf("error = %v", err)
	}
}

func TestNoSubjectCanChangeWhereOrWhatASourceIsAsked(t *testing.T) {
	// Subjects are validated before a lookup is built, so these never get this
	// far; the request is built to be safe anyway, so that a later loosening of
	// the validation cannot turn a subject into a path, a host or a parameter.
	srv := sourceServer{host: srcHost, shape: sourceShapes[srcName]}
	for _, subject := range []string{
		"example.com", "example.com&output=xml", "example.com#frag", "example.com/../x", "a@b.example.com",
		"example.com\r\nX: y", "example.com%0d%0a", "[::1]", "example.com?x=1", " example.com", "example.com;x=1",
		"//other.example.net", "example.com\\@other.example.net", "ex ample.com", "é.example.com", "",
	} {
		b := newSourceBinding(srcName, srv, subject)
		u, err := url.Parse(b.target)
		if err != nil {
			t.Fatalf("%q: %v", subject, err)
		}
		q := u.Query()
		if u.Scheme != "https" || u.Host != srcHost || u.Path != "/" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
			t.Errorf("%q: the URL is %s", subject, b.target)
		}
		if len(q) != 2 || q.Get("output") != "json" || q.Get("q") != "%."+subject {
			t.Errorf("%q: the query is %v", subject, q)
		}
	}
}

func TestEverySourceTheSettingsKnowHasAShapeAndNotTheOtherWayRound(t *testing.T) {
	var shapes []string
	for name := range sourceShapes {
		shapes = append(shapes, name)
	}
	sort.Strings(shapes)
	known := settings.KnownSources()
	sort.Strings(known)
	if strings.Join(shapes, ",") != strings.Join(known, ",") {
		t.Fatalf("the settings know %v and the transport can ask %v", known, shapes)
	}
	for name, sh := range sourceShapes {
		// A shape says what it asks and where the subject goes: in the query, or as
		// the last segment of a path that ends in a slash.
		if !strings.HasPrefix(sh.path, "/") || sh.accept == "" || (sh.query == nil && !sh.subjectInPath) ||
			(sh.subjectInPath && !strings.HasSuffix(sh.path, "/")) || (!sh.subjectInPath && strings.HasSuffix(sh.path, "/") && sh.path != "/") {
			t.Errorf("%s has an incomplete shape: %+v", name, sh)
		}
	}
	if _, err := newSourceServers(map[string]string{"nothing-like-it": srcHost}); err == nil {
		t.Error("a source the transport cannot ask was accepted")
	}
}

func TestTheLayerKeepsItsOwnCopyOfTheSourceList(t *testing.T) {
	listed := map[string]string{srcName: srcHost}
	se := newSourceEnv(t, authz.TierPassive, []string{"example.com"},
		withSettings(func(s *settings.Settings) { s.Discovery.Sources = listed }))
	var seen seenLog
	se.route(se.serveTLS(seen.handler(200, "[]")))
	s := se.sources()

	// Whoever holds the settings changes the map after the layer was built.
	listed[srcName] = "evil.example.net"
	delete(listed, srcName)

	if _, err := s.Fetch(t.Context(), srcName); err != nil {
		t.Fatal(err)
	}
	if calls := se.resolver.Calls(); len(calls) != 1 || calls[0] != srcHost {
		t.Fatalf("looked up %v after the settings map was changed", calls)
	}
	if got := se.sourcesFor("example.com").Names(); len(got) != 1 {
		t.Fatalf("names = %v", got)
	}
}

// FuzzNormalizeSubject holds the one parser that turns a caller's text into
// part of a request. Whatever it accepts is plain, is stable when read again,
// and cannot change the URL a lookup is built into.
func FuzzNormalizeSubject(f *testing.F) {
	for _, s := range []string{
		"example.com", "Example.COM.", "a.b.example.com", "xn--bcher-kva.example", "example", "",
		"example.com/", "example.com?x", "example.com#x", "u@example.com", "example.com:443", "192.0.2.1",
		"2001:db8::1", "example.com\r\nX: y", "ex ample.com", "*.example.com", "example.com&output=xml",
		"-a.example.com", "example..com", "a.example.123", "example.com\x00", "example。com",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got, err := normalizeSubject(s)
		if err != nil {
			return
		}
		if got == "" || len(got) > maxHostLen || strings.HasPrefix(got, ".") || strings.HasSuffix(got, ".") || strings.Contains(got, "..") {
			t.Fatalf("%q was accepted as %q", s, got)
		}
		for i := 0; i < len(got); i++ {
			if c := got[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '.' {
				t.Fatalf("%q was accepted as %q, which has %q in it", s, got, c)
			}
		}
		if again, err := normalizeSubject(got); err != nil || again != got {
			t.Fatalf("%q is accepted as %q but reading that again gives %q, %v", s, got, again, err)
		}
		if _, err := netip.ParseAddr(got); err == nil {
			t.Fatalf("%q was accepted as the address %q", s, got)
		}
		// Every kind of source builds a URL the subject cannot steer: same scheme,
		// host and start of the path whatever it is, every parameter reads back
		// whole, and the URL reads back as it was written (which the enforcer's
		// check of the one URL it may send relies on).
		for name, shape := range sourceShapes {
			if why := builtProblem(shape, got); why != "" {
				t.Fatalf("%s: %q: %s", name, got, why)
			}
			target := shape.build(srcHost, got)
			if u, err := url.Parse(target); err != nil || u.String() != target {
				t.Fatalf("%s: %q builds %q, which does not read back as written", name, got, target)
			}
		}
		if q := newSourceBinding(srcName, sourceServer{host: srcHost, shape: sourceShapes[srcName]}, got); !strings.Contains(q.target, "q=%25.") {
			t.Fatalf("%q builds %q", got, q.target)
		}
	})
}

func TestSourcesReportTheSubjectTheyAreBoundTo(t *testing.T) {
	se := newSourceEnv(t, authz.TierPassive, []string{"example.com"})
	if got := se.sourcesFor("Example.COM.").Subject(); got != "example.com" {
		t.Errorf("subject = %q", got)
	}
}
