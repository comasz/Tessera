package transport

import (
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
)

// Every kind of source the settings know gets the same narrow path. These tests
// run each protection once per known source name, so a source added later
// cannot be added without them, and a protection that only holds for the first
// source cannot go unnoticed.

// question is what a source of one kind is expected to be sent. It is written
// out here, apart from the shapes in source.go, so a change to a shape has to
// be made twice.
type question struct {
	path   string
	query  string // the raw query, as it goes on the wire
	accept string
	keys   int // how many parameters the query has
}

var questions = map[string]question{
	settings.SourceCertificateTransparency: {"/", "output=json&q=%25.example.com", "application/json", 2},
	settings.SourcePassiveDNS:              {"/pdns/query", "name=%2A.example.com", "application/x-ndjson", 1},
}

// onlySource lists one source, on the usual host.
func onlySource(name string) envOption {
	return withSettings(func(s *settings.Settings) { s.Discovery.Sources = map[string]string{name: srcHost} })
}

// eachSource runs fn once for every source name the settings know.
func eachSource(t *testing.T, fn func(t *testing.T, name string)) {
	t.Helper()
	known := settings.KnownSources()
	if len(known) < 2 {
		t.Fatalf("the settings know only %v", known)
	}
	for _, name := range known {
		t.Run(name, func(t *testing.T) { fn(t, name) })
	}
}

func TestEverySourceHasAnExpectedQuestion(t *testing.T) {
	var have, want []string
	for name := range questions {
		have = append(have, name)
	}
	want = append(want, settings.KnownSources()...)
	sort.Strings(have)
	sort.Strings(want)
	if strings.Join(have, ",") != strings.Join(want, ",") {
		t.Fatalf("the tests expect questions for %v and the settings know %v", have, want)
	}
}

func TestEverySourceIsAskedItsOneFixedQuestion(t *testing.T) {
	eachSource(t, func(t *testing.T, name string) {
		want := questions[name]
		se := newSourceEnv(t, authz.TierPassive, []string{"example.com"}, onlySource(name))
		var seen seenLog
		se.route(se.serveTLS(seen.handler(200, "{}")))

		ans, err := se.sources().Fetch(t.Context(), name)
		if err != nil {
			t.Fatal(err)
		}
		if ans.Source != name {
			t.Errorf("the answer says it is from %q", ans.Source)
		}
		reqs := seen.all()
		if len(reqs) != 1 {
			t.Fatalf("the source was sent %d requests", len(reqs))
		}
		got := reqs[0]
		if got.method != "GET" || got.host != srcHost || got.path != want.path || got.query != want.query {
			t.Errorf("the source was sent %+v, want GET %s?%s", got, want.path, want.query)
		}
		for k := range got.header {
			switch k {
			case "Accept", "User-Agent", "Connection":
			default:
				t.Errorf("the request carried a %s header", k)
			}
		}
		if got.header.Get("Accept") != want.accept || got.header.Get("User-Agent") != "Tessera" {
			t.Errorf("headers = %v", got.header)
		}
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
		if r.Outcome != authz.OutcomeAllowed || r.Action != "passive-lookup" || r.Target != "example.com" || r.Tier != "passive" {
			t.Errorf("record = %+v", r)
		}
		for _, wantText := range []string{"source " + name, srcHost, "<query omitted>"} {
			if !strings.Contains(r.Detail, wantText) {
				t.Errorf("the record's detail %q lacks %q", r.Detail, wantText)
			}
		}
		if strings.Contains(r.Detail, "name=") || strings.Contains(r.Detail, "output=") || strings.Contains(r.Detail, "*") {
			t.Errorf("the record carries the query: %q", r.Detail)
		}
	})
}

func TestEverySourceTakesTheSubjectAsAPlainValueAndNothingElse(t *testing.T) {
	// Subjects are validated before a lookup is built, so these never get this
	// far; every shape is built to be safe anyway, so that a later loosening of
	// the validation cannot turn a subject into a path, a host or a parameter.
	hostile := []string{
		"example.com", "example.com&output=xml", "example.com&name=x", "example.com#frag", "example.com/../x",
		"a@b.example.com", "example.com\r\nX: y", "example.com%0d%0a", "[::1]", "example.com?x=1", " example.com",
		"example.com;x=1", "//other.example.net", "example.com\\@other.example.net", "ex ample.com", "é.example.com",
		"", "*.example.com", "example.com/pdns/query", "%2e%2e/x", "example.com\x00",
	}
	eachSource(t, func(t *testing.T, name string) {
		want := questions[name]
		srv := sourceServer{host: srcHost, shape: sourceShapes[name]}
		for _, subject := range hostile {
			b := newSourceBinding(name, srv, subject)
			u, err := url.Parse(b.target)
			if err != nil {
				t.Fatalf("%q: %v", subject, err)
			}
			if u.Scheme != "https" || u.Host != srcHost || u.Path != want.path || u.User != nil || u.Fragment != "" || u.Opaque != "" || u.ForceQuery {
				t.Errorf("%q: the URL is %s", subject, b.target)
			}
			q := u.Query()
			if len(q) != want.keys {
				t.Errorf("%q: the query is %v, want %d parameters", subject, q, want.keys)
			}
			// Every value the subject lands in comes back out whole, so no character
			// of it was read as part of the query's own syntax.
			own := sourceShapes[name].query(subject)
			for k, v := range own {
				if got := q[k]; len(got) != 1 || got[0] != v[0] {
					t.Errorf("%q: parameter %s is %q, want %q", subject, k, got, v)
				}
			}
		}
	})
}

func TestASourceClientAsksOnlyItsOwnQuestionWhenSeveralShareAHost(t *testing.T) {
	// One server may well answer several kinds of question. Each kind still has a
	// client that is bound to its own URL: the one for certificates cannot be made
	// to ask the passive DNS question, or the other way round.
	se := newSourceEnv(t, authz.TierPassive, []string{"example.com"}, withSettings(func(s *settings.Settings) {
		s.Discovery.Sources = map[string]string{
			settings.SourceCertificateTransparency: srcHost,
			settings.SourcePassiveDNS:              srcHost,
		}
	}))
	s := se.sources()
	if got := strings.Join(s.Names(), ","); got != "certificate-transparency,passive-dns" {
		t.Fatalf("names = %s", got)
	}

	for name, c := range s.clients {
		enf := c.http.Transport.(*enforcer)
		rt := &recordingRT{}
		enf.inner = rt
		for other, oc := range s.clients {
			_, err := send(enf, rawRequest(t, "GET", oc.source.target))
			if other == name {
				if err != nil {
					t.Errorf("%s was not allowed its own question: %v", name, err)
				}
				continue
			}
			if !errors.Is(err, ErrInvalidRequest) || errors.Is(err, ErrRefused) {
				t.Errorf("%s was allowed the question of %s: %v", name, other, err)
			}
		}
		if n := len(rt.sent()); n != 1 {
			t.Errorf("%s handed %d requests to the transport, want 1", name, n)
		}
	}
	if n := len(se.records()); n != len(s.clients) {
		t.Errorf("%d records for %d allowed questions", n, len(s.clients))
	}
}

func TestSourcesOnOneHostShareTheHostsRateLimit(t *testing.T) {
	// Two kinds of source on one host are one host to the limiter: asking both
	// does not give the host a second budget.
	se := newSourceEnv(t, authz.TierPassive, []string{"example.com"}, withSettings(func(s *settings.Settings) {
		s.Discovery.Sources = map[string]string{
			settings.SourceCertificateTransparency: srcHost,
			settings.SourcePassiveDNS:              srcHost,
		}
		s.RateLimit = addrRates(1000, 1, 1000, 1)
	}))
	se.route(se.serveTLS(new(seenLog).handler(200, "{}")))
	s := se.sources()
	for _, name := range s.Names() {
		if _, err := s.Fetch(t.Context(), name); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// The second kind had to wait a second for the host's slot.
	if got := longSleeps(se.clock); len(got) != 1 || !nearSecond(got[0]) {
		t.Fatalf("waits of a tenth of a second or more: %v, want one of about a second", got)
	}
}

func TestEverySourceIsRefusedWhatTheWarrantDoesNotAllow(t *testing.T) {
	cases := []struct {
		name  string
		scope []string
		want  error
	}{
		{"a subject the warrant does not cover", []string{"example.net"}, authz.ErrOutOfScope},
		{"a name below the subject", []string{"www.example.com"}, authz.ErrOutOfScope},
		{"the source's host is in the scope", []string{"example.com", srcHost}, authz.ErrSourceInScope},
		{"the source's host is under a wildcard", []string{"example.com", "*.example.com"}, authz.ErrSourceInScope},
	}
	eachSource(t, func(t *testing.T, name string) {
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				se := newSourceEnv(t, authz.TierPassive, c.scope, onlySource(name))
				srv := se.serveTLS(new(seenLog).handler(200, "{}"))
				se.route(srv)

				_, err := se.sources().Fetch(t.Context(), name)
				wantRefused(t, err, c.want)
				if srv.Hits() != 0 || len(se.dials()) != 0 || len(se.resolver.Calls()) != 0 {
					t.Fatal("a refused lookup went further than the decision")
				}
				recs := se.records()
				if len(recs) != 1 || recs[0].Entry.Outcome != authz.OutcomeRefused || recs[0].Entry.Action != "passive-lookup" {
					t.Fatalf("records: %+v", recs)
				}
			})
		}

		// A warrant that has been revoked, and one that is not known.
		se := newSourceEnv(t, authz.TierPassive, []string{"example.com"}, onlySource(name))
		srv := se.serveTLS(new(seenLog).handler(200, "{}"))
		se.route(srv)
		if err := se.store.Revoke("w-1", testNow); err != nil {
			t.Fatal(err)
		}
		_, err := se.sources().Fetch(t.Context(), name)
		wantRefused(t, err, authz.ErrNotActive)
		if srv.Hits() != 0 || len(se.dials()) != 0 {
			t.Fatal("a revoked warrant did not stop the lookup")
		}
	})
}

func TestEverySourceAtAnAddressItMustNotUseIsNotContacted(t *testing.T) {
	answers := map[string]struct {
		scope  []string
		answer string
	}{
		"loopback":                        {nil, "127.0.0.1"},
		"private":                         {nil, "10.1.2.3"},
		"cloud metadata":                  {nil, "169.254.169.254"},
		"NAT64 cloud metadata":            {nil, "64:ff9b::a9fe:a9fe"},
		"public then loopback":            {nil, "192.0.2.10 127.0.0.1"},
		"private, and the scope names it": {[]string{"example.com", "10.0.0.0/24"}, "10.0.0.9"},
		"public, and the scope covers it": {[]string{"example.com", "192.0.2.0/24"}, srcAddr},
		"covered address behind NAT64":    {[]string{"example.com", "192.0.2.0/24"}, "64:ff9b::c000:232"},
	}
	eachSource(t, func(t *testing.T, name string) {
		for what, c := range answers {
			t.Run(what, func(t *testing.T) {
				scope := c.scope
				if scope == nil {
					scope = []string{"example.com"}
				}
				se := newSourceEnv(t, authz.TierPassive, scope, onlySource(name), withDNS(map[string]string{srcHost: c.answer}))
				srv := se.serveTLS(new(seenLog).handler(200, "{}"))
				se.route(srv)

				_, err := se.sources().Fetch(t.Context(), name)
				wantRefused(t, err, authz.ErrAddressNotPermitted)
				if srv.Hits() != 0 || len(se.dials()) != 0 {
					t.Fatal("a source at an address it must not use was contacted")
				}
				if calls := se.resolver.Calls(); len(calls) != 1 || calls[0] != srcHost {
					t.Fatalf("lookups = %v, want exactly the source's", calls)
				}
				recs := se.records()
				if len(recs) != 2 || recs[0].Entry.Outcome != authz.OutcomeAllowed ||
					recs[1].Entry.Action != authz.ActionDNSRecheck || recs[1].Entry.Outcome != authz.OutcomeRefused ||
					!strings.Contains(recs[1].Entry.Detail, name) {
					t.Fatalf("records: %+v", recs)
				}
			})
		}
	})
}

func TestEverySourceAnswersOnlyWithAnOKAndNeverFollowsARedirect(t *testing.T) {
	eachSource(t, func(t *testing.T, name string) {
		for _, status := range []int{204, 301, 302, 304, 307, 400, 403, 404, 429, 500, 503} {
			se := newSourceEnv(t, authz.TierPassive, []string{"example.com"}, onlySource(name))
			var mu sync.Mutex
			var hits int
			srv := se.serveTLS(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				hits++
				mu.Unlock()
				w.Header().Set("Location", "https://"+srcHost+"/elsewhere")
				w.WriteHeader(status)
				_, _ = w.Write([]byte(`{"rrname":"www.example.com."}`))
			})
			se.route(srv)

			ans, err := se.sources().Fetch(t.Context(), name)
			if !errors.Is(err, ErrSourceAnswer) || errors.Is(err, ErrRefused) || ans != nil {
				t.Errorf("status %d: answer %v, error %v", status, ans, err)
			}
			mu.Lock()
			n := hits
			mu.Unlock()
			if n != 1 || len(se.dials()) != 1 || len(se.resolver.Calls()) != 1 || len(se.records()) != 1 {
				t.Errorf("status %d: %d hits, %d dials, %d lookups, %d records, want one of each",
					status, n, len(se.dials()), len(se.resolver.Calls()), len(se.records()))
			}
		}
	})
}

func TestEverySourceAnswerIsCutAtTheConfiguredSize(t *testing.T) {
	eachSource(t, func(t *testing.T, name string) {
		se := newSourceEnv(t, authz.TierPassive, []string{"example.com"}, onlySource(name),
			withSettings(func(s *settings.Settings) {
				s.Discovery.Sources = map[string]string{name: srcHost}
				s.HTTP.MaxBodyBytes = 1024
			}))
		se.route(se.serveTLS(new(seenLog).handler(200, strings.Repeat("x", 5000))))
		ans, err := se.sources().Fetch(t.Context(), name)
		if err != nil {
			t.Fatal(err)
		}
		if len(ans.Body) != 1024 || !ans.Truncated {
			t.Fatalf("body of %d bytes, truncated=%v", len(ans.Body), ans.Truncated)
		}
	})
}

func TestASourceTheLayerCannotAskStopsTheLayerBeingBuilt(t *testing.T) {
	// The settings are the only way a name gets into the allow-list, and they
	// refuse a name they do not know; the layer refuses one it cannot ask as well.
	for _, name := range settings.KnownSources() {
		if _, err := newSourceServers(map[string]string{name: srcHost}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := newSourceServers(map[string]string{"passive_dns": srcHost}); err == nil {
		t.Error("a source named like a known one, but not it, was accepted")
	}
	if _, err := newSourceServers(map[string]string{"Passive-DNS": srcHost}); err == nil {
		t.Error("a source name in another case was accepted")
	}
}
