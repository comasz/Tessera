package transport

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
)

// wantRefused checks that err is a refusal for the given reasons.
func wantRefused(t *testing.T, err error, reasons ...error) {
	t.Helper()
	if err == nil {
		t.Fatal("the request was allowed, want a refusal")
	}
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("not reported as a refusal: %v", err)
	}
	for _, r := range reasons {
		if !errors.Is(err, r) {
			t.Fatalf("refusal does not say %q: %v", r, err)
		}
	}
}

func TestGetIsDecidedRecordedAndSent(t *testing.T) {
	e := newEnv(t, []string{"127.0.0.1"}, authz.TierActiveSafe)
	srv := e.serve(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Test", "yes")
		_, _ = io.WriteString(w, "hello")
	})

	resp, err := e.client(authz.TierActiveSafe).Get(t.Context(), srv.ip("/robots.txt?token=hunter2#frag"))
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 200 || string(resp.Body) != "hello" || resp.Header.Get("X-Test") != "yes" || resp.Truncated {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if resp.URL.Path != "/robots.txt" {
		t.Fatalf("final URL = %s", resp.URL)
	}

	recs := e.records()
	if len(recs) != 1 {
		t.Fatalf("one request must leave exactly one record, got %d", len(recs))
	}
	got := recs[0].Entry
	want := authz.Entry{
		WarrantID: "w-1", RunID: "run-1", Action: "http-get", Target: "127.0.0.1",
		Tier: "active-safe", Outcome: authz.OutcomeAllowed,
		Detail: "GET http://127.0.0.1:" + srv.port + "/robots.txt?<query omitted>",
	}
	if got != want {
		t.Fatalf("audit entry:\n got %+v\nwant %+v", got, want)
	}
	// The query could hold anything, so it is never written down.
	if b, _ := json.Marshal(recs[0]); strings.Contains(string(b), "hunter2") || strings.Contains(string(b), "frag") {
		t.Fatalf("the audit record kept part of the query or fragment: %s", b)
	}
}

func TestHeadIsRecordedAsHead(t *testing.T) {
	e := newEnv(t, []string{"127.0.0.1"}, authz.TierActiveSafe)
	var method string
	srv := e.serve(func(w http.ResponseWriter, r *http.Request) {
		method = r.Method
		w.Header().Set("Server", "example")
	})
	resp, err := e.client(authz.TierActiveSafe).Head(t.Context(), srv.ip("/"))
	if err != nil {
		t.Fatal(err)
	}
	if method != http.MethodHead || resp.Header.Get("Server") != "example" || len(resp.Body) != 0 {
		t.Fatalf("method=%s resp=%+v", method, resp)
	}
	if recs := e.records(); len(recs) != 1 || recs[0].Entry.Action != "http-head" {
		t.Fatalf("records: %+v", recs)
	}
}

func TestOnlyAllowedHeadersAreSent(t *testing.T) {
	e := newEnv(t, []string{"127.0.0.1"}, authz.TierActiveSafe,
		withSettings(func(s *settings.Settings) { s.HTTP.UserAgent = "Tessera-Test" }))
	var seen http.Header
	srv := e.serve(func(_ http.ResponseWriter, r *http.Request) { seen = r.Header.Clone() })

	_, err := e.client(authz.TierActiveSafe).Do(t.Context(), Request{
		URL: srv.ip("/"),
		// A key that is not in canonical form must still be recognised.
		Header: http.Header{"accept": {"text/html"}, "Accept-Language": {"en"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen.Get("User-Agent") != "Tessera-Test" || seen.Get("Accept") != "text/html" || seen.Get("Accept-Language") != "en" {
		t.Fatalf("headers seen: %v", seen)
	}
	for k := range seen {
		switch k {
		case "User-Agent", "Accept", "Accept-Language", "Connection":
		default:
			t.Errorf("the server received an unexpected %s header", k)
		}
	}
}

func TestEveryRequestOpensItsOwnConnection(t *testing.T) {
	// A connection checked under one warrant must never be reused for another
	// request, so keep-alives are off: each request is dialled and checked anew.
	e := newEnv(t, []string{"127.0.0.1"}, authz.TierActiveSafe)
	var mu sync.Mutex
	remotes := map[string]bool{}
	srv := e.serve(func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		remotes[r.RemoteAddr] = true
		mu.Unlock()
	})
	c := e.client(authz.TierActiveSafe)
	for range 3 {
		if _, err := c.Get(t.Context(), srv.ip("/")); err != nil {
			t.Fatal(err)
		}
	}
	if len(remotes) != 3 {
		t.Fatalf("3 requests used %d connections", len(remotes))
	}
}

func TestRefusedRequestsSendNothingAndLookUpNothing(t *testing.T) {
	named := []string{"app.example.com", "127.0.0.1"}
	tests := []struct {
		name   string
		scope  []string
		now    time.Time
		warrID string
		host   string // "" means the server's literal IP
		revoke bool
		want   error
	}{
		{"name outside the scope", named, testNow, "w-1", "blocked.example.net", false, authz.ErrOutOfScope},
		{"address outside the scope", []string{"app.example.com"}, testNow, "w-1", "", false, authz.ErrOutOfScope},
		{"wildcard does not cover the apex", []string{"*.example.com", "127.0.0.1"}, testNow, "w-1", "example.com", false, authz.ErrOutOfScope},
		{"before the window", named, windowStart.Add(-time.Second), "w-1", "", false, authz.ErrNotActive},
		{"at the end of the window", named, windowEnd, "w-1", "", false, authz.ErrNotActive},
		{"after the window", named, windowEnd.Add(time.Hour), "w-1", "", false, authz.ErrNotActive},
		{"revoked warrant", named, testNow, "w-1", "", true, authz.ErrNotActive},
		{"unknown warrant", named, testNow, "w-404", "", false, authz.ErrWarrantNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, tc.scope, authz.TierActiveSafe, withNow(tc.now),
				withDNS(map[string]string{"app.example.com": "127.0.0.1", "blocked.example.net": "127.0.0.1", "example.com": "127.0.0.1"}))
			srv := e.serve(func(http.ResponseWriter, *http.Request) {})
			if tc.revoke {
				if err := e.store.Revoke("w-1", testNow.Add(-time.Minute)); err != nil {
					t.Fatal(err)
				}
			}
			target := srv.ip("/")
			if tc.host != "" {
				target = srv.at(tc.host, "/")
			}
			c := e.clientFor(Check{WarrantID: tc.warrID, RunID: "run-1", Tier: authz.TierActiveSafe})

			_, err := c.Get(t.Context(), target)
			wantRefused(t, err, tc.want)

			if srv.Hits() != 0 {
				t.Errorf("a refused request reached the server %d times", srv.Hits())
			}
			// The decision comes before the lookup, so a name that is refused is
			// never even looked up.
			if calls := e.resolver.Calls(); len(calls) != 0 {
				t.Errorf("a refused request still looked up %v", calls)
			}
			recs := e.records()
			if len(recs) != 1 || recs[0].Entry.Outcome != authz.OutcomeRefused || recs[0].Entry.Reason == "" {
				t.Fatalf("a refusal must leave exactly one recorded refusal: %+v", recs)
			}
		})
	}
}

func TestTierGate(t *testing.T) {
	approval := &authz.Approval{RunID: "run-1", ApprovedBy: "op", At: windowStart.Add(2 * time.Minute)}
	tests := []struct {
		name     string
		warrant  authz.Tier
		check    authz.Tier
		approval *authz.Approval
		want     error // nil means allowed
	}{
		{"active-safe check under an active-safe warrant", authz.TierActiveSafe, authz.TierActiveSafe, nil, nil},
		{"active-safe check under an intrusive warrant", authz.TierIntrusive, authz.TierActiveSafe, nil, nil},
		{"active-safe check under a passive warrant", authz.TierPassive, authz.TierActiveSafe, nil, authz.ErrTierTooHigh},
		{"intrusive check under an active-safe warrant, even approved", authz.TierActiveSafe, authz.TierIntrusive, approval, authz.ErrTierTooHigh},
		{"intrusive check without approval", authz.TierIntrusive, authz.TierIntrusive, nil, authz.ErrNeedsApproval},
		{"intrusive check with approval", authz.TierIntrusive, authz.TierIntrusive, approval, nil},
		{"approval for another run", authz.TierIntrusive, authz.TierIntrusive,
			&authz.Approval{RunID: "run-9", ApprovedBy: "op", At: windowStart.Add(time.Minute)}, authz.ErrBadApproval},
		{"approval nobody gave", authz.TierIntrusive, authz.TierIntrusive,
			&authz.Approval{RunID: "run-1", At: windowStart.Add(time.Minute)}, authz.ErrBadApproval},
		{"approval from before the window", authz.TierIntrusive, authz.TierIntrusive,
			&authz.Approval{RunID: "run-1", ApprovedBy: "op", At: windowStart.Add(-time.Minute)}, authz.ErrApprovalWindow},
		{"approval dated in the future", authz.TierIntrusive, authz.TierIntrusive,
			&authz.Approval{RunID: "run-1", ApprovedBy: "op", At: testNow.Add(time.Hour)}, authz.ErrApprovalWindow},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, []string{"127.0.0.1"}, tc.warrant)
			srv := e.serve(func(http.ResponseWriter, *http.Request) {})
			c := e.clientFor(Check{WarrantID: "w-1", RunID: "run-1", Tier: tc.check, Approval: tc.approval})

			_, err := c.Get(t.Context(), srv.ip("/"))
			if tc.want == nil {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				if srv.Hits() != 1 {
					t.Fatalf("hits = %d", srv.Hits())
				}
				if r := e.records(); len(r) != 1 || r[0].Entry.Tier != tc.check.String() {
					t.Fatalf("records: %+v", r)
				}
				return
			}
			wantRefused(t, err, tc.want)
			if srv.Hits() != 0 {
				t.Fatal("a refused request reached the server")
			}
		})
	}
}

func TestApprovalIsCopiedWhenTheClientIsMade(t *testing.T) {
	e := newEnv(t, []string{"127.0.0.1"}, authz.TierIntrusive)
	srv := e.serve(func(http.ResponseWriter, *http.Request) {})
	approval := &authz.Approval{RunID: "run-1", ApprovedBy: "op", At: windowStart.Add(time.Minute)}
	c := e.clientFor(Check{WarrantID: "w-1", RunID: "run-1", Tier: authz.TierIntrusive, Approval: approval})

	// Changing the caller's value afterwards must not change what the client
	// presents: the approval belongs to the run it was given for.
	approval.RunID = "run-9"
	if _, err := c.Get(t.Context(), srv.ip("/")); err != nil {
		t.Fatalf("the client's approval changed after the fact: %v", err)
	}
}

func TestClientsNeedAWarrantARunAndARealTier(t *testing.T) {
	e := newEnv(t, []string{"127.0.0.1"}, authz.TierActiveSafe)
	tests := []struct {
		name  string
		check Check
		ok    bool
	}{
		{"complete", Check{WarrantID: "w-1", RunID: "r", Tier: authz.TierActiveSafe}, true},
		{"intrusive", Check{WarrantID: "w-1", RunID: "r", Tier: authz.TierIntrusive}, true},
		{"no warrant", Check{RunID: "r", Tier: authz.TierActiveSafe}, false},
		{"blank warrant", Check{WarrantID: "  ", RunID: "r", Tier: authz.TierActiveSafe}, false},
		{"no run", Check{WarrantID: "w-1", Tier: authz.TierActiveSafe}, false},
		{"no tier", Check{WarrantID: "w-1", RunID: "r"}, false},
		{"made-up tier", Check{WarrantID: "w-1", RunID: "r", Tier: authz.Tier(42)}, false},
		// A passive check sends nothing to the target, so it gets no client
		// that could: declaring passive and then calling the target would
		// otherwise slip a direct request in under the lowest tier.
		{"passive", Check{WarrantID: "w-1", RunID: "r", Tier: authz.TierPassive}, false},
	}
	for _, tc := range tests {
		_, err := e.layer.Client(tc.check)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v", tc.name, err)
		}
	}
}

func TestNewRefusesAnUnusableConfig(t *testing.T) {
	e := newEnv(t, []string{"127.0.0.1"}, authz.TierActiveSafe)
	if _, err := New(Config{Settings: settings.Default()}); err == nil {
		t.Error("a layer without an engine was built")
	}
	// The zero Settings has no timeouts; a layer must not run without them.
	if _, err := New(Config{Engine: e.engine}); err == nil {
		t.Error("a layer with zero settings was built")
	}
	bad := settings.Default()
	bad.Timeouts.Request = 0
	if _, err := New(Config{Engine: e.engine, Settings: bad}); err == nil {
		t.Error("a layer with no request timeout was built")
	}
	if _, err := New(Config{Engine: e.engine, Settings: settings.Default()}); err != nil {
		t.Errorf("defaults refused: %v", err)
	}
}

func TestAuditFailureRefusesTheRequest(t *testing.T) {
	// If the decision cannot be written down, nothing is sent.
	e := newEnv(t, []string{"127.0.0.1"}, authz.TierActiveSafe, withSink(&failingSink{after: 0}))
	srv := e.serve(func(http.ResponseWriter, *http.Request) {})

	_, err := e.client(authz.TierActiveSafe).Get(t.Context(), srv.ip("/"))
	wantRefused(t, err)
	if srv.Hits() != 0 {
		t.Fatal("a request went out although its record could not be written")
	}
}

func TestAuditFailureMidwayStopsTheRedirect(t *testing.T) {
	sink := &failingSink{after: 1} // the first decision is recorded, the second cannot be
	e := newEnv(t, []string{"127.0.0.1"}, authz.TierActiveSafe, withSink(sink))
	second := e.serve(func(http.ResponseWriter, *http.Request) {})
	first := e.serve(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, second.ip("/next"), http.StatusFound)
	})

	_, err := e.client(authz.TierActiveSafe).Get(t.Context(), first.ip("/"))
	wantRefused(t, err)
	if first.Hits() != 1 || second.Hits() != 0 {
		t.Fatalf("hits: first=%d second=%d", first.Hits(), second.Hits())
	}
}

func TestOneRecordPerRequestUnderConcurrency(t *testing.T) {
	e := newEnv(t, []string{"127.0.0.1"}, authz.TierActiveSafe)
	srv := e.serve(func(http.ResponseWriter, *http.Request) {})
	c := e.client(authz.TierActiveSafe)

	const n = 25
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := c.Get(context.Background(), srv.ip("/"))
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
	recs := e.records()
	if len(recs) != n || srv.Hits() != n {
		t.Fatalf("%d requests left %d records and %d hits", n, len(recs), srv.Hits())
	}
}

func TestACancelledRequestRecordsNothing(t *testing.T) {
	e := newEnv(t, []string{"127.0.0.1"}, authz.TierActiveSafe)
	srv := e.serve(func(http.ResponseWriter, *http.Request) {})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := e.client(authz.TierActiveSafe).Get(ctx, srv.ip("/"))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	// Nothing could have been sent, so the log must not say it was allowed.
	if n := len(e.records()); n != 0 || srv.Hits() != 0 {
		t.Fatalf("records=%d hits=%d", n, srv.Hits())
	}
}

func TestResponseSizeLimits(t *testing.T) {
	e := newEnv(t, []string{"127.0.0.1"}, authz.TierActiveSafe, withSettings(func(s *settings.Settings) {
		s.HTTP.MaxBodyBytes = 1024
		s.HTTP.MaxHeaderBytes = 2048
	}))
	srv := e.serve(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/exact":
			_, _ = w.Write([]byte(strings.Repeat("a", 1024)))
		case "/long":
			_, _ = w.Write([]byte(strings.Repeat("a", 100_000)))
		case "/headers":
			w.Header().Set("X-Big", strings.Repeat("b", 8192))
		}
	})
	c := e.client(authz.TierActiveSafe)

	resp, err := c.Get(t.Context(), srv.ip("/exact"))
	if err != nil || resp.Truncated || len(resp.Body) != 1024 {
		t.Fatalf("a body exactly at the limit must be complete: %v %+v", err, resp)
	}
	resp, err = c.Get(t.Context(), srv.ip("/long"))
	if err != nil || !resp.Truncated || len(resp.Body) != 1024 {
		t.Fatalf("a long body must be cut and marked: %v truncated=%v len=%d", err, resp != nil && resp.Truncated, len(resp.Body))
	}
	if _, err = c.Get(t.Context(), srv.ip("/headers")); err == nil {
		t.Fatal("headers over the limit were accepted")
	}
}

func TestRequestTimeout(t *testing.T) {
	e := newEnv(t, []string{"127.0.0.1"}, authz.TierActiveSafe, withSettings(func(s *settings.Settings) {
		s.Timeouts.Request = settings.Duration(200 * time.Millisecond)
	}))
	srv := e.serve(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(5 * time.Second):
		case <-r.Context().Done():
		}
	})
	start := time.Now()
	_, err := e.client(authz.TierActiveSafe).Get(t.Context(), srv.ip("/"))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("the request outlived its timeout")
	}
}

func TestTLSIsVerifiedAndReported(t *testing.T) {
	e := newEnv(t, []string{"example.com", "127.0.0.1"}, authz.TierActiveSafe,
		withDNS(map[string]string{"example.com": "127.0.0.1"}))
	srv := e.serveTLS(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "secure") })

	// The test certificate covers example.com, so the name in the URL is what
	// is checked against it even though the connection goes to an address.
	resp, err := e.client(authz.TierActiveSafe).Get(t.Context(), srv.at("example.com", "/"))
	if err != nil {
		t.Fatal(err)
	}
	if string(resp.Body) != "secure" || resp.TLS == nil || resp.TLS.Version < tls.VersionTLS12 {
		t.Fatalf("response: %+v", resp)
	}
}

func TestAnUntrustedCertificateIsAnErrorNotAnAllow(t *testing.T) {
	// This environment never trusts the test server's certificate. (All the
	// test servers share one certificate, so it needs its own trust pool.)
	e := newEnv(t, []string{"127.0.0.1"}, authz.TierActiveSafe)
	srv := e.serveUntrusted(func(http.ResponseWriter, *http.Request) {})

	_, err := e.client(authz.TierActiveSafe).Get(t.Context(), srv.ip("/"))
	if err == nil {
		t.Fatal("an untrusted certificate was accepted")
	}
	// It is not an authorization refusal: whether a bad certificate matters is
	// for the TLS checks to report, so the error must stay distinguishable.
	if errors.Is(err, ErrRefused) {
		t.Fatalf("a certificate failure was reported as a refusal: %v", err)
	}
	if !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("the error does not say what was wrong: %v", err)
	}
	if srv.Hits() != 0 {
		t.Fatal("a request was served over a connection that failed verification")
	}
}

func TestHTTPSToANameTheCertificateDoesNotCoverFails(t *testing.T) {
	// The test certificate covers example.com, *.example.com and the loopback
	// addresses, and nothing under example.org.
	e := newEnv(t, []string{"app.example.org", "127.0.0.1"}, authz.TierActiveSafe,
		withDNS(map[string]string{"app.example.org": "127.0.0.1"}))
	srv := e.serveTLS(func(http.ResponseWriter, *http.Request) {})

	_, err := e.client(authz.TierActiveSafe).Get(t.Context(), srv.at("app.example.org", "/"))
	if err == nil {
		t.Fatal("a certificate for another name was accepted")
	}
	if !strings.Contains(err.Error(), "certificate") || srv.Hits() != 0 {
		t.Fatalf("err=%v hits=%d", err, srv.Hits())
	}
}

func TestAnEndlessBodyIsCutNotAwaited(t *testing.T) {
	// A server that never stops sending must cost a bounded amount of memory and
	// time: the read stops at the limit and the connection is dropped.
	e := newEnv(t, []string{"127.0.0.1"}, authz.TierActiveSafe, withSettings(func(s *settings.Settings) {
		s.HTTP.MaxBodyBytes = 1024
		s.Timeouts.Request = settings.Duration(4 * time.Second)
	}))
	srv := e.serve(func(w http.ResponseWriter, r *http.Request) {
		chunk := []byte(strings.Repeat("x", 4096))
		for r.Context().Err() == nil {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
	})

	start := time.Now()
	resp, err := e.client(authz.TierActiveSafe).Get(t.Context(), srv.ip("/"))
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Truncated || len(resp.Body) != 1024 {
		t.Fatalf("truncated=%v len=%d", resp.Truncated, len(resp.Body))
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("the read waited on a body that never ends")
	}
}
