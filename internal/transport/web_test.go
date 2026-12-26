package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
)

// A front page is one GET of / that is read as far as its header block. These
// tests run it over loopback servers standing in for names that resolve to
// 127.0.0.1, which the warrant names as well so the address check lets them
// through.

var pageScope = []string{"app.example.com", "127.0.0.1"}

func pageDNS() envOption {
	return withDNS(map[string]string{"app.example.com": "127.0.0.1", "other.example.com": "127.0.0.1"})
}

// allow lists a test server's port among the ports a probe may use.
func (e *env) allow(tg *target) int {
	e.t.Helper()
	port, err := strconv.Atoi(tg.port)
	if err != nil {
		e.t.Fatal(err)
	}
	e.layer.ports[port] = struct{}{}
	return port
}

// servePage starts a plain web server and lists its port.
func (e *env) servePage(h http.HandlerFunc) (*target, int) {
	tg := e.serve(h)
	return tg, e.allow(tg)
}

// servePageTLS starts a TLS web server whose certificate the layer trusts.
func (e *env) servePageTLS(h http.HandlerFunc) (*target, int) {
	tg := e.serveTLS(h)
	return tg, e.allow(tg)
}

func newPageEnv(t *testing.T, opts ...envOption) *env {
	t.Helper()
	return newEnv(t, pageScope, authz.TierActiveSafe, append([]envOption{pageDNS()}, opts...)...)
}

func TestAPageIsOneGetOfTheRootAndReportsTheAnswer(t *testing.T) {
	e := newPageEnv(t)
	var (
		mu                sync.Mutex
		method, uri, host string
		sent              http.Header
	)
	srv, port := e.servePage(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		method, uri, host, sent = r.Method, r.URL.RequestURI(), r.Host, r.Header.Clone()
		mu.Unlock()
		w.Header().Set("Server", "example-httpd/1.0")
		w.Header().Add("X-Powered-By", "one")
		w.Header().Add("X-Powered-By", "two")
		w.Header().Set("Set-Cookie", "session=abc; HttpOnly")
		_, _ = io.WriteString(w, "<html>hello</html>")
	})

	pg, err := e.prober(authz.TierActiveSafe).Page(t.Context(), "app.example.com", port, false)
	if err != nil {
		t.Fatal(err)
	}
	if pg.Status != 200 || pg.Proto != "HTTP/1.1" || pg.Port != port || pg.Secure || pg.Redirect != nil {
		t.Fatalf("page = %+v", pg)
	}
	if got := pg.Header["Server"]; len(got) != 1 || got[0] != "example-httpd/1.0" {
		t.Errorf("Server = %v", got)
	}
	if got := pg.Header["X-Powered-By"]; len(got) != 2 {
		t.Errorf("X-Powered-By = %v, want both values", got)
	}

	mu.Lock()
	defer mu.Unlock()
	if method != http.MethodGet || uri != "/" || host != "app.example.com:"+strconv.Itoa(port) {
		t.Errorf("the server saw %s %s with host %s", method, uri, host)
	}
	// Connection: close is the transport's own, for a request that is the only one
	// on its connection. Nothing else goes out: no cookie, no language, no range.
	want := http.Header{"Accept": {pageAccept}, "User-Agent": {"Tessera"}, "Connection": {"close"}}
	if !reflect.DeepEqual(sent, want) {
		t.Errorf("headers sent = %v, want %v", sent, want)
	}
	if srv.Hits() != 1 {
		t.Errorf("%d requests reached the server", srv.Hits())
	}
}

func TestAPageIsOneDecidedAndRecordedRequest(t *testing.T) {
	e := newPageEnv(t)
	_, port := e.servePage(func(http.ResponseWriter, *http.Request) {})
	if _, err := e.prober(authz.TierActiveSafe).Page(t.Context(), "app.example.com", port, false); err != nil {
		t.Fatal(err)
	}
	recs := e.records()
	if len(recs) != 1 {
		t.Fatalf("records: %+v", recs)
	}
	r := recs[0].Entry
	if r.Action != "http-get" || r.Outcome != authz.OutcomeAllowed || r.Target != "app.example.com" ||
		r.WarrantID != "w-1" || r.RunID != "run-1" || r.Tier != "active-safe" ||
		r.Detail != "GET http://app.example.com:"+strconv.Itoa(port)+"/" {
		t.Fatalf("record: %+v", r)
	}
	if calls := e.resolver.Calls(); len(calls) != 1 || calls[0] != "app.example.com" {
		t.Fatalf("looked up %v, want the name once", calls)
	}
}

func TestAPageOverTLSIsReadOnlyWhenTheCertificateVerifies(t *testing.T) {
	e := newPageEnv(t)
	srv, port := e.servePageTLS(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	})
	pg, err := e.prober(authz.TierActiveSafe).Page(t.Context(), "app.example.com", port, true)
	if err != nil {
		t.Fatal(err)
	}
	if pg.Status != 200 || !pg.Secure || pg.Header["Strict-Transport-Security"][0] != "max-age=31536000" {
		t.Fatalf("page = %+v", pg)
	}
	if srv.Hits() != 1 {
		t.Fatalf("%d requests reached the server", srv.Hits())
	}
	if recs := e.records(); len(recs) != 1 || !strings.HasPrefix(recs[0].Entry.Detail, "GET https://app.example.com:") {
		t.Fatalf("records: %+v", recs)
	}
}

func TestACertificateThatDoesNotVerifyIsNeverSpokenTo(t *testing.T) {
	// A page is read over a verified channel or not at all. The certificate here
	// is one the layer does not trust, so the handshake ends and no request is
	// sent: the server's handler is never reached.
	e := newPageEnv(t)
	srv := e.serveUntrusted(func(http.ResponseWriter, *http.Request) {})
	port := e.allow(srv)
	_, err := e.prober(authz.TierActiveSafe).Page(t.Context(), "app.example.com", port, true)
	if err == nil || errors.Is(err, ErrRefused) || errors.Is(err, ErrNoConnection) {
		t.Fatalf("err = %v, want an ordinary error about the certificate", err)
	}
	if !strings.Contains(err.Error(), "certificate") {
		t.Errorf("the error does not say what was wrong: %v", err)
	}
	if srv.Hits() != 0 {
		t.Fatalf("%d requests were sent to a server whose certificate did not verify", srv.Hits())
	}
	if recs := e.records(); len(recs) != 1 || recs[0].Entry.Outcome != authz.OutcomeAllowed {
		t.Fatalf("records: %+v", recs)
	}
}

func TestTheSchemeIsTheCallersChoiceAndAWrongOneIsAnOrdinaryError(t *testing.T) {
	e := newPageEnv(t)
	plain, plainPort := e.servePage(func(http.ResponseWriter, *http.Request) {})
	secure, securePort := e.servePageTLS(func(http.ResponseWriter, *http.Request) {})
	p := e.prober(authz.TierActiveSafe)

	// TLS asked of a plain server: its answer is not a handshake.
	_, err := p.Page(t.Context(), "app.example.com", plainPort, true)
	if err == nil || errors.Is(err, ErrNoConnection) || errors.Is(err, ErrRefused) {
		t.Errorf("https on a plain port: err = %v", err)
	}
	if plain.Hits() != 0 {
		t.Errorf("the plain server was sent %d requests", plain.Hits())
	}
	// Plain HTTP asked of a TLS server: Go's server answers with a 400, which is
	// what a server says and so what is reported.
	pg, err := p.Page(t.Context(), "app.example.com", securePort, false)
	if err != nil || pg.Status != http.StatusBadRequest {
		t.Errorf("http on a TLS port: page %+v, err %v", pg, err)
	}
	if secure.Hits() != 0 {
		t.Errorf("the TLS server's handler was reached %d times", secure.Hits())
	}
}

func TestANameThatDoesNotExistAndAPortNobodyAcceptsOnAreFactsNotRefusals(t *testing.T) {
	e := newEnv(t, []string{"*.example.com", "127.0.0.1"}, authz.TierActiveSafe, pageDNS())
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	e.layer.ports[closedPort] = struct{}{}
	p := e.prober(authz.TierActiveSafe)

	_, err = p.Page(t.Context(), "app.example.com", closedPort, false)
	if !errors.Is(err, ErrNoConnection) || errors.Is(err, ErrRefused) {
		t.Errorf("a closed port: err = %v", err)
	}
	_, err = p.Page(t.Context(), "gone.example.com", closedPort, false)
	if !errors.Is(err, ErrNoSuchHost) || errors.Is(err, ErrRefused) || errors.Is(err, ErrNoConnection) {
		t.Errorf("a name with no address: err = %v", err)
	}
	recs := e.records()
	if len(recs) != 2 || recs[0].Entry.Outcome != authz.OutcomeAllowed || recs[1].Entry.Outcome != authz.OutcomeAllowed {
		t.Fatalf("records: %+v", recs)
	}
}

func TestAResolverFailureIsNeitherAMissingNameNorAClosedPort(t *testing.T) {
	e := newPageEnv(t)
	e.resolver.fn = func(host string, _ int) ([]netip.Addr, error) {
		return nil, &net.DNSError{Err: "server misbehaving", Name: host, IsTemporary: true}
	}
	_, port := e.servePage(func(http.ResponseWriter, *http.Request) {})
	_, err := e.prober(authz.TierActiveSafe).Page(t.Context(), "app.example.com", port, false)
	if err == nil || errors.Is(err, ErrNoSuchHost) || errors.Is(err, ErrNoConnection) || errors.Is(err, ErrRefused) {
		t.Fatalf("err = %v", err)
	}
}

func TestAServerThatIsNotSpeakingHTTPIsAnOrdinaryError(t *testing.T) {
	e := newPageEnv(t)
	srv := e.listenRaw(speaks("SSH-2.0-OpenSSH_9.6\r\n"))
	_, err := e.prober(authz.TierActiveSafe).Page(t.Context(), "app.example.com", srv.port, false)
	if err == nil || errors.Is(err, ErrNoConnection) || errors.Is(err, ErrRefused) {
		t.Fatalf("err = %v", err)
	}
}

func TestAHeaderBlockPastTheLimitIsAnErrorAndNotAReport(t *testing.T) {
	e := newPageEnv(t, withSettings(func(s *settings.Settings) { s.HTTP.MaxHeaderBytes = 1 << 10 }))
	_, port := e.servePage(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Big", strings.Repeat("a", 8<<10))
	})
	_, err := e.prober(authz.TierActiveSafe).Page(t.Context(), "app.example.com", port, false)
	if err == nil || errors.Is(err, ErrNoConnection) {
		t.Fatalf("err = %v", err)
	}
}

func TestTheBodyOfAPageIsNeverRead(t *testing.T) {
	// The server promises a gigabyte, sends the headers and then stops. A client
	// that read the body would wait for it until the request timeout.
	e := newPageEnv(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	_, port := e.servePage(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "1073741824")
		w.Header().Set("Server", "slow")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	start := time.Now()
	pg, err := e.prober(authz.TierActiveSafe).Page(t.Context(), "app.example.com", port, false)
	if err != nil || pg.Status != 200 || pg.Header["Server"][0] != "slow" {
		t.Fatalf("page %+v, err %v", pg, err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("the page took %v: its body was waited for", took)
	}
}

func TestWhyAPageFailedIsToldApartByTheError(t *testing.T) {
	dialFailed := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	readFailed := &net.OpError{Op: "read", Net: "tcp", Err: errors.New("connection reset by peer")}
	notFound := &net.DNSError{Err: "no such host", Name: "gone.example.com", IsNotFound: true}
	serverFailure := &net.DNSError{Err: "server misbehaving", Name: "a.example.com", IsTemporary: true}
	for _, c := range []struct {
		name string
		err  error
		// the sentinels the result must carry, and the ones it must not
		is, isNot []error
	}{
		{"a dial that failed", fmt.Errorf("GET http://a/: %w", errors.Join(dialFailed)), []error{ErrNoConnection}, []error{ErrRefused, ErrNoSuchHost, ErrRateLimited}},
		{"a dial that failed among others", errors.Join(dialFailed, dialFailed), []error{ErrNoConnection}, []error{ErrRefused}},
		{"a read that failed", readFailed, nil, []error{ErrNoConnection, ErrRefused}},
		{"a name with no address", fmt.Errorf("could not look up gone.example.com: %w", notFound), []error{ErrNoSuchHost}, []error{ErrNoConnection, ErrRefused}},
		{"a resolver that failed", fmt.Errorf("could not look up a.example.com: %w", serverFailure), nil, []error{ErrNoSuchHost, ErrNoConnection, ErrRefused}},
		// A refusal at the socket comes back inside the dial's own error, and it is a
		// refusal, not a port nobody accepts on.
		{"a refusal at the socket", errors.Join(&net.OpError{Op: "dial", Net: "tcp", Err: refusal(authz.ErrNotActive)}), []error{ErrRefused, authz.ErrNotActive}, []error{ErrNoConnection}},
		{"a refusal beside a failed dial", errors.Join(dialFailed, &net.OpError{Op: "dial", Err: refusal(authz.ErrOutOfScope)}), []error{ErrRefused}, []error{ErrNoConnection}},
		// An address held back by the rate limit says more than another that refused.
		{"a rate limit beside a failed dial", errors.Join(ErrRateLimited, dialFailed), []error{ErrRateLimited}, []error{ErrNoConnection, ErrRefused}},
		{"a request the layer would not build", fmt.Errorf("%w: no", ErrInvalidRequest), []error{ErrInvalidRequest}, []error{ErrNoConnection}},
	} {
		got := targetError("a.example.com", c.err)
		for _, want := range c.is {
			if !errors.Is(got, want) {
				t.Errorf("%s: %v does not say %v", c.name, got, want)
			}
		}
		for _, not := range c.isNot {
			if errors.Is(got, not) {
				t.Errorf("%s: %v says %v", c.name, got, not)
			}
		}
	}
}

func TestAPageStoppedAtTheSocketIsARefusalAndNotAClosedPort(t *testing.T) {
	// The request is decided and its address checked before it queues on the
	// address; a warrant that ends meanwhile still stops it at the socket. What
	// comes back from the dial holds the refusal, and has to be told as one.
	e := newEnv(t, []string{"a.example.com", "b.example.com", "127.0.0.1"}, authz.TierActiveSafe,
		withSettings(func(s *settings.Settings) { s.RateLimit = addrRates(100, 100, 1, 1) }),
		withDNS(map[string]string{"a.example.com": "127.0.0.1", "b.example.com": "127.0.0.1"}))
	var mu sync.Mutex
	now := testNow
	e.layer.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	e.clock.onSleep = func() {
		if len(longSleeps(e.clock)) == 0 {
			return // the global ceiling's own wait, not the address's
		}
		mu.Lock()
		now = windowEnd.Add(time.Minute)
		mu.Unlock()
	}
	srv, port := e.servePage(func(http.ResponseWriter, *http.Request) {})
	p := e.prober(authz.TierActiveSafe)
	if _, err := p.Page(t.Context(), "a.example.com", port, false); err != nil {
		t.Fatal(err)
	}
	_, err := p.Page(t.Context(), "b.example.com", port, false) // waits, and the window closes meanwhile
	wantRefused(t, err, authz.ErrNotActive)
	if errors.Is(err, ErrNoConnection) {
		t.Errorf("a refusal at the socket was told as a port nobody accepts on: %v", err)
	}
	if srv.Hits() != 1 {
		t.Fatal("a page that queued past the end of the warrant was requested")
	}
	recs := e.records()
	if last := recs[len(recs)-1].Entry; last.Action != authz.ActionDNSRecheck || last.Outcome != authz.OutcomeRefused {
		t.Fatalf("last record %+v, want the refused address check", last)
	}
}

func TestAServerThatNeverAnswersIsCutOffAtTheRequestTimeout(t *testing.T) {
	// A page does not go through http.Client, which is where the whole-request
	// budget of the other doors lives, so the budget has to be applied by the door.
	// This server accepts the request and says nothing.
	e := newPageEnv(t, withSettings(func(s *settings.Settings) { s.Timeouts.Request = settings.Duration(300 * time.Millisecond) }))
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	srv, port := e.servePage(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	start := time.Now()
	_, err := e.prober(authz.TierActiveSafe).Page(t.Context(), "app.example.com", port, false)
	if err == nil || errors.Is(err, ErrNoConnection) || errors.Is(err, ErrRefused) {
		t.Fatalf("err = %v, want an ordinary timeout", err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("the request took %v with a budget of 300ms", took)
	}
	if srv.Hits() != 1 {
		t.Errorf("%d requests reached the server", srv.Hits())
	}
}

func TestNoCookieIsKeptFromOnePageToTheNext(t *testing.T) {
	e := newPageEnv(t)
	var mu sync.Mutex
	var cookies []string
	_, port := e.servePage(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		cookies = append(cookies, r.Header.Get("Cookie"))
		mu.Unlock()
		w.Header().Add("Set-Cookie", "session=abc; HttpOnly; SameSite=Strict")
	})
	p := e.prober(authz.TierActiveSafe)
	for range 2 {
		if _, err := p.Page(t.Context(), "app.example.com", port, false); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(cookies) != 2 || cookies[0] != "" || cookies[1] != "" {
		t.Fatalf("cookies sent: %q", cookies)
	}
}

// A redirect is reported and never followed.

func TestARedirectIsReportedAndNeverFollowed(t *testing.T) {
	e := newEnv(t, []string{"*.example.com", "127.0.0.1"}, authz.TierActiveSafe, pageDNS())
	var location atomicString
	var status atomicInt
	srv, port := e.servePage(func(w http.ResponseWriter, _ *http.Request) {
		if l := location.get(); l != "" {
			w.Header().Set("Location", l)
		}
		w.WriteHeader(status.get())
	})

	pages := 0
	for _, c := range []struct {
		name     string
		status   int
		location string
		want     *Redirect
	}{
		{"an absolute https address", 301, "https://app.example.com/", &Redirect{Status: 301, Readable: true, Scheme: "https", Host: "app.example.com", Port: 443, Path: "/"}},
		{"another port, with a query and a fragment", 302, "https://app.example.com:8443/login?next=%2Fa&token=hunter2#frag",
			&Redirect{Status: 302, Readable: true, Scheme: "https", Host: "app.example.com", Port: 8443, Path: "/login"}},
		{"a relative path", 303, "/welcome", &Redirect{Status: 303, Readable: true, Scheme: "http", Host: "app.example.com", Port: port, Path: "/welcome"}},
		{"a scheme-relative address", 307, "//other.example.net/x", &Redirect{Status: 307, Readable: true, Scheme: "http", Host: "other.example.net", Port: 80, Path: "/x"}},
		{"another scheme", 308, "ftp://files.example.net/pub", &Redirect{Status: 308, Readable: true, Scheme: "ftp", Host: "files.example.net", Port: 0, Path: "/pub"}},
		{"a script", 301, "javascript:alert(1)", &Redirect{Status: 301, Readable: true, Scheme: "javascript"}},
		{"credentials, case and a space", 301, "HTTPS://User:Pw@APP.example.com/a b", &Redirect{Status: 301, Readable: true, Scheme: "https", Host: "APP.example.com", Port: 443, Path: "/a%20b"}},
		{"no Location", 302, "", &Redirect{Status: 302}},
		{"a Location that is not an address", 302, "http://[::1", &Redirect{Status: 302}},
		{"a Location that is a long run of nothing", 302, "%zz", &Redirect{Status: 302}},
		{"an address of this machine", 301, "http://127.0.0.1:" + strconv.Itoa(port) + "/admin", &Redirect{Status: 301, Readable: true, Scheme: "http", Host: "127.0.0.1", Port: port, Path: "/admin"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			location.set(c.location)
			status.set(c.status)
			pages++
			before := srv.Hits()
			pg, err := e.prober(authz.TierActiveSafe).Page(t.Context(), "app.example.com", port, false)
			if err != nil {
				t.Fatal(err)
			}
			if pg.Status != c.status || !reflect.DeepEqual(pg.Redirect, c.want) {
				t.Fatalf("status %d, redirect %+v, want %+v", pg.Status, pg.Redirect, c.want)
			}
			if got := srv.Hits() - before; got != 1 {
				t.Fatalf("%d requests for one page: the redirect was followed", got)
			}
			if r := pg.Redirect; r != nil {
				if s := fmt.Sprintf("%+v", *r); strings.Contains(s, "hunter2") || strings.Contains(s, "Pw") || strings.Contains(s, "frag") {
					t.Fatalf("the redirect keeps what follows the path: %s", s)
				}
			}
		})
	}

	// Over every page asked for, nothing the Location named was looked up, and each
	// page is one decision.
	for _, name := range e.resolver.Calls() {
		if name != "app.example.com" {
			t.Errorf("looked up %q because a Location named it", name)
		}
	}
	if recs := e.records(); len(recs) != pages {
		t.Errorf("%d records for %d pages", len(recs), pages)
	}
}

func TestOnlyTheFiveRedirectStatusesAreRedirects(t *testing.T) {
	for status := 100; status < 600; status++ {
		resp := &Response{StatusCode: status, URL: &url.URL{Scheme: "http", Host: "app.example.com", Path: "/"}, Header: http.Header{"Location": {"/next"}}}
		got := redirectOf(resp) != nil
		want := status == 301 || status == 302 || status == 303 || status == 307 || status == 308
		if got != want {
			t.Errorf("status %d: redirect = %v, want %v", status, got, want)
		}
	}
}

func TestARedirectOfAnyShapeIsReadWithoutPanicking(t *testing.T) {
	base := &url.URL{Scheme: "http", Host: "app.example.com", Path: "/"}
	for _, loc := range []string{
		"", " ", "\x00", "\x01http://a/", "http://a\x7f/", "http://%zz/", "http://[::1", "::", "http://", "//", "http:///path",
		"http://a:99999999999/", "http://a:x/", strings.Repeat("a", 1<<16), "http://" + strings.Repeat("a", 1<<16) + "/",
		"mailto:someone@example.com", "data:text/html,<script>", "\r\nSet-Cookie: x=y", "http://a/\n",
	} {
		r := redirectOf(&Response{StatusCode: 302, URL: base, Header: http.Header{"Location": {loc}}})
		if r == nil || r.Status != 302 {
			t.Errorf("Location %.30q: redirect = %+v", loc, r)
		}
		if r != nil && !r.Readable && (r.Scheme != "" || r.Host != "" || r.Port != 0 || r.Path != "") {
			t.Errorf("Location %.30q: an unreadable one holds %+v", loc, r)
		}
	}
	if r := redirectOf(&Response{StatusCode: 302, Header: http.Header{"Location": {"/x"}}}); r == nil || r.Readable {
		t.Errorf("no URL to read against: %+v", r)
	}
	// A relative address read against a URL with no scheme has no scheme either, and
	// there is nothing to say about where that points.
	noScheme := &url.URL{Host: "app.example.com", Path: "/"}
	if r := redirectOf(&Response{StatusCode: 302, URL: noScheme, Header: http.Header{"Location": {"/x"}}}); r == nil || r.Readable || r.Scheme != "" || r.Path != "" {
		t.Errorf("a target with no scheme was reported as readable: %+v", r)
	}
}

type atomicString struct {
	mu sync.Mutex
	s  string
}

func (a *atomicString) set(s string) { a.mu.Lock(); a.s = s; a.mu.Unlock() }
func (a *atomicString) get() string  { a.mu.Lock(); defer a.mu.Unlock(); return a.s }

type atomicInt struct {
	mu sync.Mutex
	n  int
}

func (a *atomicInt) set(n int) { a.mu.Lock(); a.n = n; a.mu.Unlock() }
func (a *atomicInt) get() int  { a.mu.Lock(); defer a.mu.Unlock(); return a.n }

func TestAPageDoesNotShareItsHeadersWithTheResponse(t *testing.T) {
	resp := &Response{StatusCode: 200, Header: http.Header{"Server": {"a"}}}
	pg := newPage(resp, 80, false)
	pg.Header["Server"][0] = "changed"
	pg.Header["New"] = []string{"x"}
	if resp.Header.Get("Server") != "a" || resp.Header.Get("New") != "" {
		t.Fatal("the page and the response share header storage")
	}
}

// The door's own rules.

func TestAPageWithAHostOrPortTheDoorWillNotAcceptSendsNothing(t *testing.T) {
	e := newPageEnv(t)
	srv, port := e.servePage(func(http.ResponseWriter, *http.Request) {})
	unlisted := port + 1
	for _, c := range []struct {
		host string
		port int
	}{
		{"app.example.com", unlisted}, {"app.example.com", 0}, {"app.example.com", -1}, {"app.example.com", 65536},
		{"app.example.com:80", port}, {"app.example.com/admin", port}, {"user@app.example.com", port}, {"127.1", port},
		{"", port}, {"[::1]", port}, {"app.example.com?x=1", port}, {"app.example.com#x", port},
	} {
		_, err := e.prober(authz.TierActiveSafe).Page(t.Context(), c.host, c.port, false)
		if !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%q port %d: err = %v, want an invalid request", c.host, c.port, err)
		}
	}
	if srv.Hits() != 0 || len(e.resolver.Calls()) != 0 || len(e.records()) != 0 {
		t.Fatal("something reached the network, the resolver or the audit log")
	}
}

func TestAPageWithACancelledContextSendsNothingAndRecordsNothing(t *testing.T) {
	e := newPageEnv(t)
	srv, port := e.servePage(func(http.ResponseWriter, *http.Request) {})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := e.prober(authz.TierActiveSafe).Page(ctx, "app.example.com", port, false)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if srv.Hits() != 0 || len(e.records()) != 0 || len(e.resolver.Calls()) != 0 {
		t.Fatal("a page whose context had ended was sent or recorded")
	}
}

func TestPagesArePacedPerHostLikeEveryRequest(t *testing.T) {
	e := newPageEnv(t, withSettings(func(s *settings.Settings) { s.RateLimit = addrRates(100, 1, 100, 1) }))
	_, port := e.servePage(func(http.ResponseWriter, *http.Request) {})
	p := e.prober(authz.TierActiveSafe)
	for range 3 {
		if _, err := p.Page(t.Context(), "app.example.com", port, false); err != nil {
			t.Fatal(err)
		}
	}
	if got := longSleeps(e.clock); len(got) != 2 || !nearSecond(got[0]) || !nearSecond(got[1]) {
		t.Fatalf("slept %v, want two 1s waits from the host limit", got)
	}
}

func TestPagesAreSafeForConcurrentUse(t *testing.T) {
	e := newPageEnv(t, withSettings(func(s *settings.Settings) { s.RateLimit = addrRates(1000, 1000, 1000, 100) }))
	_, port := e.servePage(func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Server", "x") })
	p := e.prober(authz.TierActiveSafe)

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pg, err := p.Page(t.Context(), "app.example.com", port, false)
			if err == nil && pg.Header["Server"][0] != "x" {
				err = errors.New("wrong page")
			}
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
	if n := len(e.records()); n != 16 {
		t.Fatalf("%d records for 16 pages", n)
	}
}

// The binding is a second guard behind the way a request is built.

func TestAFrontPageClientAdmitsOnlyAGetOfTheRootOnAListedPort(t *testing.T) {
	b := &webBinding{ports: map[int]struct{}{80: {}, 443: {}, 8080: {}}}
	req := func(method, rawURL string) *http.Request {
		u, err := url.Parse(rawURL)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Request{Method: method, URL: u, Header: http.Header{}}
	}
	for rawURL, ok := range map[string]bool{
		"http://app.example.com/":                      true,
		"https://app.example.com/":                     true,
		"http://app.example.com:8080/":                 true,
		"https://app.example.com:80/":                  true,
		"http://192.0.2.1/":                            true,
		"http://[2001:db8::1]:8080/":                   true,
		"http://App.Example.COM./":                     true,
		"http://app.example.com":                       false, // no path at all is not the root as written
		"http://app.example.com/admin":                 false,
		"http://app.example.com//":                     false,
		"http://app.example.com/%2e":                   false,
		"http://app.example.com/?":                     false,
		"http://app.example.com/?a=b":                  false,
		"http://app.example.com/#f":                    false,
		"http://app.example.com:8081/":                 false,
		"http://app.example.com:0/":                    false,
		"ftp://app.example.com/":                       false,
		"gopher://app.example.com:80/":                 false,
		"http://127.1/":                                false,
		"http://0x7f.1/":                               false,
		"http://app.example.com.:80/x":                 false,
		"https://app.example.com:99999/":               false,
		"http://app.example.com:99999999999999999999/": false, // too big for a number: not 80, not anything
		"http://[fe80::1%25eth0]/":                     false,
		"http://":                                      false,
		"http://app.example.com:8080/%2F..":            false,
	} {
		if err := b.admit(req(http.MethodGet, rawURL)); (err == nil) != ok {
			t.Errorf("GET %s: admit = %v, want admitted %v", rawURL, err, ok)
		} else if err != nil && !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("GET %s: %v is not an invalid-request error", rawURL, err)
		}
	}
	for _, m := range []string{http.MethodHead, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodOptions, "CONNECT", "TRACE", ""} {
		if err := b.admit(req(m, "http://app.example.com/")); err == nil {
			t.Errorf("%q was admitted", m)
		}
	}
	hop := req(http.MethodGet, "http://app.example.com/")
	hop.Response = &http.Response{StatusCode: 301}
	if err := b.admit(hop); err == nil {
		t.Error("a redirect hop was admitted")
	}
}

func TestTheEnforcerHoldsAFrontPageClientToItsShape(t *testing.T) {
	e := newPageEnv(t)
	srv, port := e.servePage(func(http.ResponseWriter, *http.Request) {})
	c := e.prober(authz.TierActiveSafe).web
	here := "http://app.example.com:" + strconv.Itoa(port)
	delete(e.layer.ports, 80) // the default port of an http URL is not one the settings list
	for name, r := range map[string]Request{
		"another path":               {URL: here + "/admin"},
		"a query":                    {URL: here + "/?x=1"},
		"another method":             {Method: http.MethodHead, URL: here + "/"},
		"an unlisted port":           {URL: "http://app.example.com:" + strconv.Itoa(port+1) + "/"},
		"the default port, unlisted": {URL: "http://app.example.com/"},
	} {
		if _, err := c.Do(t.Context(), r); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%s: err = %v, want an invalid request", name, err)
		}
	}
	if srv.Hits() != 0 || len(e.records()) != 0 || len(e.resolver.Calls()) != 0 {
		t.Fatal("a request the binding turned away was decided, recorded, looked up or sent")
	}
	// The same client does make the one request it admits.
	if _, err := c.Do(t.Context(), Request{URL: here + "/"}); err != nil {
		t.Fatal(err)
	}
}

func TestOnlyTheFrontPageDoorHasAWebClient(t *testing.T) {
	e := newPageEnv(t)
	if e.client(authz.TierActiveSafe).web != nil {
		t.Error("an ordinary client carries the front page binding")
	}
	if c := e.prober(authz.TierActiveSafe).web; c == nil || c.web == nil || c.source != nil {
		t.Errorf("the prober's page client is %+v", c)
	}
}

func TestThePageURLIsTheRootOfTheHostAndNothingElse(t *testing.T) {
	for _, c := range []struct {
		host   string
		port   int
		secure bool
		want   string
	}{
		{"app.example.com", 80, false, "http://app.example.com/"},
		{"app.example.com", 443, true, "https://app.example.com/"},
		{"app.example.com", 8080, false, "http://app.example.com:8080/"},
		{"app.example.com", 8443, true, "https://app.example.com:8443/"},
		{"app.example.com", 80, true, "https://app.example.com:80/"},
		{"app.example.com", 443, false, "http://app.example.com:443/"},
		{"192.0.2.1", 80, false, "http://192.0.2.1/"},
		{"2001:db8::1", 443, true, "https://[2001:db8::1]/"},
		{"2001:db8::1", 8080, false, "http://[2001:db8::1]:8080/"},
		{"::ffff:192.0.2.1", 80, false, "http://[::ffff:192.0.2.1]/"},
	} {
		if got := pageURL(c.host, c.port, c.secure); got != c.want {
			t.Errorf("pageURL(%q, %d, %v) = %q, want %q", c.host, c.port, c.secure, got, c.want)
		}
	}
}

// pageURLProblem says what is wrong with the URL a page request would have for a
// host the door accepts, or "" when it is the root of exactly that host.
func pageURLProblem(host string, port int, secure bool) string {
	raw := pageURL(host, port, secure)
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return "does not parse: " + err.Error()
	case (u.Scheme == "https") != secure || (u.Scheme != "http" && u.Scheme != "https"):
		return "wrong scheme"
	case u.Hostname() != host:
		return "host is " + u.Hostname()
	case u.User != nil, u.Opaque != "":
		return "has a user or is opaque"
	case u.EscapedPath() != "/" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "":
		return "is not the bare root"
	case effectivePort(u) != port:
		return fmt.Sprintf("port is %d", effectivePort(u))
	}
	b := &webBinding{ports: map[int]struct{}{port: {}}}
	if err := b.admit(&http.Request{Method: http.MethodGet, URL: u}); err != nil {
		return "the binding turns it away: " + err.Error()
	}
	return ""
}

func TestEveryHostTheDoorAcceptsGivesTheRootOfThatHost(t *testing.T) {
	hosts := append([]string{
		"127.0.0.1", "192.0.2.1", "2001:db8::1", "::ffff:192.0.2.1", "app.example.com", "App.Example.COM",
		"app.example.com.", "a_b.example.com", "xn--bcher-kva.example.com", "localhost", "a-1.b-2.example.com",
	}, notPlainHosts...)
	for _, host := range hosts {
		if checkProbeHost(host) != nil {
			continue
		}
		for _, secure := range []bool{false, true} {
			for _, port := range []int{80, 443, 8080, 1, 65535} {
				if p := pageURLProblem(host, port, secure); p != "" {
					t.Errorf("host %q port %d secure %v: %s", host, port, secure, p)
				}
			}
		}
	}
}

func FuzzPageURL(f *testing.F) {
	for _, h := range []string{"app.example.com", "192.0.2.1", "2001:db8::1", "a b", "a/b", "a?b", "a#b", "a@b", "a:80", "[::1]", "%41", "a\x00b", "a\\b", "ａ.example.com"} {
		f.Add(h, 443, true)
	}
	f.Fuzz(func(t *testing.T, host string, port int, secure bool) {
		if checkProbeHost(host) != nil || port < 1 || port > 65535 {
			return
		}
		if p := pageURLProblem(host, port, secure); p != "" {
			t.Fatalf("host %q port %d secure %v: %s", host, port, secure, p)
		}
	})
}
