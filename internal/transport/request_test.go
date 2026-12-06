package transport

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/comasz/tessera/internal/authz"
)

// These tests are about what the layer will never send, and about the
// enforcer being the only way a request is sent at all.

// recordingRT stands in for the real transport so the enforcer can be tested
// without a network: it counts what it is handed and keeps it.
type recordingRT struct {
	mu   sync.Mutex
	reqs []*http.Request
}

func (r *recordingRT) RoundTrip(req *http.Request) (*http.Response, error) {
	r.mu.Lock()
	r.reqs = append(r.reqs, req)
	r.mu.Unlock()
	return &http.Response{
		StatusCode: 200, Status: "200 OK", Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok")), Request: req,
	}, nil
}

func (r *recordingRT) sent() []*http.Request {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*http.Request(nil), r.reqs...)
}

// enforcerWithFakeTransport returns the client's enforcer with its network
// transport replaced by a recorder.
func enforcerWithFakeTransport(e *env, tier authz.Tier) (*enforcer, *recordingRT) {
	enf := e.client(tier).http.Transport.(*enforcer)
	rt := &recordingRT{}
	enf.inner = rt
	return enf, rt
}

// send passes a request through the enforcer, closes whatever comes back and
// reports the status.
func send(enf *enforcer, req *http.Request) (int, error) {
	resp, err := enf.RoundTrip(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode, nil
}

func rawRequest(t *testing.T, method, rawURL string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, rawURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestNothingIsHandedToTheNetworkUntilTheEngineAgrees(t *testing.T) {
	e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe)
	enf, rt := enforcerWithFakeTransport(e, authz.TierActiveSafe)

	_, err := send(enf, rawRequest(t, "GET", "http://blocked.example.net/"))
	wantRefused(t, err, authz.ErrOutOfScope)
	if n := len(rt.sent()); n != 0 {
		t.Fatalf("a refused request was handed to the transport %d times", n)
	}

	status, err := send(enf, rawRequest(t, "GET", "http://app.example.com/page"))
	if err != nil || status != 200 {
		t.Fatalf("an in-scope request was not sent: %v", err)
	}
	if n := len(rt.sent()); n != 1 {
		t.Fatalf("sent %d times, want 1", n)
	}
}

func TestTheRequestThatIsDecidedIsTheRequestThatIsSent(t *testing.T) {
	e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe)
	enf, rt := enforcerWithFakeTransport(e, authz.TierActiveSafe)

	orig := rawRequest(t, "HEAD", "https://App.Example.com:8443/a/b?q=1")
	if _, err := send(enf, orig); err != nil {
		t.Fatal(err)
	}
	sent := rt.sent()[0]
	rec := e.records()[0].Entry
	if sent == orig {
		t.Fatal("the original request was passed on, so it could still change after the decision")
	}
	if sent.URL.Hostname() != rec.Target || sent.Method != "HEAD" || rec.Action != "http-head" {
		t.Fatalf("decided %+v but sent %s %s", rec, sent.Method, sent.URL)
	}
	if sent.URL.String() != orig.URL.String() {
		t.Fatalf("the URL changed between decision and send: %s vs %s", sent.URL, orig.URL)
	}
}

func TestOnlyAllowedHeadersLeaveTheEnforcer(t *testing.T) {
	e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe)
	enf, rt := enforcerWithFakeTransport(e, authz.TierActiveSafe)

	req := rawRequest(t, "GET", "http://app.example.com/")
	for k, v := range map[string]string{
		"Cookie": "session=abc", "Authorization": "Bearer x", "Referer": "https://elsewhere.example.net/",
		"X-Custom": "1", "User-Agent": "something else", "Accept": "text/html", "Accept-Language": "en",
		"Proxy-Authorization": "Basic x", "X-Forwarded-For": "203.0.113.9", "Upgrade": "websocket",
		"Connection": "keep-alive, Upgrade", "Expect": "100-continue", "Range": "bytes=0-9",
	} {
		req.Header.Set(k, v)
	}
	if _, err := send(enf, req); err != nil {
		t.Fatal(err)
	}
	got := rt.sent()[0].Header
	want := http.Header{"Accept": {"text/html"}, "Accept-Language": {"en"}, "User-Agent": {"Tessera"}}
	if len(got) != len(want) {
		t.Fatalf("headers sent: %v", got)
	}
	for k, v := range want {
		if got.Get(k) != v[0] {
			t.Errorf("%s = %q, want %q", k, got.Get(k), v[0])
		}
	}
	// The caller's request is left as it was.
	if req.Header.Get("Cookie") == "" {
		t.Error("the enforcer modified the caller's request")
	}
}

func TestTheEnforcerRefusesWhatItNeverSends(t *testing.T) {
	e := newEnv(t, []string{"app.example.com", "127.0.0.1"}, authz.TierActiveSafe)
	enf, rt := enforcerWithFakeTransport(e, authz.TierActiveSafe)

	body := func(r *http.Request) *http.Request { r.Body = io.NopCloser(strings.NewReader("x=1")); return r }
	tests := map[string]*http.Request{
		"POST":              rawRequest(t, "POST", "http://app.example.com/"),
		"PUT":               rawRequest(t, "PUT", "http://app.example.com/"),
		"DELETE":            rawRequest(t, "DELETE", "http://app.example.com/"),
		"PATCH":             rawRequest(t, "PATCH", "http://app.example.com/"),
		"OPTIONS":           rawRequest(t, "OPTIONS", "http://app.example.com/"),
		"TRACE":             rawRequest(t, "TRACE", "http://app.example.com/"),
		"CONNECT":           rawRequest(t, "CONNECT", "http://app.example.com/"),
		"a GET with a body": body(rawRequest(t, "GET", "http://app.example.com/")),
		"a declared length": func() *http.Request {
			r := rawRequest(t, "GET", "http://app.example.com/")
			r.ContentLength = 4
			return r
		}(),
		"a transfer encoding": func() *http.Request {
			r := rawRequest(t, "GET", "http://app.example.com/")
			r.TransferEncoding = []string{"chunked"}
			return r
		}(),
		"trailers": func() *http.Request {
			r := rawRequest(t, "GET", "http://app.example.com/")
			r.Trailer = http.Header{"X": {"1"}}
			return r
		}(),
		"a different Host": func() *http.Request {
			r := rawRequest(t, "GET", "http://app.example.com/")
			r.Host = "blocked.example.net"
			return r
		}(),
		"credentials":          rawRequest(t, "GET", "http://user:pw@app.example.com/"),
		"a username only":      rawRequest(t, "GET", "http://user@app.example.com/"),
		"an ftp URL":           {Method: "GET", URL: &url.URL{Scheme: "ftp", Host: "app.example.com"}, Header: http.Header{}},
		"an upper-case scheme": {Method: "GET", URL: &url.URL{Scheme: "HTTP", Host: "app.example.com"}, Header: http.Header{}},
		"no URL":               {Method: "GET", Header: http.Header{}},
		"no host":              {Method: "GET", URL: &url.URL{Scheme: "http"}, Header: http.Header{}},
		"an opaque URL":        {Method: "GET", URL: &url.URL{Scheme: "http", Opaque: "//app.example.com/"}, Header: http.Header{}},
		"port zero":            rawRequest(t, "GET", "http://app.example.com:0/"),
		"a port out of range":  rawRequest(t, "GET", "http://app.example.com:70000/"),
		"CRLF in a header": func() *http.Request {
			r := rawRequest(t, "GET", "http://app.example.com/")
			r.Header.Set("Accept", "a\r\nX-Evil: 1")
			return r
		}(),
		"a NUL in a header": func() *http.Request {
			r := rawRequest(t, "GET", "http://app.example.com/")
			r.Header.Set("Accept-Language", "en\x00")
			return r
		}(),
	}
	for name, req := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := send(enf, req)
			if !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("got %v, want ErrInvalidRequest", err)
			}
		})
	}
	if n := len(rt.sent()); n != 0 {
		t.Fatalf("%d of these reached the transport", n)
	}
	// They are the caller's mistakes, not requests that were decided: they were
	// never allowed, so none is recorded as allowed.
	for _, r := range e.records() {
		if r.Entry.Outcome == authz.OutcomeAllowed {
			t.Fatalf("a request that was never sent is recorded as allowed: %+v", r.Entry)
		}
	}
}

func TestMethodsAndHeadersThroughThePublicAPI(t *testing.T) {
	e := newEnv(t, []string{"127.0.0.1"}, authz.TierActiveSafe)
	var seen []string
	var mu sync.Mutex
	srv := e.serve(func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method)
		mu.Unlock()
	})
	c := e.client(authz.TierActiveSafe)

	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "CONNECT", "BREW", "G E T", "GET /", ""} {
		if m == "" {
			continue // the default, tested below
		}
		_, err := c.Do(t.Context(), Request{Method: m, URL: srv.ip("/")})
		if !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("method %q: got %v", m, err)
		}
	}
	for _, h := range []string{
		"Cookie", "Authorization", "User-Agent", "Host", "Referer", "X-Forwarded-For", "Connection",
		"Upgrade", "Content-Length", "Transfer-Encoding", "Expect", "Range", "X-Anything", "accept-encoding",
	} {
		_, err := c.Do(t.Context(), Request{URL: srv.ip("/"), Header: http.Header{h: {"x"}}})
		if !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("header %q: got %v", h, err)
		}
	}
	if _, err := c.Do(t.Context(), Request{URL: srv.ip("/"), Header: http.Header{"Accept": {"a\r\nX-Evil: 1"}}}); !errors.Is(err, ErrInvalidRequest) {
		t.Errorf("a header with CRLF: got %v", err)
	}
	if srv.Hits() != 0 || len(e.records()) != 0 {
		t.Fatalf("hits=%d records=%d: refused requests left traces", srv.Hits(), len(e.records()))
	}

	// What is allowed: GET and HEAD, however written, and an empty method.
	for _, m := range []string{"", "get", " Get ", "HEAD", "head"} {
		if _, err := c.Do(t.Context(), Request{Method: m, URL: srv.ip("/")}); err != nil {
			t.Errorf("method %q: %v", m, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 5 {
		t.Fatalf("server saw %v", seen)
	}
	for _, m := range seen {
		if m != "GET" && m != "HEAD" {
			t.Errorf("the server received a %s", m)
		}
	}
}

func TestURLsThatTryToConfuseTheHostCheck(t *testing.T) {
	// In every case that is allowed, the name that was decided is the name that
	// was looked up and dialled. In every other case nothing was looked up or
	// sent. One server sits on loopback to catch anything that gets through.
	type outcome int
	const (
		allowed outcome = iota
		engineRefusal
		invalid
	)
	tests := []struct {
		url  string
		want outcome
	}{
		{"http://app.example.com:{port}/", allowed},
		{"http://APP.Example.COM:{port}/", allowed},
		{"http://app.example.com.:{port}/", allowed},
		{"http://app.example.com:{port}#@blocked.example.net/", allowed},
		{"http://app.example.com:{port}/?@blocked.example.net/", allowed},
		{"http://app.example.com:{port}/blocked.example.net", allowed},
		{"http://[::ffff:127.0.0.1]:{port}/", allowed}, // that is 127.0.0.1, which the warrant names

		{"http://app.example.com@blocked.example.net:{port}/", invalid},
		{"http://blocked.example.net:80@app.example.com:{port}/", invalid},
		{"http://app.example.com:{port}@blocked.example.net/", invalid},
		{"http://blocked.example.net:{port}/?@app.example.com/", engineRefusal},
		{"http://blocked.example.net:{port}/#app.example.com", engineRefusal},
		{"http://app.example.com.blocked.example.net:{port}/", engineRefusal},
		{"http://blocked-app.example.com:{port}/", engineRefusal},
		{"http://xapp.example.com:{port}/", engineRefusal},
		{"http://app.example.com.evil:{port}/", engineRefusal},
		{"http://example.com:{port}/", engineRefusal},
		{"http://0x7f.0.0.1:{port}/", engineRefusal},
		{"http://0177.0.0.1:{port}/", engineRefusal},
		{"http://2130706433:{port}/", engineRefusal},
		{"http://127.1:{port}/", engineRefusal},
		{"http://127.0.0.1.:{port}/", engineRefusal},
		{"http://localhost:{port}/", engineRefusal},
		{"http://LOCALHOST.:{port}/", engineRefusal},
		{"http://[::1]:{port}/", engineRefusal},
		{"http://[::]:{port}/", engineRefusal},
		{"http://0.0.0.0:{port}/", engineRefusal},
		{"http://[fe80::1%25eth0]:{port}/", engineRefusal},
		{"http://exämple.com:{port}/", engineRefusal},
		{"http://ａpp.example.com:{port}/", engineRefusal}, // a full-width "a"
		{"http://app.example.com%2eblocked.example.net:{port}/", invalid},
		{"http://app.example.com\\@blocked.example.net/", invalid},
		{"http://app.example.com%00.blocked.example.net/", invalid},
		{"http://app.example.com\t.blocked.example.net/", invalid},
		{"http://app.example.com /", invalid},
		{"http://app.example.com:{port}\n/", invalid},

		{"ftp://app.example.com/", invalid},
		{"file:///etc/passwd", invalid},
		{"gopher://app.example.com/", invalid},
		{"javascript:alert(1)", invalid},
		{"data:text/plain,hi", invalid},
		{"//app.example.com/", invalid},
		{"app.example.com/path", invalid},
		{"/just/a/path", invalid},
		{"", invalid},
		{"   ", invalid},
		{"http://", invalid},
		{"http:///path", invalid},
		{"http://:{port}/", invalid},
		{"http://app.example.com:0/", invalid},
		{"http://app.example.com:99999/", invalid},
		{"http://app.example.com:-1/", invalid},
		{"http://app.example.com:http/", invalid},
		{"http:app.example.com", invalid},
		{"http://[app.example.com]:{port}/", invalid},
		{"http://[::1/", invalid},
	}
	for _, tc := range tests {
		t.Run(tc.url, func(t *testing.T) {
			e := newEnv(t, []string{"app.example.com", "127.0.0.1"}, authz.TierActiveSafe,
				withDNS(map[string]string{"app.example.com": "127.0.0.1", "blocked.example.net": "127.0.0.1", "example.com": "127.0.0.1"}))
			srv := e.serve(func(http.ResponseWriter, *http.Request) {})
			target := strings.ReplaceAll(tc.url, "{port}", srv.port)

			_, err := e.client(authz.TierActiveSafe).Get(t.Context(), target)
			recs := e.records()

			switch tc.want {
			case allowed:
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				if srv.Hits() != 1 || len(recs) != 1 {
					t.Fatalf("hits=%d records=%d", srv.Hits(), len(recs))
				}
				// What was decided is what was looked up.
				if calls := e.resolver.Calls(); len(calls) > 1 || (len(calls) == 1 && !strings.EqualFold(strings.TrimSuffix(calls[0], "."), strings.TrimSuffix(recs[0].Entry.Target, "."))) {
					t.Fatalf("decided %q but looked up %v", recs[0].Entry.Target, calls)
				}
			case engineRefusal:
				wantRefused(t, err)
				if srv.Hits() != 0 || len(e.resolver.Calls()) != 0 {
					t.Fatalf("hits=%d lookups=%v", srv.Hits(), e.resolver.Calls())
				}
				if len(recs) != 1 || recs[0].Entry.Outcome != authz.OutcomeRefused {
					t.Fatalf("records: %+v", recs)
				}
			case invalid:
				if !errors.Is(err, ErrInvalidRequest) {
					t.Fatalf("got %v, want ErrInvalidRequest", err)
				}
				if srv.Hits() != 0 || len(e.resolver.Calls()) != 0 || len(recs) != 0 {
					t.Fatalf("hits=%d lookups=%v records=%d", srv.Hits(), e.resolver.Calls(), len(recs))
				}
			}
		})
	}
}

func TestTheEnvironmentCannotRouteAroundTheAddressCheck(t *testing.T) {
	e := newEnv(t, []string{"app.example.com", "127.0.0.1"}, authz.TierActiveSafe,
		withDNS(map[string]string{"app.example.com": "127.0.0.1"}))
	proxy := e.serve(func(http.ResponseWriter, *http.Request) {})
	srv := e.serve(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "direct") })
	for _, k := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		t.Setenv(k, proxy.URL)
	}
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	// The structural guarantee: the transport has no proxy function at all.
	enf := e.client(authz.TierActiveSafe).http.Transport.(*enforcer)
	if tr, ok := enf.inner.(*http.Transport); !ok || tr.Proxy != nil {
		t.Fatal("the transport can be told to use a proxy")
	}
	// And the behaviour: the request goes straight to the target.
	resp, err := e.client(authz.TierActiveSafe).Get(t.Context(), srv.at("app.example.com", "/"))
	if err != nil || string(resp.Body) != "direct" {
		t.Fatalf("%v %v", err, resp)
	}
	if proxy.Hits() != 0 || srv.Hits() != 1 {
		t.Fatalf("proxy hits=%d server hits=%d", proxy.Hits(), srv.Hits())
	}
}

func TestTheTransportHasNoOtherRoute(t *testing.T) {
	e := newEnv(t, []string{"127.0.0.1"}, authz.TierActiveSafe)
	c := e.client(authz.TierActiveSafe)
	enf, ok := c.http.Transport.(*enforcer)
	if !ok {
		t.Fatal("the client's transport is not the enforcer")
	}
	tr, ok := enf.inner.(*http.Transport)
	if !ok {
		t.Fatal("the enforcer does not wrap the guarded transport")
	}
	if tr.DialContext == nil || tr.Dial != nil || tr.DialTLS != nil || tr.DialTLSContext != nil { //nolint:staticcheck // asserting the deprecated hooks are unused
		t.Error("a connection can be made without the guarded dialler")
	}
	if !tr.DisableKeepAlives {
		t.Error("connections are reused across requests")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.MinVersion < 0x0303 {
		t.Error("certificates are not verified, or old TLS is allowed")
	}
	if c.http.CheckRedirect == nil || c.http.Timeout <= 0 || c.http.Jar != nil {
		t.Error("redirects are unbounded, there is no timeout, or cookies are kept")
	}
}

func FuzzNewRequest(f *testing.F) {
	for _, s := range []string{
		"http://app.example.com/", "https://app.example.com:8443/a?b=c#d", "http://user:pw@app.example.com/",
		"ftp://x/", "//x", "", "http://[::1]:80/", "http://x:99999/", "http://a b/", "http://\x00/",
		"http://app.example.com%00.evil/", "http://127.1/", "javascript:1", "http:x", "HTTP://X/",
	} {
		f.Add(s)
	}
	e := newEnv(f, []string{"app.example.com"}, authz.TierActiveSafe)
	c, err := e.layer.Client(Check{WarrantID: "w-1", RunID: "r", Tier: authz.TierActiveSafe})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		req, err := c.newRequest(context.Background(), Request{URL: raw})
		if err != nil {
			return
		}
		// Whatever was accepted must be something the layer is willing to send.
		u := req.URL
		if (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Hostname() == "" || u.Opaque != "" {
			t.Fatalf("%q was accepted as %+v", raw, u)
		}
		if req.Method != "GET" || (req.Body != nil && req.Body != http.NoBody) {
			t.Fatalf("%q became a %s with a body", raw, req.Method)
		}
	})
}
