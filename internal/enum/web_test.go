package enum

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

// webCfg is a valid run configuration: https on 443 and then http on 80, one
// name at a time unless a test changes it.
func webCfg(eps ...WebEndpoint) WebConfig {
	if len(eps) == 0 {
		eps = []WebEndpoint{{Port: 443, Secure: true}, {Port: 80}}
	}
	return WebConfig{Endpoints: eps, MaxHosts: 100, Concurrency: 1, MaxHeaderChars: 200, Now: func() time.Time { return fixedNow }}
}

func readWeb(t *testing.T, p WebProber, live Result, cfg WebConfig) WebResult {
	t.Helper()
	res, err := ReadWeb(t.Context(), p, live, cfg)
	if err != nil {
		t.Fatalf("ReadWeb: %v", err)
	}
	return res
}

func webHost(t testing.TB, r WebResult, name string) HostWeb {
	t.Helper()
	for _, h := range r.Hosts {
		if h.Name == name {
			return h
		}
	}
	t.Fatalf("no host %q in the result", name)
	return HostWeb{}
}

func endpoint(t testing.TB, h HostWeb, port int) EndpointResult {
	t.Helper()
	for _, e := range h.Endpoints {
		if e.Port == port {
			return e
		}
	}
	t.Fatalf("no port %d on %s", port, h.Name)
	return EndpointResult{}
}

// serves answers a page request for a server that gives these pages on these
// ports, whatever the scheme, and has nothing on the rest.
func serves(pages map[int]*transport.Page) func(context.Context, string, int, bool) (*transport.Page, error) {
	return func(_ context.Context, _ string, port int, secure bool) (*transport.Page, error) {
		pg, ok := pages[port]
		if !ok {
			return nil, errNoConnection
		}
		out := *pg
		out.Port, out.Secure = port, secure
		return &out, nil
	}
}

// ok is a plain 200 page.
func ok(headers map[string][]string) *transport.Page {
	return &transport.Page{Status: 200, Proto: "HTTP/1.1", Header: headers}
}

func TestEachLiveNameIsAskedForItsPagesInOrderAndEverythingElseIsLeftAlone(t *testing.T) {
	live := liveHosts("www.example.com", "mail.example.com")
	live.Hosts = append(live.Hosts,
		Host{Name: "down.example.com", State: StateNoAnswer},
		Host{Name: "gone.example.com", State: StateNoSuchName},
		Host{Name: "no.example.com", State: StateRefused},
		Host{Name: "later.example.com", State: StateNotChecked},
		Host{Name: "bad name", State: StateLive},
	)
	f := &fakeProber{page: serves(map[int]*transport.Page{
		443: ok(map[string][]string{"Server": {"example-httpd/1.0"}, "Strict-Transport-Security": {"max-age=31536000"}}),
		80:  {Status: 301, Proto: "HTTP/1.1", Redirect: &transport.Redirect{Status: 301, Readable: true, Scheme: "https", Host: "www.example.com", Port: 443, Path: "/"}},
	})}
	res := readWeb(t, f, live, webCfg())

	if len(res.Hosts) != 2 || res.NotLive != 4 || res.Invalid != 1 || res.Cut != 0 {
		t.Fatalf("hosts %d, not live %d, invalid %d, cut %d", len(res.Hosts), res.NotLive, res.Invalid, res.Cut)
	}
	want := []call{
		{kind: "page", host: "www.example.com", port: 443, secure: true}, {kind: "page", host: "www.example.com", port: 80},
		{kind: "page", host: "mail.example.com", port: 443, secure: true}, {kind: "page", host: "mail.example.com", port: 80},
	}
	if got := f.all(); !reflect.DeepEqual(got, want) {
		t.Fatalf("asked %+v, want %+v: one page per port in order, by name, and nothing else", got, want)
	}
	if res.Requests != 4 {
		t.Errorf("requests = %d", res.Requests)
	}

	www := webHost(t, res, "www.example.com")
	https := endpoint(t, www, 443)
	if https.State != WebAnswered || !https.Secure || https.Why != "" || https.Page == nil || https.Page.Status != 200 || https.Page.Proto != "HTTP/1.1" ||
		https.Page.Server() != "example-httpd/1.0" || https.Page.Redirect != nil {
		t.Errorf("443 = %+v page %+v", https, https.Page)
	}
	if h, ok := https.Page.Header("strict-transport-security"); !ok || h.Value != "max-age=31536000" || h.Count != 1 || h.Cut {
		t.Errorf("hsts = %+v %v", h, ok)
	}
	plain := endpoint(t, www, 80)
	if plain.State != WebAnswered || plain.Secure || plain.Page.Redirect == nil || plain.Page.Status != 301 {
		t.Fatalf("80 = %+v", plain)
	}
	if r := plain.Page.Redirect; !r.Readable || r.Scheme != "https" || r.Host != "www.example.com" || r.Port != 443 || r.Path != "/" || !r.SameName {
		t.Errorf("redirect = %+v", *r)
	}
	if www.CheckedAt != fixedNow || www.Origin != OriginDiscovered {
		t.Errorf("host = %+v", www)
	}
}

func TestOnlyTheKeptHeadersAreKeptWhateverTheServerSends(t *testing.T) {
	header := map[string][]string{
		// Kept, written in the casings a server or a fake might use.
		"server": {"nginx/1.25.3"}, "X-POWERED-BY": {"PHP/8.3"}, "X-Aspnet-Version": {"4.0.30319"}, "x-aspnetmvc-version": {"5.2"},
		"Via": {"1.1 proxy"}, "Content-Type": {"text/html; charset=utf-8"}, "Www-Authenticate": {`Basic realm="staff"`},
		"Strict-Transport-Security": {"max-age=63072000; includeSubDomains"}, "Content-Security-Policy": {"default-src 'self'"},
		"X-Content-Type-Options": {"nosniff"}, "X-Frame-Options": {"DENY"}, "Referrer-Policy": {"no-referrer"},
		// Not kept.
		"Set-Cookie": {"session=hunter2; HttpOnly"}, "Set-Cookie2": {"a=b"}, "Cookie": {"c=d"}, "Authorization": {"Bearer abc"},
		"Etag": {`"abc"`}, "Date": {"Tue, 10 Jan 2026 10:00:00 GMT"}, "Content-Length": {"10"}, "X-Request-Id": {"4f2a"},
		"Proxy-Authenticate": {"Basic"}, "X-Secret": {"hunter2"}, "Location": {"/x"}, "": {"empty name"},
	}
	f := &fakeProber{page: serves(map[int]*transport.Page{443: ok(header)})}
	res := readWeb(t, f, liveHosts("a.example.com"), webCfg(WebEndpoint{Port: 443, Secure: true}))
	pg := res.Hosts[0].Endpoints[0].Page

	var names []string
	for _, h := range pg.Headers {
		names = append(names, h.Name)
	}
	// The order is the order of the list of kept headers, spelled as the list spells them.
	want := "Server,X-Powered-By,X-AspNet-Version,X-AspNetMvc-Version,Via,Content-Type,WWW-Authenticate," +
		"Strict-Transport-Security,Content-Security-Policy,X-Content-Type-Options,X-Frame-Options,Referrer-Policy"
	if strings.Join(names, ",") != want {
		t.Fatalf("kept %v, want %s", names, want)
	}
	if pg.Server() != "nginx/1.25.3" {
		t.Errorf("server = %q", pg.Server())
	}
	if fmt.Sprintf("%+v", pg) == "" || strings.Contains(fmt.Sprintf("%+v", pg), "hunter2") {
		t.Errorf("a value that was not on the list is in the page: %+v", pg)
	}
}

func TestTheListOfKeptHeadersIsFixedAndHoldsNothingThatCarriesASecret(t *testing.T) {
	got := WebHeaderNames()
	want := "Server,X-Powered-By,X-AspNet-Version,X-AspNetMvc-Version,X-Generator,Via,Content-Type,WWW-Authenticate," +
		"Strict-Transport-Security,Content-Security-Policy,Content-Security-Policy-Report-Only,X-Content-Type-Options," +
		"X-Frame-Options,Referrer-Policy,Permissions-Policy,Cross-Origin-Opener-Policy,Cross-Origin-Embedder-Policy," +
		"Cross-Origin-Resource-Policy"
	if strings.Join(got, ",") != want {
		t.Fatalf("the list changed: %v\nAdding a header means deciding that its value is safe to keep and to show.", got)
	}
	for _, n := range got {
		switch strings.ToLower(n) {
		case "set-cookie", "set-cookie2", "cookie", "authorization", "proxy-authorization", "proxy-authenticate", "etag", "date",
			"last-modified", "content-length", "location", "refresh", "x-csrf-token", "x-xsrf-token":
			t.Errorf("%s is on the list of kept headers", n)
		}
	}
	// A caller's copy is its own.
	got[0] = "Changed"
	if WebHeaderNames()[0] != "Server" {
		t.Error("WebHeaderNames shares its storage")
	}
}

func TestAJoinedHeaderIsCutWithoutALeftOverSeparator(t *testing.T) {
	for _, c := range []struct {
		values []string
		limit  int
		want   string
		cut    bool
	}{
		// The cut lands on the comma, and on the blank after it.
		{[]string{strings.Repeat("a", 199), "b"}, 200, strings.Repeat("a", 199), true},
		{[]string{strings.Repeat("a", 198), "b"}, 200, strings.Repeat("a", 198), true},
		{[]string{strings.Repeat("a", 197), "b"}, 200, strings.Repeat("a", 197) + ", b", false},
		{[]string{"a", "b", "c"}, 4, "a, b", true},
		{[]string{"a", "b"}, 4, "a, b", false},
		{nil, 10, "", false},
		{[]string{"", ""}, 10, "", false},
	} {
		got, cut := headerText(c.values, c.limit)
		if got != c.want || cut != c.cut {
			t.Errorf("headerText(%d values, %d) = %q cut %v, want %q cut %v", len(c.values), c.limit, got, cut, c.want, c.cut)
		}
	}
	// A value cut on its own says so even when the join then fits.
	if got, cut := headerText([]string{strings.Repeat("a", 50)}, 10); got != strings.Repeat("a", 10) || !cut {
		t.Errorf("a value past the limit = %q cut %v", got, cut)
	}
}

func TestAHeaderIsCleanedBoundedAndCounted(t *testing.T) {
	bidi := string(rune(0x202e))
	long := strings.Repeat("a", 5000)
	f := &fakeProber{page: serves(map[int]*transport.Page{443: ok(map[string][]string{
		"Server":             {"evil\x00\x1b[2J" + bidi + "httpd\r\nX-Injected: 1é"},
		"X-Powered-By":       {"one", "two", "", "three"},
		"Content-Type":       {long},
		"Via":                {"  a \t b  "},
		"X-Generator":        {""},
		"Referrer-Policy":    {strings.Repeat("x, ", 100)},
		"X-Frame-Options":    {"DENY", "SAMEORIGIN"},
		"Permissions-Policy": {strings.Repeat("b", 150), strings.Repeat("c", 150)},
	})})}
	cfg := webCfg(WebEndpoint{Port: 443, Secure: true})
	res := readWeb(t, f, liveHosts("a.example.com"), cfg)
	pg := res.Hosts[0].Endpoints[0].Page

	get := func(name string) HeaderFact {
		h, ok := pg.Header(name)
		if !ok {
			t.Fatalf("no %s in %+v", name, pg.Headers)
		}
		return h
	}
	if s := get("Server"); s.Value != "evil.[2J.httpd X-Injected: 1." || s.Count != 1 || s.Cut {
		t.Errorf("server = %+v: control bytes, the override character and the line break must not survive", s)
	}
	if h := get("X-Powered-By"); h.Value != "one, two, three" || h.Count != 4 {
		t.Errorf("x-powered-by = %+v: empty values add nothing to the text but still count", h)
	}
	if h := get("Content-Type"); len(h.Value) != cfg.MaxHeaderChars || !h.Cut || h.Count != 1 {
		t.Errorf("content-type = %d chars, cut %v", len(h.Value), h.Cut)
	}
	if h := get("Via"); h.Value != "a b" {
		t.Errorf("via = %q", h.Value)
	}
	if h := get("X-Generator"); h.Value != "" || h.Count != 1 || h.Cut {
		t.Errorf("an empty header = %+v: it was sent, so it is there", h)
	}
	if h := get("X-Frame-Options"); h.Value != "DENY, SAMEORIGIN" || h.Count != 2 {
		t.Errorf("x-frame-options = %+v: two of them is a fact", h)
	}
	if h := get("Permissions-Policy"); len(h.Value) != cfg.MaxHeaderChars || !h.Cut || h.Count != 2 || !strings.HasSuffix(h.Value, "c") {
		t.Errorf("permissions-policy = %d chars cut %v count %d: the join is cut as a whole", len(h.Value), h.Cut, h.Count)
	}
	if h := get("Referrer-Policy"); len(h.Value) > cfg.MaxHeaderChars || !h.Cut || strings.HasSuffix(h.Value, " ") {
		t.Errorf("referrer-policy = %d chars, cut %v, ends in a blank: %q", len(h.Value), h.Cut, h.Value)
	}
	for _, h := range pg.Headers {
		if !printableASCII(h.Value) {
			t.Errorf("%s = %q is not printable ASCII", h.Name, h.Value)
		}
	}
}

func printableASCII(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func TestTheStatusAndTheProtocolAreChecked(t *testing.T) {
	for _, c := range []struct {
		status int
		proto  string
		state  WebState
		want   string
	}{
		{200, "HTTP/1.1", WebAnswered, "HTTP/1.1"},
		{100, "HTTP/1.0", WebAnswered, "HTTP/1.0"},
		{999, "HTTP/1.1", WebAnswered, "HTTP/1.1"},
		{404, "HTTP/1.1\x00\x1b[2J" + string(rune(0x202e)) + "x", WebAnswered, "HTTP/1.1.[2J.x"},
		{200, strings.Repeat("P", 100), WebAnswered, strings.Repeat("P", maxProtoText)},
		{0, "HTTP/1.1", WebFailed, ""},
		{99, "HTTP/1.1", WebFailed, ""},
		{1000, "HTTP/1.1", WebFailed, ""},
		{-1, "HTTP/1.1", WebFailed, ""},
	} {
		f := &fakeProber{page: func(context.Context, string, int, bool) (*transport.Page, error) {
			return &transport.Page{Status: c.status, Proto: c.proto}, nil
		}}
		res := readWeb(t, f, liveHosts("a.example.com"), webCfg(WebEndpoint{Port: 80}))
		e := res.Hosts[0].Endpoints[0]
		if e.State != c.state {
			t.Errorf("status %d: state %s (%s)", c.status, e.State, e.Why)
			continue
		}
		if c.state == WebAnswered && (e.Page.Status != c.status || e.Page.Proto != c.want) {
			t.Errorf("status %d proto %q: page %+v, want proto %q", c.status, c.proto, e.Page, c.want)
		}
		if c.state == WebFailed && (e.Page != nil || !strings.Contains(e.Why, "status")) {
			t.Errorf("status %d: %+v", c.status, e)
		}
	}
}

func TestARedirectIsSummarisedWithoutAQueryACredentialOrAnythingBeyondTheLimits(t *testing.T) {
	long := "/" + strings.Repeat("p", 500)
	for _, c := range []struct {
		name string
		host string // the name asked about
		in   transport.Redirect
		want RedirectFact
	}{
		{"the same name on https", "www.example.com", transport.Redirect{Status: 301, Readable: true, Scheme: "https", Host: "www.example.com", Port: 443, Path: "/"},
			RedirectFact{Status: 301, Readable: true, Scheme: "https", Host: "www.example.com", Port: 443, Path: "/", SameName: true}},
		{"the same name in another case and with a dot", "www.example.com", transport.Redirect{Status: 302, Readable: true, Scheme: "http", Host: "WWW.Example.COM.", Port: 80, Path: "/a"},
			RedirectFact{Status: 302, Readable: true, Scheme: "http", Host: "WWW.Example.COM.", Port: 80, Path: "/a", SameName: true}},
		{"another name", "example.com", transport.Redirect{Status: 308, Readable: true, Scheme: "https", Host: "www.example.com", Port: 443, Path: "/"},
			RedirectFact{Status: 308, Readable: true, Scheme: "https", Host: "www.example.com", Port: 443, Path: "/"}},
		{"a longer name that ends the same", "example.com", transport.Redirect{Status: 301, Readable: true, Scheme: "https", Host: "badexample.com", Port: 443, Path: "/"},
			RedirectFact{Status: 301, Readable: true, Scheme: "https", Host: "badexample.com", Port: 443, Path: "/"}},
		{"an address spelled another way", "2001:db8::1", transport.Redirect{Status: 301, Readable: true, Scheme: "https", Host: "2001:DB8:0:0:0:0:0:1", Port: 443, Path: "/"},
			RedirectFact{Status: 301, Readable: true, Scheme: "https", Host: "2001:DB8:0:0:0:0:0:1", Port: 443, Path: "/", SameName: true}},
		{"a query and a fragment handed over anyway", "a.example.com", transport.Redirect{Status: 302, Readable: true, Scheme: "https", Host: "a.example.com", Port: 443, Path: "/login?token=hunter2#frag"},
			RedirectFact{Status: 302, Readable: true, Scheme: "https", Host: "a.example.com", Port: 443, Path: "/login", SameName: true}},
		{"a fragment alone", "a.example.com", transport.Redirect{Status: 302, Readable: true, Scheme: "https", Host: "a.example.com", Port: 443, Path: "/x#y?z"},
			RedirectFact{Status: 302, Readable: true, Scheme: "https", Host: "a.example.com", Port: 443, Path: "/x", SameName: true}},
		{"a path past the limit", "a.example.com", transport.Redirect{Status: 301, Readable: true, Scheme: "https", Host: "a.example.com", Port: 443, Path: long},
			RedirectFact{Status: 301, Readable: true, Scheme: "https", Host: "a.example.com", Port: 443, Path: long[:200], PathCut: true, SameName: true}},
		{"a scheme that is not the web", "a.example.com", transport.Redirect{Status: 301, Readable: true, Scheme: "javascript"},
			RedirectFact{Status: 301, Readable: true, Scheme: "javascript"}},
		{"odd bytes", "a.example.com", transport.Redirect{Status: 301, Readable: true, Scheme: "ht\x00tp", Host: "ev\x1bil.example.net", Port: 70000, Path: "/a\x00b"},
			RedirectFact{Status: 301, Readable: true, Scheme: "ht.tp", Host: "ev.il.example.net", Path: "/a.b"}},
		{"the highest port", "a.example.com", transport.Redirect{Status: 301, Readable: true, Scheme: "http", Host: "a.example.com", Port: 65535, Path: "/"},
			RedirectFact{Status: 301, Readable: true, Scheme: "http", Host: "a.example.com", Port: 65535, Path: "/", SameName: true}},
		{"one past the highest port", "a.example.com", transport.Redirect{Status: 301, Readable: true, Scheme: "http", Host: "a.example.com", Port: 65536, Path: "/"},
			RedirectFact{Status: 301, Readable: true, Scheme: "http", Host: "a.example.com", Path: "/", SameName: true}},
		{"a scheme and a host past their limits", "a.example.com", transport.Redirect{Status: 301, Readable: true, Scheme: strings.Repeat("s", 100), Host: strings.Repeat("h", 300), Port: 80, Path: "/"},
			RedirectFact{Status: 301, Readable: true, Scheme: strings.Repeat("s", maxSchemeText), Host: strings.Repeat("h", maxNameText), Port: 80, Path: "/"}},
		{"unreadable, with leftovers", "a.example.com", transport.Redirect{Status: 302, Scheme: "https", Host: "a.example.com", Port: 443, Path: "/x"},
			RedirectFact{Status: 302}},
		{"a name that is not a name", "a.example.com", transport.Redirect{Status: 301, Readable: true, Scheme: "https", Host: "a b", Port: 443, Path: "/"},
			RedirectFact{Status: 301, Readable: true, Scheme: "https", Host: "a b", Port: 443, Path: "/"}},
	} {
		f := &fakeProber{page: func(context.Context, string, int, bool) (*transport.Page, error) {
			in := c.in
			return &transport.Page{Status: in.Status, Proto: "HTTP/1.1", Redirect: &in}, nil
		}}
		res := readWeb(t, f, liveHosts(c.host), webCfg(WebEndpoint{Port: 80}))
		got := res.Hosts[0].Endpoints[0].Page.Redirect
		if got == nil || *got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestAPageThatIsNotARedirectHasNoRedirectFact(t *testing.T) {
	f := &fakeProber{page: serves(map[int]*transport.Page{80: ok(map[string][]string{"Location": {"https://elsewhere.example.net/"}})})}
	res := readWeb(t, f, liveHosts("a.example.com"), webCfg(WebEndpoint{Port: 80}))
	if res.Hosts[0].Endpoints[0].Page.Redirect != nil {
		t.Fatal("a redirect was made up from a Location header")
	}
}

// How each way a request can end becomes a state.

func TestEveryWayARequestEndsIsOneStateAndWords(t *testing.T) {
	for _, c := range []struct {
		name  string
		err   error
		state WebState
		why   string
		ends  bool // the check of the name ends: the next port is not asked
	}{
		{"nothing accepted", errNoConnection, WebNoAnswer, "nothing accepted a connection", false},
		{"not a web server", errors.New(`malformed HTTP response "SSH-2.0-OpenSSH_9.6"`), WebFailed, "did not give a usable answer", false},
		{"a certificate that does not verify", errors.New("tls: failed to verify certificate: x509: certificate signed by unknown authority"), WebFailed, "x509", false},
		{"the name is not in the warrant", refusal(authz.ErrOutOfScope), WebRefused, "", true},
		{"the name points somewhere it should not", refusal(authz.ErrAddressNotPermitted), WebRefused, "", true},
		{"the rate limit", transport.ErrRateLimited, WebFailed, "the request failed", true},
		{"a request the transport will not build", fmt.Errorf("%w: port 9 is not listed", transport.ErrInvalidRequest), WebFailed, "the request failed", true},
		{"the name has no address", fmt.Errorf("a.example.com: %w", transport.ErrNoSuchHost), WebFailed, "no address", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeProber{page: func(context.Context, string, int, bool) (*transport.Page, error) { return nil, c.err }}
			res := readWeb(t, f, liveHosts("a.example.com"), webCfg(WebEndpoint{Port: 443, Secure: true}, WebEndpoint{Port: 80}, WebEndpoint{Port: 8080}))
			eps := res.Hosts[0].Endpoints
			if eps[0].State != c.state || !strings.Contains(eps[0].Why, c.why) || eps[0].Page != nil {
				t.Fatalf("first port = %+v", eps[0])
			}
			asked := len(f.kinds("page"))
			switch {
			case c.ends && asked != 1:
				t.Errorf("%d pages asked after an error that ends the name", asked)
			case !c.ends && asked != 3:
				t.Errorf("%d pages asked, want every port", asked)
			}
			if c.ends {
				for _, e := range eps[1:] {
					if e.State != WebNotChecked || !strings.Contains(e.Why, "ended at port 443") {
						t.Errorf("a port after the end = %+v", e)
					}
				}
			}
			if f.peakOpen() != 1 {
				t.Errorf("peak %d", f.peakOpen())
			}
		})
	}
}

func TestAServerThatIsNotARefusalNorAnErrorGivesNothingToWriteHome(t *testing.T) {
	f := &fakeProber{page: func(context.Context, string, int, bool) (*transport.Page, error) { return nil, nil }}
	res := readWeb(t, f, liveHosts("a.example.com"), webCfg(WebEndpoint{Port: 80}))
	if e := res.Hosts[0].Endpoints[0]; e.State != WebFailed || e.Page != nil || !strings.Contains(e.Why, "no result") {
		t.Fatalf("endpoint = %+v", e)
	}
}

func TestTextTheServerChoseIsCleanedInTheWordsOfAFailure(t *testing.T) {
	f := &fakeProber{page: func(context.Context, string, int, bool) (*transport.Page, error) {
		return nil, errors.New("malformed HTTP response \"\x1b[2J" + string(rune(0x202e)) + strings.Repeat("x", 2000) + "\"\r\nX: y")
	}}
	res := readWeb(t, f, liveHosts("a.example.com"), webCfg(WebEndpoint{Port: 80}))
	why := res.Hosts[0].Endpoints[0].Why
	if len([]rune(why)) > maxWhy+1 || strings.ContainsAny(why, "\x1b\r\n") || strings.ContainsRune(why, 0x202e) {
		t.Fatalf("why = %q", why)
	}
}

// What a refusal means for the run.

func TestARefusalAboutOneNameLeavesTheRunGoing(t *testing.T) {
	f := &fakeProber{page: func(_ context.Context, host string, _ int, _ bool) (*transport.Page, error) {
		if host == "out.example.net" {
			return nil, refusal(authz.ErrOutOfScope)
		}
		return ok(nil), nil
	}}
	live := liveHosts("a.example.com", "out.example.net", "b.example.com")
	res := readWeb(t, f, live, webCfg(WebEndpoint{Port: 80}))
	if got := res.Count(WebAnswered); got != 2 || res.Count(WebRefused) != 1 {
		t.Fatalf("answered %d refused %d", got, res.Count(WebRefused))
	}
	if r := endpoint(t, webHost(t, res, "out.example.net"), 80); !strings.Contains(r.Why, "outside") && !strings.Contains(r.Why, "scope") && r.Why == "" {
		t.Errorf("refusal = %+v", r)
	}
}

func TestARefusalThatAppliesToEveryNameStopsTheRun(t *testing.T) {
	for name, reason := range map[string]error{
		"not active":     authz.ErrNotActive,
		"unknown":        authz.ErrWarrantNotFound,
		"tier":           authz.ErrTierTooHigh,
		"a new reason":   errors.New("something this package has never heard of"),
		"audit failed":   errors.New("audit write failed: disk full"),
		"needs approval": authz.ErrNeedsApproval,
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeProber{page: func(context.Context, string, int, bool) (*transport.Page, error) { return nil, refusal(reason) }}
			live := liveHosts("a.example.com", "b.example.com", "c.example.com")
			res, err := ReadWeb(t.Context(), f, live, webCfg(WebEndpoint{Port: 443, Secure: true}, WebEndpoint{Port: 80}))
			if !errors.Is(err, transport.ErrRefused) || !errors.Is(err, reason) {
				t.Fatalf("err = %v", err)
			}
			if n := len(f.kinds("page")); n != 1 {
				t.Errorf("%d pages asked after a refusal that applies to every name", n)
			}
			if res.Count(WebRefused) != 1 || res.Count(WebNotChecked) != 5 {
				t.Errorf("refused %d, not checked %d", res.Count(WebRefused), res.Count(WebNotChecked))
			}
			for _, h := range res.Hosts[1:] {
				for _, e := range h.Endpoints {
					if !strings.Contains(e.Why, "the run stopped before this port was reached") {
						t.Errorf("%s:%d says %q", h.Name, e.Port, e.Why)
					}
				}
			}
		})
	}
}

func TestACancelledRunReturnsWhatItHasAndSaysWhatItDidNotReach(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	f := &fakeProber{}
	f.page = func(_ context.Context, host string, _ int, _ bool) (*transport.Page, error) {
		if host == "b.example.com" {
			cancel()
			return nil, ctx.Err()
		}
		return ok(nil), nil
	}
	live := liveHosts("a.example.com", "b.example.com", "c.example.com")
	res, err := ReadWeb(ctx, f, live, webCfg(WebEndpoint{Port: 443, Secure: true}, WebEndpoint{Port: 80}))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if res.Count(WebAnswered) != 2 {
		t.Errorf("answered %d", res.Count(WebAnswered))
	}
	for _, h := range res.Hosts {
		for _, e := range h.Endpoints {
			if e.State == WebNotChecked && !strings.Contains(e.Why, "stopped") {
				t.Errorf("%s:%d says %q", h.Name, e.Port, e.Why)
			}
		}
	}
	if n := len(f.kinds("page")); n != 3 {
		t.Errorf("%d pages asked after the context ended", n)
	}
	// b was being asked when the context ended: its first page was cut off, which is
	// not an answer, a failure or a time. c was never started.
	b := webHost(t, res, "b.example.com")
	if e := endpoint(t, b, 443); e.State != WebNotChecked || e.Why != whyStopped || e.Page != nil {
		t.Errorf("b:443 = %+v", e)
	}
	for _, name := range []string{"b.example.com", "c.example.com"} {
		if got := webHost(t, res, name).CheckedAt; !got.IsZero() {
			t.Errorf("%s has the time %v though no endpoint was reached", name, got)
		}
	}
}

func TestAContextThatHasEndedAsksForNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	f := &fakeProber{}
	res, err := ReadWeb(ctx, f, liveHosts("a.example.com"), webCfg())
	if !errors.Is(err, context.Canceled) || len(f.all()) != 0 || res.Requests != 0 || res.Count(WebNotChecked) != 2 {
		t.Fatalf("err %v, asked %d, result %+v", err, len(f.all()), res)
	}
}

// Bounds.

func TestARunLooksAtNoMoreNamesThanItMayAndAsksAboutEachOnce(t *testing.T) {
	live := liveHosts("a.example.com", "b.example.com", "A.Example.com.", "c.example.com", "d.example.com")
	f := &fakeProber{page: serves(map[int]*transport.Page{80: ok(nil)})}
	cfg := webCfg(WebEndpoint{Port: 80})
	cfg.MaxHosts = 3
	res := readWeb(t, f, live, cfg)
	if len(res.Hosts) != 3 || res.Cut != 1 || fmt.Sprint(hostsOf(f.all())) != "[a.example.com b.example.com c.example.com]" {
		t.Fatalf("hosts %d cut %d asked %v", len(res.Hosts), res.Cut, hostsOf(f.all()))
	}
}

func TestNamesAreAskedForAtTheConfiguredConcurrencyAndNoMore(t *testing.T) {
	var names []string
	for i := range 12 {
		names = append(names, fmt.Sprintf("h%d.example.com", i))
	}
	var once sync.Once
	release := make(chan struct{})
	f := &fakeProber{page: serves(map[int]*transport.Page{80: ok(nil)})}
	f.enter = func(call) {
		// Every call waits until three are open at once, which is the most the
		// run may have open; a fourth could not get in to make it more.
		if f.current() >= 3 {
			once.Do(func() { close(release) })
		}
		<-release
	}
	cfg := webCfg(WebEndpoint{Port: 80})
	cfg.Concurrency = 3
	res := readWeb(t, f, liveHosts(names...), cfg)
	if f.peakOpen() != 3 || res.Count(WebAnswered) != 12 {
		t.Fatalf("peak %d answered %d", f.peakOpen(), res.Count(WebAnswered))
	}
}

func TestTheRunNeedsAProberAndLimitsAndAtLeastOnePort(t *testing.T) {
	if _, err := ReadWeb(t.Context(), nil, Result{}, webCfg()); err == nil {
		t.Error("a nil prober was accepted")
	}
	for name, edit := range map[string]func(*WebConfig){
		"no hosts limit":         func(c *WebConfig) { c.MaxHosts = 0 },
		"no concurrency":         func(c *WebConfig) { c.Concurrency = 0 },
		"no room for headers":    func(c *WebConfig) { c.MaxHeaderChars = 0 },
		"no port":                func(c *WebConfig) { c.Endpoints = nil },
		"a port twice":           func(c *WebConfig) { c.Endpoints = []WebEndpoint{{Port: 80}, {Port: 80}} },
		"a port in both schemes": func(c *WebConfig) { c.Endpoints = []WebEndpoint{{Port: 80}, {Port: 80, Secure: true}} },
		"port zero":              func(c *WebConfig) { c.Endpoints = []WebEndpoint{{Port: 0}} },
		"port out of range":      func(c *WebConfig) { c.Endpoints = []WebEndpoint{{Port: 65536}} },
		"too many ports": func(c *WebConfig) {
			c.Endpoints = nil
			for p := 1; p <= settings.MaxWebPorts+1; p++ {
				c.Endpoints = append(c.Endpoints, WebEndpoint{Port: p})
			}
		},
	} {
		f := &fakeProber{}
		cfg := webCfg()
		edit(&cfg)
		if _, err := ReadWeb(t.Context(), f, liveHosts("a.example.com"), cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if len(f.all()) != 0 {
			t.Errorf("%s: asked before refusing the configuration", name)
		}
	}
}

func TestTheConfigurationCopiesWhatTheCallerHolds(t *testing.T) {
	eps := []WebEndpoint{{Port: 80}}
	f := &fakeProber{page: func(context.Context, string, int, bool) (*transport.Page, error) {
		eps[0].Port = 9999 // the caller changes its list while the run is going
		return ok(nil), nil
	}}
	cfg := webCfg(eps...)
	res := readWeb(t, f, liveHosts("a.example.com", "b.example.com"), cfg)
	for _, c := range f.all() {
		if c.port != 80 {
			t.Fatalf("asked on port %d", c.port)
		}
	}
	if res.Count(WebAnswered) != 2 {
		t.Fatalf("result %+v", res)
	}
}

func TestTheConfigurationComesFromTheSettingsInTheOrderTheyGive(t *testing.T) {
	cfg := WebConfigFrom(settings.Default().Enum)
	want := []WebEndpoint{{443, true}, {8443, true}, {80, false}, {8080, false}}
	if !reflect.DeepEqual(cfg.Endpoints, want) || cfg.MaxHosts != 200 || cfg.Concurrency != 4 || cfg.MaxHeaderChars != 512 {
		t.Fatalf("config = %+v", cfg)
	}
	s := settings.Default().Enum
	s.HTTPSPorts, s.HTTPPorts = []int{8443}, []int{8080, 80}
	if got := WebConfigFrom(s).Endpoints; !reflect.DeepEqual(got, []WebEndpoint{{8443, true}, {8080, false}, {80, false}}) {
		t.Fatalf("endpoints = %v", got)
	}
	s.HTTPSPorts, s.HTTPPorts = nil, nil
	if _, err := ReadWeb(t.Context(), &fakeProber{}, liveHosts("a.example.com"), WebConfigFrom(s)); err == nil || !strings.Contains(err.Error(), "turns the web run off") {
		t.Fatalf("empty lists: %v", err)
	}
}

// The step reads names, and nothing a liveness run or a server said about an address.

func TestAWebRunIsAskedAboutNamesAndNeverAnAddressAServerOrALookupNamed(t *testing.T) {
	live := liveHosts("a.example.com", "192.0.2.10", "2001:db8::1")
	f := &fakeProber{page: func(context.Context, string, int, bool) (*transport.Page, error) {
		return &transport.Page{Status: 301, Proto: "HTTP/1.1", Redirect: &transport.Redirect{Status: 301, Readable: true, Scheme: "http", Host: "192.0.2.99", Port: 80, Path: "/"}}, nil
	}}
	readWeb(t, f, live, webCfg(WebEndpoint{Port: 80}))
	hosts := hostsOf(f.all())
	if fmt.Sprint(hosts) != "[192.0.2.10 2001:db8::1 a.example.com]" {
		t.Fatalf("asked about %v: what a liveness result reported (192.0.2.200, 9999) and where a redirect pointed (192.0.2.99) steer nothing", hosts)
	}
	for _, c := range f.all() {
		if c.port != 80 || c.host == "192.0.2.200" || c.host == "192.0.2.99" {
			t.Errorf("call %+v", c)
		}
	}
}

func TestAWebRunIgnoresWhatALivenessResultSaysAboutAddressesAndPorts(t *testing.T) {
	live := liveHosts("a.example.com")
	live.Hosts[0].Addrs = []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("169.254.169.254")}
	live.Hosts[0].Port, live.Hosts[0].Tried = 31337, []int{31337}
	f := &fakeProber{page: serves(map[int]*transport.Page{80: ok(nil)})}
	readWeb(t, f, live, webCfg(WebEndpoint{Port: 80}))
	if got := f.all(); len(got) != 1 || got[0].host != "a.example.com" || got[0].port != 80 {
		t.Fatalf("calls = %+v", got)
	}
}

func TestTheInputIsLeftAsItWas(t *testing.T) {
	live := liveHosts("a.example.com", "b.example.com")
	before := fmt.Sprintf("%+v", live)
	readWeb(t, &fakeProber{page: serves(map[int]*transport.Page{80: ok(nil)})}, live, webCfg(WebEndpoint{Port: 80}))
	if after := fmt.Sprintf("%+v", live); after != before {
		t.Fatalf("the liveness result changed:\n%s\n%s", before, after)
	}
}

func TestCountSaysHowManyEndpointsAreInAState(t *testing.T) {
	r := WebResult{Hosts: []HostWeb{
		{Endpoints: []EndpointResult{{State: WebAnswered}, {State: WebNoAnswer}}},
		{Endpoints: []EndpointResult{{State: WebAnswered}, {State: WebFailed}}},
	}}
	if r.Count(WebAnswered) != 2 || r.Count(WebNoAnswer) != 1 || r.Count(WebRefused) != 0 {
		t.Fatalf("counts wrong: %+v", r)
	}
}

func TestEveryPageIsAnswerInAWayTheTimeIsStamped(t *testing.T) {
	f := &fakeProber{page: serves(map[int]*transport.Page{80: ok(nil)})}
	res := readWeb(t, f, liveHosts("a.example.com"), webCfg(WebEndpoint{Port: 80}))
	if res.Hosts[0].CheckedAt != fixedNow {
		t.Errorf("checked at %v", res.Hosts[0].CheckedAt)
	}
	// Without a clock of its own the run uses the real one, in UTC.
	cfg := webCfg(WebEndpoint{Port: 80})
	cfg.Now = nil
	res = readWeb(t, f, liveHosts("a.example.com"), cfg)
	if got := res.Hosts[0].CheckedAt; got.IsZero() || got.Location() != time.UTC || time.Since(got) > time.Minute {
		t.Errorf("checked at %v", got)
	}
}

func TestAHeaderSentTwiceInDifferentCasesIsOneHeaderWithBothValues(t *testing.T) {
	f := &fakeProber{page: serves(map[int]*transport.Page{80: ok(map[string][]string{"X-Frame-Options": {"DENY"}, "x-frame-options": {"SAMEORIGIN"}})})}
	res := readWeb(t, f, liveHosts("a.example.com"), webCfg(WebEndpoint{Port: 80}))
	h, found := res.Hosts[0].Endpoints[0].Page.Header("x-frame-options")
	if !found || h.Count != 2 || !slices.Contains([]string{"DENY, SAMEORIGIN", "SAMEORIGIN, DENY"}, h.Value) {
		t.Fatalf("fact = %+v", h)
	}
}
