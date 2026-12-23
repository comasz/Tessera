package transport_test

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/discovery"
	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/transport"
)

// These run the web step over the real layer, engine and audit log, after a
// liveness run where the test wants one. Names resolve to documentation
// addresses, and a connection to one of them goes to a local web server standing
// in for it, or is refused as a closed port is.

func webConfig(f *transport.ProbeFixture, concurrency int) enum.WebConfig {
	c := enum.WebConfigFrom(f.Settings().Enum)
	c.Concurrency = concurrency
	c.Now = func() time.Time { return time.Date(2026, 1, 10, 10, 0, 0, 0, time.UTC) }
	return c
}

func webOf(t *testing.T, r enum.WebResult, name string) enum.HostWeb {
	t.Helper()
	for _, h := range r.Hosts {
		if h.Name == name {
			return h
		}
	}
	t.Fatalf("no host %s in %+v", name, r.Hosts)
	return enum.HostWeb{}
}

func webPort(t *testing.T, h enum.HostWeb, port int) enum.EndpointResult {
	t.Helper()
	for _, e := range h.Endpoints {
		if e.Port == port {
			return e
		}
	}
	t.Fatalf("no port %d on %s", port, h.Name)
	return enum.EndpointResult{}
}

// requestLog keeps what a stand-in web server was sent.
type requestLog struct {
	mu   sync.Mutex
	seen []sentRequest
}

type sentRequest struct {
	method, uri, host string
	header            http.Header
}

func (l *requestLog) wrap(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		l.seen = append(l.seen, sentRequest{method: r.Method, uri: r.URL.RequestURI(), host: r.Host, header: r.Header.Clone()})
		l.mu.Unlock()
		h(w, r)
	})
}

func (l *requestLog) all() []sentRequest {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]sentRequest(nil), l.seen...)
}

func TestFromLivenessToWebEveryRequestHasItsRecordAndNothingElseIsAsked(t *testing.T) {
	dns := map[string]string{"www.example.com": "192.0.2.10", "mail.example.com": "192.0.2.11", "quiet.example.com": "192.0.2.12"}
	f := transport.NewProbeFixture(t, []string{"*.example.com"}, dns, transport.ProbeOptions{})
	var sent requestLog
	f.ServeWebTLS("192.0.2.10:443", true, sent.wrap(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "example-httpd/1.0")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Set-Cookie", "session=hunter2; HttpOnly")
		w.Header().Set("Etag", `"abc"`)
		_, _ = io.WriteString(w, "<html></html>")
	}))
	f.ServeWeb("192.0.2.10:80", sent.wrap(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://www.example.com/?next=%2Fsecret&token=hunter2", http.StatusMovedPermanently)
	}))
	f.ServeWeb("192.0.2.11:80", sent.wrap(func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("Server", "other") }))
	f.Serve("192.0.2.11:22", "SSH-2.0-OpenSSH_9.6\r\n")
	scope := scopeOf(t, "*.example.com")

	merged := discovery.Merge(scope, discovery.Limits{MaxRecords: 100, MaxCandidates: 100}, discovery.Result{Candidates: []discovery.Candidate{
		{Name: "www.example.com", Source: discovery.SourceCT},
		{Name: "mail.example.com", Source: discovery.SourcePassiveDNS},
		{Name: "quiet.example.com", Source: discovery.SourceCT},
		{Name: "gone.example.com", Source: discovery.SourceCT},
	}})
	live, err := enum.CheckLiveness(t.Context(), f.Prober(), enum.NewPlan(scope, merged.Candidates), liveConfig(f, 2))
	if err != nil {
		t.Fatal(err)
	}
	if live.Count(enum.StateLive) != 2 || len(live.Hosts) != 4 {
		t.Fatalf("liveness = %+v", live.Hosts)
	}
	dialsBefore, lookupsBefore := len(f.Dials()), len(f.Lookups())

	web, err := enum.ReadWeb(t.Context(), f.Prober(), live, webConfig(f, 2))
	if err != nil {
		t.Fatal(err)
	}
	if len(web.Hosts) != 2 || web.NotLive != 2 || web.Requests != 8 {
		t.Fatalf("hosts %d, not live %d, requests %d: only the live names are asked, on four ports each", len(web.Hosts), web.NotLive, web.Requests)
	}

	www := webOf(t, web, "www.example.com")
	https := webPort(t, www, 443)
	if https.State != enum.WebAnswered || !https.Secure || https.Page.Status != 200 || https.Page.Server() != "example-httpd/1.0" {
		t.Fatalf("www:443 = %+v page %+v", https, https.Page)
	}
	if h, ok := https.Page.Header("Strict-Transport-Security"); !ok || h.Value != "max-age=31536000" {
		t.Errorf("hsts = %+v %v", h, ok)
	}
	for _, h := range https.Page.Headers {
		if h.Name == "Set-Cookie" || h.Name == "Etag" {
			t.Errorf("%s was kept", h.Name)
		}
	}
	redirect := webPort(t, www, 80)
	if redirect.State != enum.WebAnswered || redirect.Page.Status != 301 || redirect.Page.Redirect == nil {
		t.Fatalf("www:80 = %+v", redirect)
	}
	if r := *redirect.Page.Redirect; r != (enum.RedirectFact{Status: 301, Readable: true, Scheme: "https", Host: "www.example.com", Port: 443, Path: "/", SameName: true}) {
		t.Errorf("redirect = %+v", r)
	}
	for _, port := range []int{8443, 8080} {
		if got := webPort(t, www, port); got.State != enum.WebNoAnswer || got.Page != nil {
			t.Errorf("www:%d = %+v", port, got)
		}
	}
	mail := webOf(t, web, "mail.example.com")
	if got := webPort(t, mail, 80); got.State != enum.WebAnswered || got.Page.Server() != "other" || got.Page.Status != 200 {
		t.Errorf("mail:80 = %+v", got)
	}
	for _, port := range []int{443, 8443, 8080} {
		if got := webPort(t, mail, port); got.State != enum.WebNoAnswer {
			t.Errorf("mail:%d = %+v", port, got)
		}
	}
	if s := fmt.Sprintf("%+v", web); strings.Contains(s, "hunter2") || strings.Contains(s, "session=") || strings.Contains(s, "secret") {
		t.Errorf("a cookie or a query reached the result: %s", s)
	}

	// Every request has its record, and nothing else was written. Records checks the chain.
	got := tally(t, f.Records())
	if got["dns-resolve/allowed"] != live.Lookups || got["tcp-banner/allowed"] != live.Contacts || got["http-get/allowed"] != web.Requests || len(got) != 3 {
		t.Fatalf("records = %v, liveness %d lookups %d contacts, web %d requests", got, live.Lookups, live.Contacts, web.Requests)
	}
	// One connection per request, to the two addresses of the two live names, on the
	// four web ports and nowhere else. The redirect was not followed: the server it
	// named was asked once, by its own endpoint.
	dials := f.Dials()[dialsBefore:]
	sort.Strings(dials)
	want := []string{"192.0.2.10:443", "192.0.2.10:80", "192.0.2.10:8080", "192.0.2.10:8443", "192.0.2.11:443", "192.0.2.11:80", "192.0.2.11:8080", "192.0.2.11:8443"}
	sort.Strings(want)
	if strings.Join(dials, " ") != strings.Join(want, " ") {
		t.Errorf("dialled %v, want %v", dials, want)
	}
	for _, addr := range []string{"192.0.2.10:443", "192.0.2.10:80", "192.0.2.11:80"} {
		if n := f.Requests(addr); n != 1 {
			t.Errorf("%s handled %d requests, want 1", addr, n)
		}
	}
	for _, l := range f.Lookups()[lookupsBefore:] {
		if l != "www.example.com" && l != "mail.example.com" {
			t.Errorf("looked up %q", l)
		}
	}
	// What the servers were sent: a GET of / with an Accept header and the
	// User-Agent, and nothing else of Tessera's own.
	for _, r := range sent.all() {
		if r.method != http.MethodGet || r.uri != "/" || r.header.Get("Cookie") != "" || r.header.Get("User-Agent") != "Tessera" || r.header.Get("Accept") == "" {
			t.Errorf("a server was sent %+v", r)
		}
		for name := range r.header {
			if name != "Accept" && name != "User-Agent" && name != "Connection" {
				t.Errorf("a server was sent the header %s", name)
			}
		}
	}
}

func TestAWebRunAsksNothingAboutANameTheWarrantDoesNotCover(t *testing.T) {
	dns := map[string]string{"www.example.com": "192.0.2.10", "out.example.net": "192.0.2.99"}
	f := transport.NewProbeFixture(t, []string{"www.example.com"}, dns, transport.ProbeOptions{})
	f.ServeWeb("192.0.2.10:80", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	f.ServeWeb("192.0.2.99:80", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	f.ServeWebTLS("192.0.2.99:443", true, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))

	// A result built by hand, as a stored or edited one could be.
	cfg := webConfig(f, 1)
	cfg.Endpoints = []enum.WebEndpoint{{Port: 443, Secure: true}, {Port: 80}}
	web, err := enum.ReadWeb(t.Context(), f.Prober(), allLive("out.example.net", "www.example.com"), cfg)
	if err != nil {
		t.Fatalf("a name the warrant does not cover refuses that name, not the run: %v", err)
	}
	out := webOf(t, web, "out.example.net")
	if got := webPort(t, out, 443); got.State != enum.WebRefused || got.Page != nil || !strings.Contains(got.Why, "refused") {
		t.Errorf("out:443 = %+v", got)
	}
	if got := webPort(t, out, 80); got.State != enum.WebNotChecked || !strings.Contains(got.Why, "ended at port 443") {
		t.Errorf("out:80 = %+v: a name that is refused is not asked again", got)
	}
	if got := webPort(t, webOf(t, web, "www.example.com"), 80); got.State != enum.WebAnswered {
		t.Errorf("the control name = %+v", got)
	}
	for _, l := range f.Lookups() {
		if l == "out.example.net" {
			t.Error("a name the warrant does not cover was looked up")
		}
	}
	for _, d := range f.Dials() {
		if strings.HasPrefix(d, "192.0.2.99:") {
			t.Errorf("dialled %s", d)
		}
	}
	if f.Accepted("192.0.2.99:80")+f.Accepted("192.0.2.99:443") != 0 || f.Requests("192.0.2.99:80") != 0 {
		t.Error("the server of a name the warrant does not cover was reached")
	}
	got := tally(t, f.Records())
	// out: one refused decision. www: 443 closed (an allowed request, no answer), 80 answered.
	if got["http-get/refused"] != 1 || got["http-get/allowed"] != 2 || len(got) != 2 {
		t.Fatalf("records = %v", got)
	}
}

func TestANameInScopeNowPointingAtOtherSpaceIsRefusedAndNoRequestIsSent(t *testing.T) {
	dns := map[string]string{
		"private.example.com":  "10.0.0.5",
		"metadata.example.com": "169.254.169.254",
		"loopback.example.com": "127.0.0.1",
		"nat64.example.com":    "64:ff9b::a9fe:a9fe",
		"mixed.example.com":    "192.0.2.20 10.0.0.6",
		"shared.example.com":   "100.64.0.1",
		"thisnet.example.com":  "0.0.0.0",
		"local6.example.com":   "fe80::1",
		"ok.example.com":       "192.0.2.30",
	}
	var names []string
	for n := range dns {
		names = append(names, n)
	}
	sort.Strings(names)
	f := transport.NewProbeFixture(t, names, dns, transport.ProbeOptions{})
	trap := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	f.ServeWeb("192.0.2.30:80", trap)
	f.ServeWeb("192.0.2.20:80", trap)
	f.ServeWeb("10.0.0.5:80", trap)
	f.ServeWeb("127.0.0.1:80", trap)

	cfg := webConfig(f, 1)
	cfg.Endpoints = []enum.WebEndpoint{{Port: 80}, {Port: 8080}}
	web, err := enum.ReadWeb(t.Context(), f.Prober(), allLive(names...), cfg)
	if err != nil {
		t.Fatalf("an answer the warrant does not permit refuses one name, not the run: %v", err)
	}
	for _, h := range web.Hosts {
		if h.Name == "ok.example.com" {
			if webPort(t, h, 80).State != enum.WebAnswered || webPort(t, h, 8080).State != enum.WebNoAnswer {
				t.Errorf("the control name = %+v", h.Endpoints)
			}
			continue
		}
		if got := webPort(t, h, 80); got.State != enum.WebRefused || got.Page != nil || !strings.Contains(got.Why, "refused") {
			t.Errorf("%s:80 = %+v", h.Name, got)
		}
		if got := webPort(t, h, 8080); got.State != enum.WebNotChecked {
			t.Errorf("%s:8080 = %+v: a name that points elsewhere is not asked again", h.Name, got)
		}
	}
	got := tally(t, f.Records())
	// Eight names: the allowed request and the answer that was not. The control: two requests.
	if got["http-get/allowed"] != 10 || got["dns-recheck/refused"] != 8 || len(got) != 2 {
		t.Fatalf("records = %v", got)
	}
	for _, d := range f.Dials() {
		if !strings.HasPrefix(d, "192.0.2.30:") {
			t.Errorf("dialled %s: only the control name may be connected to", d)
		}
	}
	for _, addr := range []string{"192.0.2.20:80", "10.0.0.5:80", "127.0.0.1:80"} {
		if f.Accepted(addr) != 0 || f.Requests(addr) != 0 {
			t.Errorf("%s was connected to", addr)
		}
	}
}

func TestAnAnswerThatChangesAfterTheLivenessRunIsJudgedAgainAtTheRequest(t *testing.T) {
	f := transport.NewProbeFixture(t, []string{"www.example.com"}, map[string]string{"www.example.com": "192.0.2.10"}, transport.ProbeOptions{})
	f.ServeWeb("192.0.2.10:80", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	live, err := enum.CheckLiveness(t.Context(), f.Prober(), enum.NewPlan(scopeOf(t, "www.example.com"), nil), liveConfig(f, 1))
	if err != nil || live.Count(enum.StateLive) != 1 {
		t.Fatalf("err %v liveness %+v", err, live.Hosts)
	}
	before, dialsBefore := len(f.Records()), len(f.Dials())
	f.Answer("www.example.com", "10.0.0.9") // the name says something else the next time it is asked

	cfg := webConfig(f, 1)
	cfg.Endpoints = []enum.WebEndpoint{{Port: 80}}
	web, err := enum.ReadWeb(t.Context(), f.Prober(), live, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := webPort(t, webOf(t, web, "www.example.com"), 80); got.State != enum.WebRefused || got.Page != nil {
		t.Fatalf("port = %+v", got)
	}
	recs := tally(t, f.Records()[before:])
	if recs["http-get/allowed"] != 1 || recs["dns-recheck/refused"] != 1 || len(recs) != 2 {
		t.Fatalf("records = %v", recs)
	}
	if n := len(f.Dials()); n != dialsBefore {
		t.Errorf("dials = %v: the changed answer must be refused before a connection", f.Dials()[dialsBefore:])
	}
	if f.Requests("192.0.2.10:80") != 0 {
		t.Error("a request reached the server after the answer changed")
	}
}

func TestAWarrantRevokedDuringAWebRunStopsItAtTheNextDecision(t *testing.T) {
	dns := map[string]string{"a.example.com": "192.0.2.10", "b.example.com": "192.0.2.11", "c.example.com": "192.0.2.12"}
	f := transport.NewProbeFixture(t, []string{"a.example.com", "b.example.com", "c.example.com"}, dns, transport.ProbeOptions{})
	for _, a := range []string{"192.0.2.10:80", "192.0.2.11:80", "192.0.2.12:80"} {
		f.ServeWeb(a, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	}
	f.OnDial(func(string) { f.Revoke() }) // the operator ends the warrant while the first connection is made

	cfg := webConfig(f, 1)
	cfg.Endpoints = []enum.WebEndpoint{{Port: 80}, {Port: 8080}}
	web, err := enum.ReadWeb(t.Context(), f.Prober(), allLive("a.example.com", "b.example.com", "c.example.com"), cfg)
	if !errors.Is(err, authz.ErrNotActive) || !errors.Is(err, transport.ErrRefused) {
		t.Fatalf("err = %v, want the run to stop on the refusal and say why", err)
	}
	// The first request was decided while the warrant was active and went out; the
	// next decision, the second port of the same name, stopped the run.
	a := webOf(t, web, "a.example.com")
	if got := webPort(t, a, 80); got.State != enum.WebAnswered {
		t.Errorf("a:80 = %+v", got)
	}
	if got := webPort(t, a, 8080); got.State != enum.WebRefused {
		t.Errorf("a:8080 = %+v", got)
	}
	for _, n := range []string{"b.example.com", "c.example.com"} {
		for _, e := range webOf(t, web, n).Endpoints {
			if e.State != enum.WebNotChecked || !strings.Contains(e.Why, "stopped") {
				t.Errorf("%s:%d = %+v: it should not have been asked about", n, e.Port, e)
			}
		}
	}
	got := tally(t, f.Records())
	if got["http-get/allowed"] != 1 || got["http-get/refused"] != 1 || len(got) != 2 {
		t.Fatalf("records = %v", got)
	}
	if len(f.Dials()) != 1 || f.Accepted("192.0.2.11:80") != 0 || f.Accepted("192.0.2.12:80") != 0 {
		t.Errorf("dials = %v", f.Dials())
	}
}

// A hostile server can say anything. It still gets one request, and what it said
// is data: nothing it names is looked up, dialled or kept as it sent it.
func TestAHostileServerIsAskedOnceAndWhatItSaysIsOnlyData(t *testing.T) {
	bidi := string(rune(0x202e))
	dns := map[string]string{"www.example.com": "192.0.2.40", "evil.example.net": "192.0.2.41"}
	f := transport.NewProbeFixture(t, []string{"www.example.com"}, dns, transport.ProbeOptions{})
	f.ServeWeb("192.0.2.40:80", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Server", "evil"+bidi+"httpd\tsecond\tfield "+strings.Repeat("x", 3000))
		h.Set("Content-Security-Policy", strings.Repeat("default-src 'self'; ", 400))
		for range 50 {
			h.Add("Via", "1.1 hop")
		}
		h.Set("X-Powered-By", "<script>alert(1)</script>")
		h.Set("Set-Cookie", "session=hunter2")
		h.Set("Location", "http://169.254.169.254/latest/meta-data/?token=hunter2#frag")
		h.Set("Content-Length", "1073741824")
		w.WriteHeader(http.StatusFound)
		w.(http.Flusher).Flush()
		<-r.Context().Done() // the body never comes, and a client that waited for it would wait here
	}))
	f.ServeWebTLS("192.0.2.40:443", true, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "https://evil.example.net:8443/steal")
		w.WriteHeader(http.StatusSeeOther)
	}))

	cfg := webConfig(f, 1)
	cfg.Endpoints = []enum.WebEndpoint{{Port: 80}, {Port: 443, Secure: true}}
	cfg.MaxHeaderChars = 100
	start := time.Now()
	web, err := enum.ReadWeb(t.Context(), f.Prober(), allLive("www.example.com"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 8*time.Second {
		t.Fatalf("the run took %v: it waited for a body", took)
	}
	pg := webPort(t, webOf(t, web, "www.example.com"), 80).Page
	if pg == nil || pg.Status != 302 {
		t.Fatalf("page = %+v", pg)
	}
	for _, h := range pg.Headers {
		if len(h.Value) > 100 || strings.ContainsAny(h.Value, "\t\x1b") || strings.Contains(h.Value, bidi) {
			t.Errorf("%s = %q", h.Name, h.Value)
		}
	}
	// Cut at 100 characters, and a cut that lands on a blank takes the blank off.
	if csp, _ := pg.Header("Content-Security-Policy"); !csp.Cut || len(csp.Value) < 90 || len(csp.Value) > 100 {
		t.Errorf("csp = %+v", csp)
	}
	if via, _ := pg.Header("Via"); via.Count != 50 {
		t.Errorf("via = %+v: fifty headers are fifty", via)
	}
	if r := pg.Redirect; r == nil || !r.Readable || r.Host != "169.254.169.254" || r.Path != "/latest/meta-data/" || r.SameName {
		t.Errorf("redirect = %+v", r)
	}
	if s := fmt.Sprintf("%+v", web); strings.Contains(s, "hunter2") || strings.Contains(s, "frag") {
		t.Errorf("a cookie, a query or a fragment reached the result")
	}
	tls := webPort(t, webOf(t, web, "www.example.com"), 443).Page
	if tls == nil || tls.Redirect == nil || tls.Redirect.Host != "evil.example.net" || tls.Redirect.Port != 8443 || tls.Redirect.SameName {
		t.Errorf("tls page = %+v", tls)
	}

	// Each endpoint was asked once, and nothing the server pointed at was asked
	// about: not a metadata address, not another name, not another port.
	if f.Requests("192.0.2.40:80") != 1 || f.Requests("192.0.2.40:443") != 1 {
		t.Errorf("requests: %d on 80, %d on 443", f.Requests("192.0.2.40:80"), f.Requests("192.0.2.40:443"))
	}
	for _, l := range f.Lookups() {
		if l != "www.example.com" {
			t.Errorf("looked up %q because a server named it", l)
		}
	}
	for _, d := range f.Dials() {
		if d != "192.0.2.40:80" && d != "192.0.2.40:443" {
			t.Errorf("dialled %s because a server named it", d)
		}
	}
	got := tally(t, f.Records())
	if got["http-get/allowed"] != 2 || len(got) != 1 {
		t.Fatalf("records = %v", got)
	}
}

func TestACertificateTheLayerDoesNotTrustGetsNoRequest(t *testing.T) {
	f := transport.NewProbeFixture(t, []string{"www.example.com"}, map[string]string{"www.example.com": "192.0.2.10"}, transport.ProbeOptions{})
	f.ServeWebTLS("192.0.2.10:443", false, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "self-signed")
	}))
	cfg := webConfig(f, 1)
	cfg.Endpoints = []enum.WebEndpoint{{Port: 443, Secure: true}}
	web, err := enum.ReadWeb(t.Context(), f.Prober(), allLive("www.example.com"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	got := webPort(t, webOf(t, web, "www.example.com"), 443)
	if got.State != enum.WebFailed || got.Page != nil || !strings.Contains(got.Why, "certificate") {
		t.Fatalf("443 = %+v: the port is reported, with the reason, and its page is not read", got)
	}
	if f.Requests("192.0.2.10:443") != 0 {
		t.Fatal("a request was sent over a connection whose certificate did not verify")
	}
	if got := tally(t, f.Records()); got["http-get/allowed"] != 1 || len(got) != 1 {
		t.Fatalf("records = %v", got)
	}
}

func TestAWebRunIsBoundedByTheLimitsAndEveryRecordIsAccountedFor(t *testing.T) {
	dns := map[string]string{}
	var names []string
	for i := range 12 {
		n := fmt.Sprintf("h%02d.example.com", i)
		names = append(names, n)
		dns[n] = fmt.Sprintf("192.0.2.%d", 10+i)
	}
	f := transport.NewProbeFixture(t, names, dns, transport.ProbeOptions{})
	for i := range 12 {
		if i%2 == 0 {
			f.ServeWebTLS(fmt.Sprintf("192.0.2.%d:443", 10+i), true, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Server", "x")
			}))
			f.ServeWeb(fmt.Sprintf("192.0.2.%d:80", 10+i), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "https://elsewhere.example.net/", http.StatusFound)
			}))
		}
	}
	cfg := webConfig(f, 4)
	cfg.MaxHosts = 8
	cfg.Endpoints = []enum.WebEndpoint{{Port: 443, Secure: true}, {Port: 80}, {Port: 8080}}
	web, err := enum.ReadWeb(t.Context(), f.Prober(), allLive(names...), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(web.Hosts) != 8 || web.Cut != 4 {
		t.Fatalf("hosts %d cut %d", len(web.Hosts), web.Cut)
	}
	// 8 names x 3 ports are 24 requests. Four of the eight names are served and
	// answer twice; the rest answer nowhere. Four workers wrote one chain, which
	// still verifies (Records checks it), and the counts match the log exactly.
	if web.Requests != 24 || web.Count(enum.WebAnswered) != 8 || web.Count(enum.WebNoAnswer) != 16 {
		t.Fatalf("requests %d answered %d no-answer %d", web.Requests, web.Count(enum.WebAnswered), web.Count(enum.WebNoAnswer))
	}
	recs := f.Records()
	if len(recs) != web.Requests {
		t.Fatalf("records %d, requests %d", len(recs), web.Requests)
	}
	seen := map[string]bool{}
	for _, r := range recs {
		seen[r.Entry.Target] = true
		if r.Entry.Action != "http-get" || r.Entry.Outcome != authz.OutcomeAllowed {
			t.Errorf("record = %+v", r.Entry)
		}
	}
	if len(seen) != 8 {
		t.Errorf("records name %d hosts, want 8", len(seen))
	}
	for _, l := range f.Lookups() {
		if l > "h07.example.com" {
			t.Errorf("a name past the limit was looked up: %s", l)
		}
	}
}

func TestAWebRunOverALivenessResultWithNothingLiveAsksNothing(t *testing.T) {
	f := transport.NewProbeFixture(t, []string{"*.example.com"}, map[string]string{"www.example.com": "192.0.2.10"}, transport.ProbeOptions{})
	f.ServeWeb("192.0.2.10:80", http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	live := enum.Result{Hosts: []enum.Host{
		{Name: "www.example.com", State: enum.StateNoAnswer},
		{Name: "mail.example.com", State: enum.StateRefused},
		{Name: "gone.example.com", State: enum.StateNoSuchName},
	}}
	web, err := enum.ReadWeb(t.Context(), f.Prober(), live, webConfig(f, 1))
	if err != nil || len(web.Hosts) != 0 || web.NotLive != 3 {
		t.Fatalf("err %v result %+v", err, web)
	}
	if len(f.Records()) != 0 || len(f.Lookups()) != 0 || len(f.Dials()) != 0 {
		t.Fatalf("records %d lookups %v dials %v", len(f.Records()), f.Lookups(), f.Dials())
	}
}
