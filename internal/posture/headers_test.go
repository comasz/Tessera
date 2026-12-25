package posture

import (
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/settings"
)

func testHeaderConfig() HeaderConfig {
	s := settings.Default()
	return HeaderConfigFrom(s.Checks, s.Posture)
}

func newHeaderCheck(t testing.TB) *SecurityHeaders {
	t.Helper()
	c, err := NewSecurityHeaders(testHeaderConfig())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func hf(name, value string) enum.HeaderFact {
	return enum.HeaderFact{Name: name, Value: value, Count: 1}
}

// goodHeaders is what a well set up HTTPS front page sends, as far as the check
// judges. Server names its software and no version.
func goodHeaders() []enum.HeaderFact {
	return []enum.HeaderFact{
		hf("Server", "example-httpd"),
		hf(hdrHSTS, "max-age=31536000; includeSubDomains"),
		hf(hdrCSP, "default-src 'self'; frame-ancestors 'none'"),
		hf(hdrNoSniff, "nosniff"),
		hf(hdrReferrer, "strict-origin-when-cross-origin"),
		hf(hdrPerms, "geolocation=()"),
	}
}

// without returns the headers minus the named ones.
func without(hs []enum.HeaderFact, names ...string) []enum.HeaderFact {
	var out []enum.HeaderFact
	for _, h := range hs {
		if !slices.Contains(names, h.Name) {
			out = append(out, h)
		}
	}
	return out
}

// with returns the headers with the named one set to value (added if absent).
func with(hs []enum.HeaderFact, name, value string) []enum.HeaderFact {
	out := without(hs, name)
	return append(out, hf(name, value))
}

func page(port int, secure bool, status int, hs []enum.HeaderFact) enum.EndpointResult {
	return enum.EndpointResult{Port: port, Secure: secure, State: enum.WebAnswered,
		Page: &enum.WebPage{Status: status, Proto: "HTTP/1.1", Headers: hs}}
}

func redirect(port int, secure bool, status int, r enum.RedirectFact, hs []enum.HeaderFact) enum.EndpointResult {
	r.Status = status
	return enum.EndpointResult{Port: port, Secure: secure, State: enum.WebAnswered,
		Page: &enum.WebPage{Status: status, Proto: "HTTP/1.1", Headers: hs, Redirect: &r}}
}

func webRun(hosts ...enum.HostWeb) enum.Run {
	return enum.Run{Web: enum.Step[enum.WebResult]{Result: enum.WebResult{Hosts: hosts}}}
}

func oneHost(eps ...enum.EndpointResult) enum.Run {
	return webRun(enum.HostWeb{Name: "a.example.com", Endpoints: eps})
}

func examine(t testing.TB, run enum.Run) Outcome {
	t.Helper()
	out, err := newHeaderCheck(t).Examine(run)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func titles(out Outcome) string {
	var ts []string
	for _, n := range out.Notes {
		ts = append(ts, n.Title)
	}
	slices.Sort(ts)
	return strings.Join(ts, " | ")
}

func TestTheCheckDeclaresActiveSafeAndReadsOnlyTheWebStep(t *testing.T) {
	d := newHeaderCheck(t).Declare()
	if d.Name != "security-headers" || d.Tier != authz.TierActiveSafe ||
		!reflect.DeepEqual(d.Needs, []enum.StepName{enum.StepWeb}) {
		t.Fatalf("declaration %+v", d)
	}
	// The registry takes it as it is.
	newRegistry(t, &fakeDecider{}, newHeaderCheck(t))
}

func TestTheCheckIsBuiltFromSettingsAndRefusesMissingLimits(t *testing.T) {
	s := settings.Default()
	if got, want := HeaderConfigFrom(s.Checks, s.Posture), (HeaderConfig{HSTSMinAgeSeconds: 15552000, MaxEvidence: 8, MaxFactChars: 512}); got != want {
		t.Fatalf("config %+v, want %+v", got, want)
	}
	s.Checks.HSTSMinAgeSeconds, s.Posture.MaxEvidence, s.Posture.MaxFactChars = 99, 3, 40
	if got := HeaderConfigFrom(s.Checks, s.Posture); got != (HeaderConfig{HSTSMinAgeSeconds: 99, MaxEvidence: 3, MaxFactChars: 40}) {
		t.Fatalf("config %+v", got)
	}
	if _, err := NewSecurityHeaders(HeaderConfig{}); err == nil {
		t.Error("the zero config was accepted")
	}
	for _, set := range []func(*HeaderConfig){
		func(c *HeaderConfig) { c.HSTSMinAgeSeconds = 0 },
		func(c *HeaderConfig) { c.MaxEvidence = 0 },
		func(c *HeaderConfig) { c.MaxFactChars = 15 },
		func(c *HeaderConfig) { c.HSTSMinAgeSeconds = -1 },
	} {
		c := testHeaderConfig()
		set(&c)
		if _, err := NewSecurityHeaders(c); err == nil {
			t.Errorf("config %+v was accepted", c)
		}
	}
}

func TestAWellSetUpHTTPSPageHasNothingToReportAndIsCountedAsExamined(t *testing.T) {
	out := examine(t, oneHost(page(443, true, 200, goodHeaders())))
	if len(out.Notes) != 0 || out.Examined != 1 || out.Unreached != 0 {
		t.Fatalf("%+v", out)
	}
}

func TestEachHeaderIsReportedWhenMissingOrWeak(t *testing.T) {
	good := goodHeaders()
	for name, c := range map[string]struct {
		hs   []enum.HeaderFact
		want string
	}{
		"hsts missing":          {without(good, hdrHSTS), hdrHSTS + " is missing"},
		"hsts short":            {with(good, hdrHSTS, "max-age=86400"), hdrHSTS + " max-age is short"},
		"hsts just below":       {with(good, hdrHSTS, "max-age=15551999"), hdrHSTS + " max-age is short"},
		"hsts at the minimum":   {with(good, hdrHSTS, "max-age=15552000"), ""},
		"hsts off":              {with(good, hdrHSTS, "max-age=0"), hdrHSTS + " switches the protection off"},
		"hsts no max-age":       {with(good, hdrHSTS, "includeSubDomains"), hdrHSTS + " is not valid"},
		"hsts repeated":         {with(good, hdrHSTS, "max-age=31536000; max-age=5"), hdrHSTS + " is not valid"},
		"hsts text":             {with(good, hdrHSTS, "max-age=a year"), hdrHSTS + " is not valid"},
		"hsts quoted":           {with(good, hdrHSTS, `max-age="31536000"`), ""},
		"hsts huge":             {with(good, hdrHSTS, "max-age=99999999999999999999999"), ""},
		"csp missing":           {without(good, hdrCSP), hdrCSP + " is missing | " + hdrCSP + " is missing"},
		"csp report only":       {append(without(good, hdrCSP), hf(hdrCSPRO, "default-src 'self'; frame-ancestors 'none'")), hdrCSP + " is only in report-only mode | " + hdrFrame + " is missing"},
		"csp unsafe inline":     {with(good, hdrCSP, "script-src 'self' 'unsafe-inline'; frame-ancestors 'none'"), hdrCSP + " has weak script rules"},
		"csp inline with nonce": {with(good, hdrCSP, "script-src 'nonce-abc' 'unsafe-inline'; frame-ancestors 'none'"), ""},
		"csp no script rule":    {with(good, hdrCSP, "frame-ancestors 'none'"), hdrCSP + " has weak script rules"},
		"nosniff missing":       {without(good, hdrNoSniff), hdrNoSniff + " is missing"},
		"nosniff wrong":         {with(good, hdrNoSniff, "sniff"), hdrNoSniff + " is not nosniff"},
		"nosniff other case":    {with(good, hdrNoSniff, "NoSniff"), ""},
		"referrer missing":      {without(good, hdrReferrer), hdrReferrer + " is missing"},
		"referrer weak":         {with(good, hdrReferrer, "unsafe-url"), hdrReferrer + " is weak"},
		"referrer last wins":    {with(good, hdrReferrer, "unsafe-url, same-origin"), ""},
		"referrer weak last":    {with(good, hdrReferrer, "same-origin, unsafe-url"), hdrReferrer + " is weak"},
		"referrer unknown":      {with(good, hdrReferrer, "sometimes"), hdrReferrer + " is not valid"},
		"referrer none":         {with(good, hdrReferrer, "no-referrer"), ""},
		"referrer other":        {with(good, hdrReferrer, "origin-when-cross-origin"), ""},
		"referrer old default":  {with(good, hdrReferrer, "no-referrer-when-downgrade"), hdrReferrer + " is weak"},
		"permissions missing":   {without(good, hdrPerms), hdrPerms + " is missing"},
	} {
		want := c.want
		if name == "csp missing" {
			// Without a policy there is no frame-ancestors either, and no X-Frame-Options was sent.
			want = hdrCSP + " is missing | " + hdrFrame + " is missing"
		}
		out := examine(t, oneHost(page(443, true, 200, c.hs)))
		if got := titles(out); got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}

func TestFramingIsJudgedByXFrameOptionsOrByFrameAncestors(t *testing.T) {
	noFrame := with(goodHeaders(), hdrCSP, "default-src 'self'")
	for name, c := range map[string]struct {
		hs   []enum.HeaderFact
		want string
	}{
		"neither":                         {noFrame, hdrFrame + " is missing"},
		"deny":                            {with(noFrame, hdrFrame, "DENY"), ""},
		"sameorigin any case":             {with(noFrame, hdrFrame, "sameorigin"), ""},
		"obsolete allow-from":             {with(noFrame, hdrFrame, "ALLOW-FROM https://example.com"), hdrFrame + " has a value browsers do not honour"},
		"nonsense":                        {with(noFrame, hdrFrame, "yes"), hdrFrame + " has a value browsers do not honour"},
		"csp says who":                    {goodHeaders(), ""},
		"frame-ancestors repeated header": {append(without(noFrame, hdrCSP), hf(hdrCSP, "default-src 'self'; frame-ancestors 'self'")), ""},
	} {
		if got := titles(examine(t, oneHost(page(443, true, 200, c.hs)))); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

func TestStrictTransportSecurityIsOnlyJudgedOverTLSAndOnARedirectToo(t *testing.T) {
	// A browser ignores the header when it comes over plain HTTP, so it is not asked for there.
	plain := examine(t, oneHost(page(80, false, 200, without(goodHeaders(), hdrHSTS))))
	if strings.Contains(titles(plain), hdrHSTS) {
		t.Errorf("a plain HTTP page was judged on HSTS: %s", titles(plain))
	}
	// A redirect over TLS is where the header matters most, and it is judged there.
	r := enum.RedirectFact{Readable: true, Scheme: "https", Host: "www.example.com", Port: 443, Path: "/"}
	out := examine(t, oneHost(redirect(443, true, 301, r, nil)))
	if got := titles(out); got != hdrHSTS+" is missing" {
		t.Errorf("a redirect over TLS: %q", got)
	}
	// The other headers protect a page, and a redirect has none.
	out = examine(t, oneHost(redirect(443, true, 301, r, with(nil, hdrHSTS, "max-age=31536000"))))
	if len(out.Notes) != 0 || out.Examined != 1 {
		t.Errorf("a good redirect: %+v", out)
	}
}

func TestRedirectsAreJudgedByWhereTheyLead(t *testing.T) {
	https := enum.RedirectFact{Readable: true, Scheme: "https", Host: "a.example.com", Port: 443, Path: "/"}
	http := enum.RedirectFact{Readable: true, Scheme: "http", Host: "a.example.com", Port: 80, Path: "/start"}
	other := enum.RedirectFact{Readable: true, Scheme: "ftp", Host: "a.example.com", Path: "/"}
	unreadable := enum.RedirectFact{Readable: false}
	hsts := with(nil, hdrHSTS, "max-age=31536000")
	for name, c := range map[string]struct {
		ep   enum.EndpointResult
		want string
	}{
		"plain to https":              {redirect(80, false, 301, https, nil), ""},
		"plain to plain":              {redirect(80, false, 302, http, nil), "Plain HTTP is not redirected to HTTPS"},
		"plain to another scheme":     {redirect(80, false, 307, other, nil), "Plain HTTP is not redirected to HTTPS"},
		"plain to an unreadable one":  {redirect(80, false, 308, unreadable, nil), "Plain HTTP is not redirected to HTTPS"},
		"tls to https":                {redirect(443, true, 301, https, hsts), ""},
		"tls to plain":                {redirect(443, true, 301, http, hsts), "HTTPS redirects to plain HTTP"},
		"tls to another scheme":       {redirect(443, true, 301, other, hsts), ""},
		"tls to unreadable":           {redirect(443, true, 301, unreadable, hsts), ""},
		"plain page without redirect": {page(80, false, 200, goodHeaders()), "Plain HTTP is not redirected to HTTPS"},
	} {
		got := titles(examine(t, oneHost(c.ep)))
		// A plain page also lacks HSTS only on TLS, so the titles above are the whole answer
		// for redirects, and for the plain page the other headers are fine.
		if got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
	// The place a redirect leads is in the evidence, with no query or credentials (the run keeps none).
	out := examine(t, oneHost(redirect(443, true, 301, http, hsts)))
	if len(out.Notes) != 1 || out.Notes[0].Evidence[0].Label != "Redirect to" || out.Notes[0].Evidence[0].Value != "http://a.example.com:80/start" {
		t.Errorf("evidence %+v", out.Notes)
	}
}

func TestVersionDisclosureIsAnObservationForTheHeadersThatCarryOne(t *testing.T) {
	for name, c := range map[string]struct {
		hs   []enum.HeaderFact
		want string
	}{
		"server with version":   {with(goodHeaders(), "Server", "Apache/2.4.1"), "Server shows a software version"},
		"server slash major":    {with(goodHeaders(), "Server", "nginx/1"), "Server shows a software version"},
		"server without":        {with(goodHeaders(), "Server", "nginx"), ""},
		"server with year":      {with(goodHeaders(), "Server", "Example 2024"), ""},
		"powered by":            {with(goodHeaders(), "X-Powered-By", "PHP/5.6"), "X-Powered-By shows a software version"},
		"powered by no version": {with(goodHeaders(), "X-Powered-By", "Express"), ""},
		"aspnet":                {with(goodHeaders(), "X-AspNet-Version", "4"), "X-AspNet-Version shows a software version"},
		"aspnetmvc":             {with(goodHeaders(), "X-AspNetMvc-Version", "5"), "X-AspNetMvc-Version shows a software version"},
		"generator":             {with(goodHeaders(), "X-Generator", "Example CMS 3.2"), "X-Generator shows a software version"},
		"empty":                 {with(goodHeaders(), "Server", ""), ""},
		"empty aspnet":          {with(goodHeaders(), "X-AspNet-Version", ""), ""},
	} {
		if got := titles(examine(t, oneHost(page(443, true, 200, c.hs)))); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
	// A server that says it on a redirect is reported too.
	r := enum.RedirectFact{Readable: true, Scheme: "https", Host: "a.example.com", Port: 443, Path: "/"}
	got := titles(examine(t, oneHost(redirect(80, false, 301, r, []enum.HeaderFact{hf("Server", "Apache/2.4.1")}))))
	if got != "Server shows a software version" {
		t.Errorf("redirect: %q", got)
	}
}

func TestAHeaderSentMoreThanOnceIsReportedAndOnlyItsFirstValueIsJudged(t *testing.T) {
	twice := func(name, value string) enum.HeaderFact { return enum.HeaderFact{Name: name, Value: value, Count: 2} }
	hs := append(without(goodHeaders(), hdrHSTS), twice(hdrHSTS, "max-age=31536000, max-age=1"))
	out := examine(t, oneHost(page(443, true, 200, hs)))
	if got := titles(out); got != hdrHSTS+" is sent more than once" {
		t.Fatalf("got %q", got)
	}
	if ev := out.Notes[0].Evidence; len(ev) < 2 || ev[1] != (Fact{Step: enum.StepWeb, Label: "Times sent", Value: "2"}) {
		t.Errorf("evidence %+v", ev)
	}
	// The first value is the one judged: a short first value is reported as well.
	hs = append(without(goodHeaders(), hdrHSTS), twice(hdrHSTS, "max-age=5, max-age=31536000"))
	if got := titles(examine(t, oneHost(page(443, true, 200, hs)))); got != hdrHSTS+" is sent more than once | "+hdrHSTS+" max-age is short" {
		t.Errorf("got %q", got)
	}
	hs = append(without(goodHeaders(), hdrNoSniff), twice(hdrNoSniff, "nosniff, nosniff"))
	if got := titles(examine(t, oneHost(page(443, true, 200, hs)))); got != hdrNoSniff+" is sent more than once" {
		t.Errorf("got %q", got)
	}
}

func TestAHeaderTooLongToJudgeIsSaidSoAndNotCalledMissingOrWeak(t *testing.T) {
	cut := func(name, value string) enum.HeaderFact {
		return enum.HeaderFact{Name: name, Value: value, Count: 1, Cut: true}
	}
	hs := append(without(goodHeaders(), hdrCSP), cut(hdrCSP, "default-src 'self'; script-src 'unsafe-inl"))
	if got := titles(examine(t, oneHost(page(443, true, 200, hs)))); got != hdrCSP+" was too long to judge" {
		t.Errorf("csp: %q", got)
	}
	hs = append(without(goodHeaders(), hdrHSTS), cut(hdrHSTS, "max-age=1"))
	if got := titles(examine(t, oneHost(page(443, true, 200, hs)))); got != hdrHSTS+" was too long to judge" {
		t.Errorf("hsts: %q", got)
	}
	hs = append(without(goodHeaders(), hdrReferrer), cut(hdrReferrer, "unsafe-url"))
	if got := titles(examine(t, oneHost(page(443, true, 200, hs)))); got != hdrReferrer+" was too long to judge" {
		t.Errorf("referrer: %q", got)
	}
	// A cut value of the simple headers is not called wrong either.
	hs = append(without(goodHeaders(), hdrNoSniff), cut(hdrNoSniff, "nosn"))
	if got := titles(examine(t, oneHost(page(443, true, 200, hs)))); got != "" {
		t.Errorf("nosniff: %q", got)
	}
	// A policy too long to read may hold frame-ancestors, so framing is not called missing.
	hs = append(without(goodHeaders(), hdrCSP), cut(hdrCSP, "default-src 'self'"))
	if got := titles(examine(t, oneHost(page(443, true, 200, hs)))); strings.Contains(got, hdrFrame) {
		t.Errorf("framing: %q", got)
	}
}

func TestEndpointsThatDidNotAnswerAreCountedAsUnreachedAndNeverReported(t *testing.T) {
	states := []enum.WebState{enum.WebNoAnswer, enum.WebRefused, enum.WebFailed, enum.WebNotChecked}
	var eps []enum.EndpointResult
	for i, s := range states {
		eps = append(eps, enum.EndpointResult{Port: 1000 + i, State: s, Why: "x"})
	}
	run := webRun(
		enum.HostWeb{Name: "a.example.com", Endpoints: eps},
		enum.HostWeb{Name: "b.example.com", Endpoints: []enum.EndpointResult{page(443, true, 200, goodHeaders()), eps[0]}},
	)
	out := examine(t, run)
	if len(out.Notes) != 0 || out.Examined != 1 || out.Unreached != 5 {
		t.Fatalf("%+v", out)
	}
	// An answer with no page cannot be judged: it is unreached, and the check does not stop.
	broken := enum.EndpointResult{Port: 443, State: enum.WebAnswered}
	out = examine(t, oneHost(broken))
	if len(out.Notes) != 0 || out.Examined != 0 || out.Unreached != 1 {
		t.Fatalf("%+v", out)
	}
	if out := examine(t, enum.Run{}); len(out.Notes) != 0 || out.Examined != 0 || out.Unreached != 0 {
		t.Fatalf("an empty run: %+v", out)
	}
}

func TestEveryNoteIsAboutItsPortAndCitesTheWebStepFirstWithWhatWasAsked(t *testing.T) {
	out := examine(t, webRun(enum.HostWeb{Name: "a.example.com", Endpoints: []enum.EndpointResult{
		page(8443, true, 200, nil), page(8080, false, 404, nil)}}))
	if len(out.Notes) == 0 {
		t.Fatal("no notes")
	}
	for _, n := range out.Notes {
		if n.Name != "a.example.com" || (n.Port != 8443 && n.Port != 8080) || n.Detail == "" || len(n.Evidence) < 2 {
			t.Fatalf("note %+v", n)
		}
		for _, f := range n.Evidence {
			if f.Step != enum.StepWeb {
				t.Errorf("fact %+v is not from the web step", f)
			}
		}
		last := n.Evidence[len(n.Evidence)-2:]
		wantVia, wantStatus := "TLS", "200"
		if n.Port == 8080 {
			wantVia, wantStatus = "plain HTTP", "404"
		}
		if last[0] != (Fact{Step: enum.StepWeb, Label: "Status", Value: wantStatus}) || last[1] != (Fact{Step: enum.StepWeb, Label: "Asked over", Value: wantVia}) {
			t.Errorf("note %q ends with %+v", n.Title, last)
		}
	}
	// A missing header is shown as not sent, so the evidence says what was looked for.
	for _, n := range out.Notes {
		if n.Title == hdrNoSniff+" is missing" && n.Evidence[0] != (Fact{Step: enum.StepWeb, Label: hdrNoSniff, Value: "not sent"}) {
			t.Errorf("evidence %+v", n.Evidence)
		}
	}
}

func TestTheCheckKeepsInsideTheLimitsTheRegistryHoldsANoteTo(t *testing.T) {
	long := "max-age=5; " + strings.Repeat("x", 3000)
	hs := append(without(goodHeaders(), hdrHSTS, "Server"), hf(hdrHSTS, long), hf("Server", "Apache/"+strings.Repeat("9", 500)))
	run := oneHost(page(443, true, 200, hs))
	for _, lim := range []struct{ evidence, chars int }{{1, 16}, {2, 16}, {8, 16}, {8, 512}, {32, 4096}} {
		cfg := testHeaderConfig()
		cfg.MaxEvidence, cfg.MaxFactChars = lim.evidence, lim.chars
		c, err := NewSecurityHeaders(cfg)
		if err != nil {
			t.Fatal(err)
		}
		out, err := c.Examine(run)
		if err != nil || len(out.Notes) == 0 {
			t.Fatalf("%+v %v", lim, err)
		}
		sawCut := false
		for _, n := range out.Notes {
			if len(n.Evidence) == 0 || len(n.Evidence) > lim.evidence {
				t.Errorf("%+v: %q cites %d facts", lim, n.Title, len(n.Evidence))
			}
			for _, f := range n.Evidence {
				sawCut = sawCut || strings.HasSuffix(f.Value, "...")
			}
		}
		if lim.chars < 4096 && !sawCut {
			t.Errorf("%+v: no fact was cut", lim)
		}
		// And the registry takes all of it.
		lims := Limits{MaxObservations: 1000, MaxEvidence: lim.evidence, MaxFactChars: lim.chars}
		if _, _, err := accept(c.Declare(), lims, run, out); err != nil {
			t.Errorf("%+v: the registry refused the output: %v", lim, err)
		}
	}
}

func TestTheCheckDoesNotChangeTheRunItReads(t *testing.T) {
	run := webRun(enum.HostWeb{Name: "a.example.com", Endpoints: []enum.EndpointResult{
		page(443, true, 200, goodHeaders()), page(80, false, 200, with(goodHeaders(), "Server", "Apache/2.4.1"))}})
	before := run.Clone()
	out := examine(t, run)
	if !reflect.DeepEqual(before, run) {
		t.Error("the run was changed")
	}
	// What it returns shares nothing with the run: editing it leaves the run alone.
	for i := range out.Notes {
		for j := range out.Notes[i].Evidence {
			out.Notes[i].Evidence[j].Value = "changed"
		}
	}
	if !reflect.DeepEqual(before, run) {
		t.Error("editing the output changed the run")
	}
}

func TestHSTSMaxAgeIsReadTheWayABrowserReadsIt(t *testing.T) {
	const huge = int64(1<<63 - 1)
	for in, want := range map[string]struct {
		age   int64
		valid bool
	}{
		"max-age=31536000":                       {31536000, true},
		"MAX-AGE=5":                              {5, true},
		" max-age = 7 ":                          {7, true},
		`max-age="9"`:                            {9, true},
		"max-age=0":                              {0, true},
		"includeSubDomains; max-age=60; preload": {60, true},
		"max-age=60;;includeSubDomains;":         {60, true},
		"max-age=99999999999999999999999999":     {huge, true},
		"max-age=9223372036854775807":            {huge, true},
		"":                                       {0, false},
		"includeSubDomains":                      {0, false},
		"max-age":                                {0, false},
		"max-age=":                               {0, false},
		"max-age=abc":                            {0, false},
		"max-age=+5":                             {0, false},
		"max-age=-5":                             {0, false},
		"max-age=5.5":                            {0, false},
		"max-age=5; max-age=6":                   {0, false},
		"max-age=5; includeSubDomains; includeSubDomains": {0, false},
		`max-age="5`:     {0, false},
		"x=5":            {0, false},
		"x=5; max-age=7": {7, true},
		`max-age="`:      {0, false},
		`max-age=""`:     {0, false},
		"max-age=5 6":    {0, false},
	} {
		age, valid := hstsMaxAge(in)
		if age != want.age || valid != want.valid {
			t.Errorf("%q: got (%d, %v), want (%d, %v)", in, age, valid, want.age, want.valid)
		}
	}
}

func TestPolicyWeaknessesAreReadFromTheDirectiveThatGovernsScripts(t *testing.T) {
	for in, want := range map[string]string{
		"default-src 'self'":                                     "",
		"script-src 'self'":                                      "",
		"script-src 'self' https://cdn.example.com":              "",
		"default-src 'unsafe-inline'":                            "'unsafe-inline' lets any inline script run",
		"default-src 'self'; script-src 'unsafe-inline'":         "'unsafe-inline' lets any inline script run",
		"default-src 'unsafe-inline'; script-src 'self'":         "",
		"script-src 'UNSAFE-EVAL' 'self'":                        "'unsafe-eval' lets text be run as script",
		"script-src 'unsafe-inline' 'strict-dynamic'":            "",
		"script-src 'unsafe-inline' 'sha256-abc='":               "",
		"script-src 'unsafe-inline' 'sha384-abc='":               "",
		"script-src 'unsafe-inline' 'sha512-abc='":               "",
		"script-src 'unsafe-inline' 'nonce-abc'":                 "",
		"script-src 'unsafe-inline' 'unsafe-eval' * http: data:": "'unsafe-inline' lets any inline script run; 'unsafe-eval' lets text be run as script; * lets scripts come from any host; http: lets scripts come over plain HTTP; data: lets a script be written into the address",
		"script-src *":                    "* lets scripts come from any host",
		"script-src https:":               "",
		"img-src *; script-src 'self'":    "",
		"img-src *":                       "it limits neither script-src nor default-src, so scripts may come from anywhere",
		"":                                "it limits neither script-src nor default-src, so scripts may come from anywhere",
		";;;":                             "it limits neither script-src nor default-src, so scripts may come from anywhere",
		"script-src 'self'; script-src *": "",
		"SCRIPT-SRC 'unsafe-eval'":        "'unsafe-eval' lets text be run as script",
	} {
		if got := strings.Join(cspWeaknesses(in), "; "); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
	if !cspHasDirective("default-src 'self'; Frame-Ancestors 'none'", "frame-ancestors") || cspHasDirective("default-src 'self'", "frame-ancestors") ||
		cspHasDirective("img-src frame-ancestors", "frame-ancestors") {
		t.Error("frame-ancestors was not read as a directive")
	}
}

func TestAVersionIsADigitAroundADotOrAfterASlash(t *testing.T) {
	for in, want := range map[string]bool{
		"Apache/2.4.1": true, "nginx/1": true, "PHP 5.6": true, "1.2": true, "x/9": true,
		"nginx": false, "": false, "Example 2024": false, "a.b": false, "1.": false, ".1": false, "/": false, "/a": false, "1/": false,
	} {
		if got := hasVersion(in); got != want {
			t.Errorf("%q: got %v, want %v", in, got, want)
		}
	}
}

func TestTheCheckRunsInTheRegistryOverARunAndReportsWhatItFoundWithTheCounts(t *testing.T) {
	d := &fakeDecider{}
	r := newRegistry(t, d, newHeaderCheck(t))
	rep, err := r.Run(t.Context(), sampleRun(t))
	if err != nil || states(rep) != "security-headers=ran" {
		t.Fatalf("%v %s", err, states(rep))
	}
	res := rep.Results[0]
	// a:443 answered, a:80 answered, b:80 answered; b:443 failed.
	if res.Examined != 3 || res.Unreached != 1 || res.Cut != 0 {
		t.Errorf("counts %+v", res)
	}
	var got []string
	for _, o := range res.Observations {
		if o.Check != "security-headers" || o.Tier != authz.TierActiveSafe {
			t.Errorf("observation %+v", o)
		}
		got = append(got, o.Name+":"+strconv.Itoa(o.Port)+" "+o.Title)
	}
	want := []string{
		"a.example.com:443 " + hdrCSP + " is missing",
		"a.example.com:443 " + hdrPerms + " is missing",
		"a.example.com:443 " + hdrReferrer + " is missing",
		"a.example.com:443 Server shows a software version",
		"a.example.com:443 " + hdrNoSniff + " is missing",
		"a.example.com:443 " + hdrFrame + " is missing",
		"b.example.com:80 " + hdrCSP + " is missing",
		"b.example.com:80 " + hdrPerms + " is missing",
		"b.example.com:80 Plain HTTP is not redirected to HTTPS",
		"b.example.com:80 " + hdrReferrer + " is missing",
		"b.example.com:80 Server shows a software version",
		"b.example.com:80 " + hdrNoSniff + " is missing",
		"b.example.com:80 " + hdrFrame + " is missing",
		"b.example.com:80 X-Powered-By shows a software version",
	}
	if !slices.Equal(got, want) {
		t.Errorf("observations:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if reqs := d.requests(); len(reqs) != 1 || reqs[0].Check != SecurityHeadersName || reqs[0].Tier != authz.TierActiveSafe {
		t.Errorf("decisions %+v", reqs)
	}
}

func TestTheCheckLeavesOneRecordInTheRealLogAndIsSkippedWhenTheRunHasNoWebStep(t *testing.T) {
	w := newWorld(t, authz.TierActiveSafe)
	r := w.registry(t, newHeaderCheck(t))
	rep, err := r.Run(t.Context(), sampleRun(t))
	if err != nil || states(rep) != "security-headers=ran" {
		t.Fatalf("%v %s", err, states(rep))
	}
	recs := w.records(t)
	if len(recs) != 1 || recs[0].Target != "security-headers" || recs[0].Detail != "reads web of a run of 4 names" || recs[0].Tier != "active-safe" {
		t.Fatalf("records %+v", recs)
	}
	run := sampleRun(t)
	run.Web = enum.Step[enum.WebResult]{StepInfo: enum.StepInfo{Name: enum.StepWeb, State: enum.StepOff}}
	run.Records -= 4
	rep, err = r.Run(t.Context(), run)
	if err != nil || states(rep) != "security-headers=skipped" || len(w.records(t)) != 1 {
		t.Fatalf("%v %s %d", err, states(rep), len(w.records(t)))
	}
}

func TestTheCheckIsRefusedByAWarrantBelowActiveSafe(t *testing.T) {
	w := newWorld(t, authz.TierPassive)
	rep, err := w.registry(t, newHeaderCheck(t)).Run(t.Context(), sampleRun(t))
	if err != nil || states(rep) != "security-headers=refused" {
		t.Fatalf("%v %s", err, states(rep))
	}
}

func TestSettingsChangeWhatCountsAsShort(t *testing.T) {
	hs := with(goodHeaders(), hdrHSTS, "max-age=100000")
	run := oneHost(page(443, true, 200, hs))
	cfg := testHeaderConfig()
	cfg.HSTSMinAgeSeconds = 100000
	c, _ := NewSecurityHeaders(cfg)
	if out, _ := c.Examine(run); len(out.Notes) != 0 {
		t.Errorf("at the minimum: %s", titles(out))
	}
	cfg.HSTSMinAgeSeconds = 100001
	c, _ = NewSecurityHeaders(cfg)
	out, _ := c.Examine(run)
	if got := titles(out); got != hdrHSTS+" max-age is short" || !strings.Contains(out.Notes[0].Detail, "100001") {
		t.Errorf("above the minimum: %q %q", got, out.Notes[0].Detail)
	}
}

func TestTheSameNoteIsNeverReturnedTwiceForOnePort(t *testing.T) {
	// A record never lists a port twice, but the registry refuses a repeated name,
	// port and title as a whole, so the check must not be the one to cause it.
	out := examine(t, oneHost(page(443, true, 200, nil), page(443, true, 200, nil)))
	seen := map[string]bool{}
	for _, n := range out.Notes {
		if seen[n.Title] {
			t.Errorf("%q twice", n.Title)
		}
		seen[n.Title] = true
	}
	if len(out.Notes) == 0 || out.Examined != 2 {
		t.Errorf("%+v", out)
	}
}

func TestACutValueOfTheFramingHeaderIsNotCalledWrongAndTheWordsSayHowToJudgeIt(t *testing.T) {
	hs := append(without(with(goodHeaders(), hdrCSP, "default-src 'self'"), hdrFrame), enum.HeaderFact{Name: hdrFrame, Value: "DEN", Count: 1, Cut: true})
	if got := titles(examine(t, oneHost(page(443, true, 200, hs)))); got != "" {
		t.Errorf("got %q", got)
	}
	cut := enum.HeaderFact{Name: hdrCSP, Value: "default-src", Count: 1, Cut: true}
	out := examine(t, oneHost(page(443, true, 200, append(without(goodHeaders(), hdrCSP), cut))))
	if len(out.Notes) != 1 || !strings.HasPrefix(out.Notes[0].Detail, "The header is longer than the run keeps") || !strings.Contains(out.Notes[0].Detail, "enum.max_header_chars") {
		t.Errorf("%+v", out.Notes)
	}
}

func TestEverySecurityHeaderSentTwiceIsReported(t *testing.T) {
	for _, name := range []string{hdrHSTS, hdrCSP, hdrNoSniff, hdrFrame, hdrReferrer, hdrPerms} {
		hs := append(without(goodHeaders(), name), enum.HeaderFact{Name: name, Value: "a, b", Count: 2})
		if got := titles(examine(t, oneHost(page(443, true, 200, hs)))); !strings.Contains(got, name+" is sent more than once") {
			t.Errorf("%s: %q", name, got)
		}
	}
	// Sent once, none is.
	if got := titles(examine(t, oneHost(page(443, true, 200, goodHeaders())))); got != "" {
		t.Errorf("%q", got)
	}
}
