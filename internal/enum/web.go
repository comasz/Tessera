package enum

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/comasz/tessera/internal/discovery"
	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

// WebProber is everything a web run may ask of the network: ask one web server
// for its front page. *transport.Prober is the real one. The call cannot choose a
// path, a method or a header, it never follows a redirect and never reads a body,
// and the run cannot look a name up on its own or choose a tier, because the
// prober was bound to a warrant, a run and a tier before the run saw it.
type WebProber interface {
	// Page makes one GET of / at host on port, over TLS when secure is set, and
	// reports the status, the header block and where a redirect points.
	Page(ctx context.Context, host string, port int, secure bool) (*transport.Page, error)
}

var _ WebProber = (*transport.Prober)(nil)

// WebState says what a web run found out about one port of one name.
type WebState string

const (
	// WebAnswered means the server gave an HTTP answer. What it said is in the Page.
	WebAnswered WebState = "answered"
	// WebNoAnswer means nothing accepted a connection on the port.
	WebNoAnswer WebState = "no-answer"
	// WebRefused means the transport would not ask and nothing was sent: the
	// warrant does not cover the name, has ended, or the name points at an address
	// the warrant does not permit. It says nothing about the port.
	WebRefused WebState = "refused"
	// WebFailed means no answer could be had, for a reason Why gives: the server
	// was reached but did not speak HTTP (or TLS, or with a certificate that
	// verifies), it was too slow, the rate limit held the request back, or the
	// name no longer has an address. It says nothing about what is behind the port.
	WebFailed WebState = "failed"
	// WebNotChecked means the port was never reached, because the run, or the
	// check of the name, ended first. Why says which.
	WebNotChecked WebState = "not-checked"
)

// webHeaders is the one list of response headers a web run keeps, in the order a
// result gives them. It is fixed here and not taken from the settings or a
// caller, so what a run keeps from a server cannot grow by accident: a header
// that is not on it is read by nothing and stored nowhere.
//
// It holds what a server says about itself (software and versions, which a
// vulnerability match needs), the headers a browser is told to enforce (which a
// header check needs) and the type of the answer. It leaves out Set-Cookie,
// whose value is usually a session token, and everything that can carry a
// per-visitor or per-file value (ETag, Date, Last-Modified, Content-Length).
var webHeaders = []string{
	"Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator", "Via",
	"Content-Type", "WWW-Authenticate",
	"Strict-Transport-Security", "Content-Security-Policy", "Content-Security-Policy-Report-Only",
	"X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Permissions-Policy",
	"Cross-Origin-Opener-Policy", "Cross-Origin-Embedder-Policy", "Cross-Origin-Resource-Policy",
}

// webHeaderSet is webHeaders by lower-case name, for matching a server's header
// names without regard to case.
var webHeaderSet = func() map[string]bool {
	set := make(map[string]bool, len(webHeaders))
	for _, n := range webHeaders {
		set[strings.ToLower(n)] = true
	}
	return set
}()

// WebHeaderNames lists the response headers a web run keeps, in order. Any other
// header the server sends is dropped.
func WebHeaderNames() []string { return slices.Clone(webHeaders) }

// HeaderFact is what one of the kept headers said. Everything in it that the
// server chose is cleaned, bounded text.
type HeaderFact struct {
	// Name is the header's name as the list of kept headers spells it.
	Name string `json:"name"`
	// Value is the text of the header's values, each cleaned (printable ASCII on
	// one line, a run of any other byte one dot) and joined with ", " in the order
	// the server sent them, at most enum.max_header_chars of it.
	Value string `json:"value"`
	// Count is how many times the server sent the header. A header sent twice is
	// often a finding on its own, so it is not hidden by the join.
	Count int `json:"count"`
	// Cut reports that the server said more than Value shows.
	Cut bool `json:"cut"`
}

// RedirectFact says where a server pointed with a redirect. It is a fact about
// the server: nothing was requested, looked up or added to a scope because of it.
type RedirectFact struct {
	// Status is the redirect status the server answered with.
	Status int `json:"status"`
	// Readable reports that the Location was an address that could be read. When
	// it is not, the fields below are empty.
	Readable bool `json:"readable"`
	// Scheme, Host, Port and Path say where it points, cleaned and bounded. The
	// query, the fragment and any credentials are never kept. Port is zero for a
	// scheme that is not http or https.
	Scheme string `json:"scheme"`
	Host   string `json:"host"`
	Port   int    `json:"port"`
	Path   string `json:"path"`
	// PathCut reports that the path is longer than what is kept.
	PathCut bool `json:"path_cut"`
	// SameName reports that the host is the name that was asked about, so a
	// redirect that only changes the scheme, the port or the path can be told from
	// one that leaves the name.
	SameName bool `json:"same_name"`
}

// WebPage is what a server said to a request for its front page: a fact about
// one port of one name at one time. The body was never read.
type WebPage struct {
	// Status is the status code of the answer, from 100 to 999.
	Status int `json:"status"`
	// Proto is the protocol of the answer, such as "HTTP/1.1", as cleaned text.
	Proto string `json:"proto"`
	// Headers are the kept headers the server sent, in the order of WebHeaderNames.
	Headers []HeaderFact `json:"headers"`
	// Redirect is set when the answer is a redirect (301, 302, 303, 307 or 308).
	Redirect *RedirectFact `json:"redirect"`
}

// Header returns the fact for the named header (compared without regard to case)
// and whether the server sent it.
func (p *WebPage) Header(name string) (HeaderFact, bool) {
	for _, h := range p.Headers {
		if strings.EqualFold(h.Name, name) {
			return h, true
		}
	}
	return HeaderFact{}, false
}

// Server is what the server said about itself in its Server header, as cleaned
// text, or "" when it sent none.
func (p *WebPage) Server() string {
	h, _ := p.Header("Server")
	return h.Value
}

// EndpointResult is what a web run found out about one port of one name.
type EndpointResult struct {
	Port int `json:"port"`
	// Secure says the page was asked for over TLS, so the port is a TLS port in
	// the settings' words, whatever is really behind it.
	Secure bool     `json:"secure"`
	State  WebState `json:"state"`
	// Why explains every state except a plain answer, in words written here.
	Why string `json:"why"`
	// Page is set for an answered port and only then.
	Page *WebPage `json:"page"`
}

// HostWeb is what a web run found out about one name.
type HostWeb struct {
	// Name, Origin and Sources are as they are in the Host the name came from.
	Name    string             `json:"name"`
	Origin  Origin             `json:"origin"`
	Sources []discovery.Source `json:"sources"`
	// Endpoints has one entry for each port the run was set to ask, in that order.
	// One the run did not reach is in it as WebNotChecked.
	Endpoints []EndpointResult `json:"endpoints"`
	// CheckedAt is when the check of this name ended, in UTC. It is zero for a name
	// none of whose ports was reached.
	CheckedAt time.Time `json:"checked_at"`
}

// WebResult is what a web run found.
type WebResult struct {
	// Hosts is one entry per live name taken, in the order of the liveness result.
	Hosts []HostWeb `json:"hosts"`
	// Cut counts the live names left out because a run may look at no more than
	// enum.max_hosts of them. Nothing was asked about them.
	Cut int `json:"cut"`
	// NotLive counts the hosts of the liveness result that were not live. They are
	// not asked about.
	NotLive int `json:"not_live"`
	// Invalid counts the live names that are not a plain host name or address.
	Invalid int `json:"invalid"`
	// Requests counts the pages the run asked the transport for. It counts what was
	// asked for, not what was recorded: a request turned away before a decision (a
	// form of name or a port the transport never accepts, or the rate limit) writes
	// no audit record, and a refusal after a decision writes a second one.
	Requests int `json:"requests"`
}

// Count says how many endpoints, over all names, are in the given state.
func (r WebResult) Count(s WebState) int {
	n := 0
	for _, h := range r.Hosts {
		for _, e := range h.Endpoints {
			if e.State == s {
				n++
			}
		}
	}
	return n
}

// WebEndpoint is one port a front page is asked for, and the scheme it is asked
// for with.
type WebEndpoint struct {
	Port   int
	Secure bool
}

// WebConfig bounds a web run. Every field comes from the settings (see
// WebConfigFrom): the zero value is refused, so a run cannot start without limits.
type WebConfig struct {
	// Endpoints are asked for, in this order, on each name.
	Endpoints []WebEndpoint
	// MaxHosts is the most names one run looks at.
	MaxHosts int
	// Concurrency is the most names checked at the same time. The endpoints of one
	// name are asked for one after another.
	Concurrency int
	// MaxHeaderChars bounds the text kept from one header, and from the path of a
	// redirect.
	MaxHeaderChars int
	// Now stamps each name with the time its check ended. Nil means time.Now. It
	// is not what a warrant's window is judged by: the transport has its own clock.
	Now func() time.Time
}

// WebConfigFrom takes the limits of a run from the settings: the TLS ports in the
// order written, then the plain HTTP ports in the order written.
func WebConfigFrom(s settings.EnumSettings) WebConfig {
	var eps []WebEndpoint
	for _, p := range s.HTTPSPorts {
		eps = append(eps, WebEndpoint{Port: p, Secure: true})
	}
	for _, p := range s.HTTPPorts {
		eps = append(eps, WebEndpoint{Port: p})
	}
	return WebConfig{Endpoints: eps, MaxHosts: s.MaxHosts, Concurrency: s.Concurrency, MaxHeaderChars: s.MaxHeaderChars}
}

func (c WebConfig) validate() error {
	switch {
	case c.MaxHosts < 1:
		return errors.New("enum: the run needs a limit on how many names it looks at (enum.max_hosts)")
	case c.Concurrency < 1:
		return errors.New("enum: the run needs a limit on how many names it checks at once (enum.concurrency)")
	case c.MaxHeaderChars < 1:
		return errors.New("enum: the run needs a limit on how much header text it keeps (enum.max_header_chars)")
	case len(c.Endpoints) < 1:
		return errors.New("enum: no web port is listed (enum.https_ports and enum.http_ports), which turns the web run off")
	case len(c.Endpoints) > settings.MaxWebPorts:
		return fmt.Errorf("enum: a run asks for a page on at most %d ports of a name (enum.https_ports and enum.http_ports), not %d", settings.MaxWebPorts, len(c.Endpoints))
	}
	ports := make([]int, len(c.Endpoints))
	for i, e := range c.Endpoints {
		ports[i] = e.Port
	}
	if p, bad := unusablePort(ports); bad {
		return fmt.Errorf("enum: %d is not a usable web port: ports are 1-65535 and listed once, in one scheme", p)
	}
	return nil
}

// ReadWeb asks the names a liveness check found answering what their web servers
// say about themselves. For each live name it goes through the web ports in
// order, one after another, and on each makes one GET of the front page, over TLS
// or not as the settings say for that port, and keeps the status, a fixed list of
// headers (see WebHeaderNames) and, for a redirect, where it points. The body is
// never read, a redirect is never followed, and nothing is sent but that one
// request. A port nothing accepts on is reported as that. No port outside the
// list is tried, so this reads the web servers on a name; it does not sweep it.
//
// Only names in the live state are asked about, and every name is asked about by
// name: what a liveness check reported as addresses, and the port it found open,
// are not read, and neither is a name a redirect or a certificate mentioned. A
// name in scope can point at any number of machines that are not the operator's,
// and the transport looks the name up again and connects only to an address it
// has just checked. The names are taken again from the plain text of the result,
// so one that is not a plain host name is counted and skipped.
//
// Nothing here can contact anything the warrant does not cover: the prober asks
// the authorization engine before every request and writes the record, so a name
// the warrant does not cover is refused and nothing is sent, whatever the
// liveness result says. A refusal is not a verdict on the port. One that is about
// the name (the warrant does not cover it, or it now points at an address the
// warrant does not permit), the rate limit, or a request the transport will not
// build ends the check of that name and leaves its remaining ports unchecked. Any
// other refusal (the warrant ended or was revoked, the tier or an approval does
// not fit, the audit record could not be written) applies to every name, so the
// run stops, the names not yet reached are left unchecked, and the error says why.
//
// A port is never retried. At most Config.MaxHosts names are looked at, in the
// order of the result, and at most Config.Concurrency at a time; the transport's
// rate limits apply on top. What a server said is untrusted and kept only as the
// cleaned text of the headers on the list, cut at Config.MaxHeaderChars.
//
// When the context ends, what was found is in the result together with the ports
// that were not reached, and the error is the context's.
func ReadWeb(ctx context.Context, p WebProber, live Result, cfg WebConfig) (WebResult, error) {
	if p == nil {
		return WebResult{}, errors.New("enum: a web run needs a prober")
	}
	if err := cfg.validate(); err != nil {
		return WebResult{}, err
	}
	targets, cut, invalid, notLive := selectLive(live.Hosts, cfg.MaxHosts)
	res := WebResult{Hosts: make([]HostWeb, len(targets)), Cut: cut, NotLive: notLive, Invalid: invalid}

	w := &webReader{p: p, cfg: cfg, now: cfg.Now}
	w.cfg.Endpoints = slices.Clone(cfg.Endpoints)
	if w.now == nil {
		w.now = time.Now
	}
	for i, t := range targets {
		res.Hosts[i] = w.unreached(t)
	}

	forEach(len(targets), cfg.Concurrency, w.stopped.Load, func(i int) {
		res.Hosts[i] = w.askHost(ctx, targets[i])
	})
	res.Requests = int(w.requests.Load())

	if res.Count(WebNotChecked) == 0 {
		return res, nil
	}
	// Some ports were not reached. Where the run itself ended, say so on each of
	// them, and return the cause.
	var cause error
	switch {
	case ctx.Err() != nil:
		cause = ctx.Err()
	case w.cause() != nil:
		cause = fmt.Errorf("the run stopped before every name was checked: %w", w.cause())
	}
	for i := range res.Hosts {
		for j := range res.Hosts[i].Endpoints {
			er := &res.Hosts[i].Endpoints[j]
			if er.State != WebNotChecked || er.Why != whyNotReached {
				continue
			}
			switch {
			case ctx.Err() != nil:
				er.Why = "the run was stopped before this port was reached"
			case w.cause() != nil:
				er.Why = "the run stopped before this port was reached: " + plain(w.cause().Error())
			}
		}
	}
	return res, cause
}

// webReader holds one web run's state.
type webReader struct {
	p   WebProber
	cfg WebConfig
	now func() time.Time

	requests atomic.Int64

	stopper
}

// unreached is a name with every port not checked, which is what it stays if the
// run ends before it is reached.
func (w *webReader) unreached(t Target) HostWeb {
	h := HostWeb{Name: t.Name, Origin: t.Origin, Sources: t.Sources, Endpoints: make([]EndpointResult, len(w.cfg.Endpoints))}
	for i, ep := range w.cfg.Endpoints {
		h.Endpoints[i] = EndpointResult{Port: ep.Port, Secure: ep.Secure, State: WebNotChecked, Why: whyNotReached}
	}
	return h
}

// fetchPage is the one place a front page is asked for. It is always for the name,
// never for an address, and the port and the scheme come from the settings.
func (w *webReader) fetchPage(ctx context.Context, name string, port int, secure bool) (*transport.Page, error) {
	w.requests.Add(1)
	pg, err := w.p.Page(ctx, name, port, secure)
	if err == nil && pg == nil {
		err = errors.New("the request gave no result")
	}
	return pg, err
}

// askHost asks for the pages of one name, one port after another, and stamps the
// time it ended.
func (w *webReader) askHost(ctx context.Context, t Target) HostWeb {
	h := w.unreached(t)
	reached := false
	for i, ep := range w.cfg.Endpoints {
		if ctx.Err() != nil {
			// The ports left are as unreached as those of a name never started: the
			// end of the run says so on every one of them.
			break
		}
		er, ends := w.askEndpoint(ctx, t.Name, ep)
		h.Endpoints[i] = er
		reached = reached || er.State != WebNotChecked
		if ends {
			// The ports after this one would be the same question about the same name.
			why := plain(fmt.Sprintf("the check of this name ended at port %d: %s", ep.Port, er.Why))
			if ctx.Err() != nil {
				why = whyStopped
			}
			for j := i + 1; j < len(h.Endpoints); j++ {
				h.Endpoints[j].Why = why
			}
			break
		}
	}
	if reached {
		h.CheckedAt = w.now().UTC()
	}
	return h
}

// askEndpoint asks for one page. The second result says the failure ends the
// check of the name.
func (w *webReader) askEndpoint(ctx context.Context, name string, ep WebEndpoint) (EndpointResult, bool) {
	er := EndpointResult{Port: ep.Port, Secure: ep.Secure}
	pg, err := w.fetchPage(ctx, name, ep.Port, ep.Secure)
	if err != nil {
		return w.failed(ctx, er, err)
	}
	facts, ok := w.pageFacts(name, pg)
	if !ok {
		er.State, er.Why = WebFailed, "the answer carried no usable status"
		return er, false
	}
	er.State, er.Page = WebAnswered, facts
	return er, false
}

// noteRefusal stops the run when err is a refusal that applies to every name, not
// only the one it was for.
func (w *webReader) noteRefusal(err error) {
	if errors.Is(err, transport.ErrRefused) && !aboutOneName(err) {
		w.stop(err)
	}
}

// failed turns an error that ended a request into its state and the words for it.
// The second result says the error ends the check of the whole name. A refusal
// that is not about this name alone stops the whole run.
func (w *webReader) failed(ctx context.Context, er EndpointResult, err error) (EndpointResult, bool) {
	switch {
	case ctx.Err() != nil:
		er.State, er.Why = WebNotChecked, whyStopped
		return er, true
	case errors.Is(err, transport.ErrNoSuchHost):
		er.State, er.Why = WebFailed, "the name has no address now"
		return er, true
	case errors.Is(err, transport.ErrRefused):
		er.State, er.Why = WebRefused, plain(err.Error())
		w.noteRefusal(err)
		return er, true
	case errors.Is(err, transport.ErrNoConnection):
		er.State, er.Why = WebNoAnswer, plain("nothing accepted a connection on this port (the attempt said: "+err.Error()+")")
		return er, false
	case endsName(err):
		er.State, er.Why = WebFailed, plain("the request failed: "+err.Error())
		return er, true
	default:
		// Reached, but no page came of it: not a web server, a certificate that does
		// not verify, a header block too large, a timeout. The words say what the
		// attempt said; the port is not judged by it.
		er.State, er.Why = WebFailed, plain("the server did not give a usable answer (the attempt said: "+err.Error()+")")
		return er, false
	}
}

// pageFacts is the summary of a page: the status and protocol, the kept headers
// and the redirect. Every text in it that the server could have chosen goes
// through the ASCII cleaner and every list is the fixed one.
func (w *webReader) pageFacts(name string, pg *transport.Page) (*WebPage, bool) {
	if pg.Status < 100 || pg.Status > 999 {
		return nil, false
	}
	facts := &WebPage{Status: pg.Status}
	facts.Proto, _ = bannerText([]byte(pg.Proto), maxProtoText)

	// Header names are matched without regard to case, as the protocol does. The
	// index holds only the names the list keeps, so nothing else is read.
	index := make(map[string][]string, len(webHeaders))
	for k, vs := range pg.Header {
		if lower := strings.ToLower(k); webHeaderSet[lower] {
			index[lower] = append(index[lower], vs...)
		}
	}
	for _, n := range webHeaders {
		if vs := index[strings.ToLower(n)]; len(vs) > 0 {
			text, cut := headerText(vs, w.cfg.MaxHeaderChars)
			facts.Headers = append(facts.Headers, HeaderFact{Name: n, Value: text, Count: len(vs), Cut: cut})
		}
	}
	if r := pg.Redirect; r != nil {
		facts.Redirect = redirectFact(name, r, w.cfg.MaxHeaderChars)
	}
	return facts, true
}

// Bounds on the short texts of a page. They are the longest the real thing is: a
// protocol such as HTTP/1.1 and a URL scheme. A host name is bounded by
// maxNameText, the length of a DNS name.
const (
	maxProtoText  = 16
	maxSchemeText = 32
)

// headerText joins the values of one header into cleaned text of at most limit
// characters. Each value is cleaned on its own, so one value cannot swallow the
// separator of the next.
func headerText(values []string, limit int) (text string, cut bool) {
	var b strings.Builder
	for _, v := range values {
		t, c := bannerText([]byte(v), limit)
		cut = cut || c
		if t != "" {
			if b.Len() > 0 {
				b.WriteString(", ")
			}
			b.WriteString(t)
		}
	}
	text = b.String()
	if len(text) > limit {
		text, cut = strings.TrimRight(text[:limit], " ,"), true
	}
	return text, cut
}

// redirectFact is the summary of a redirect: where it points, as cleaned text and
// a port, without a query, a fragment or credentials. name is the host that was
// asked about, to tell a redirect that stays on it from one that leaves.
func redirectFact(name string, r *transport.Redirect, limit int) *RedirectFact {
	f := &RedirectFact{Status: r.Status, Readable: r.Readable}
	if !r.Readable {
		return f
	}
	f.Scheme, _ = bannerText([]byte(r.Scheme), maxSchemeText)
	f.Host, _ = bannerText([]byte(r.Host), maxNameText)
	// The transport gives the path alone. A query or a fragment is where tokens go,
	// so none is kept even if one were handed over.
	path, _, _ := strings.Cut(r.Path, "?")
	path, _, _ = strings.Cut(path, "#")
	f.Path, f.PathCut = bannerText([]byte(path), limit)
	if r.Port > 0 && r.Port <= 65535 {
		f.Port = r.Port
	}
	f.SameName = sameHost(name, r.Host)
	return f
}

// sameHost reports whether two host names, or two spellings of one address, name
// the same host. A text that is not a plain host name is never the same as one.
func sameHost(a, b string) bool {
	ca, ok := canonical(a)
	if !ok {
		return false
	}
	cb, ok := canonical(b)
	return ok && ca == cb
}
