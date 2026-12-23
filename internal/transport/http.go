package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/comasz/tessera/internal/authz"
)

// Audit action labels for HTTP requests.
const (
	actionGet  = "http-get"
	actionHead = "http-head"
)

// allowedRequestHeaders are the only headers a request may carry besides the
// User-Agent the layer sets itself. Tessera reads what a server shows to any
// visitor: it sends no credentials, cookies or custom values.
var allowedRequestHeaders = map[string]bool{
	"Accept":          true,
	"Accept-Language": true,
}

// Request is a read-only HTTP request. Only GET and HEAD can be made, and a
// request has no body.
type Request struct {
	// Method is "GET" or "HEAD". Empty means GET.
	Method string
	// URL is an absolute http or https URL with no username or password.
	URL string
	// Header may hold Accept and Accept-Language. Any other header refuses the
	// request.
	Header http.Header
}

// Response is what came back, read in full (up to the size limit in the
// settings) and with the connection already closed. It is data from the target,
// so every part of it is untrusted input.
type Response struct {
	// URL is where the response came from, after any redirects.
	URL        *url.URL
	StatusCode int
	Proto      string
	Header     http.Header
	Body       []byte
	// Truncated reports that the body was longer than the limit and was cut.
	Truncated bool
	// TLS describes the handshake for https URLs, else nil.
	TLS *tls.ConnectionState
}

// Client makes HTTP requests for one check. Every request it sends, and every
// redirect it follows, is decided by the authorization engine first and
// recorded in the audit log, and the address it connects to is checked again
// after the name is resolved. It is safe for concurrent use.
type Client struct {
	layer *Layer
	check Check
	http  *http.Client
	// source is set for the client of a passive lookup at a third-party source,
	// and nil for every other client. It fixes the one request the client may
	// make and the host it may connect to.
	source *sourceBinding
	// web is set for the client a prober asks for a front page with, and nil for
	// every other client. It fixes the shape of the one request the client may
	// make, and the client never follows a redirect and never reads a body.
	web *webBinding
}

func newClient(l *Layer, c Check, src *sourceBinding, web *webBinding) *Client {
	cl := &Client{layer: l, check: c, source: src, web: web}
	cl.http = &http.Client{
		Transport:     &enforcer{client: cl, inner: l.newTransport(&dialer{layer: l, check: c, source: src})},
		CheckRedirect: cl.checkRedirect,
		Timeout:       l.timeouts.Request.D(),
	}
	return cl
}

// newTransport builds the transport that actually sends requests. Each choice
// here keeps the address check in front of every connection.
func (l *Layer) newTransport(d *dialer) *http.Transport {
	var protocols http.Protocols
	protocols.SetHTTP1(true)
	return &http.Transport{
		// No proxy, whatever HTTP_PROXY says. A proxy would connect to the
		// target on our behalf, out of sight of the address check.
		Proxy:       nil,
		DialContext: d.DialContext,
		// Every request dials afresh, so every request is address-checked under
		// its own warrant and no connection outlives the check it was made for.
		DisableKeepAlives:      true,
		DisableCompression:     true,
		Protocols:              &protocols,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: l.roots},
		TLSHandshakeTimeout:    l.timeouts.TLSHandshake.D(),
		MaxResponseHeaderBytes: l.http.MaxHeaderBytes,
	}
}

// Get makes a GET request.
func (c *Client) Get(ctx context.Context, rawURL string) (*Response, error) {
	return c.Do(ctx, Request{Method: http.MethodGet, URL: rawURL})
}

// Head makes a HEAD request.
func (c *Client) Head(ctx context.Context, rawURL string) (*Response, error) {
	return c.Do(ctx, Request{Method: http.MethodHead, URL: rawURL})
}

// Do makes the request and reads the response. A request the engine refuses
// returns an error wrapping ErrRefused and nothing is sent.
func (c *Client) Do(ctx context.Context, r Request) (*Response, error) {
	if c.web != nil {
		// A front page is one round trip under the whole-request budget. It does not
		// go through http.Client, whose redirect handling reads a Location before it
		// asks whether to follow it, so a server with an odd one would lose its page.
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.layer.timeouts.Request.D())
		defer cancel()
	}
	req, err := c.newRequest(ctx, r)
	if err != nil {
		return nil, err
	}
	// The enforcer is the client's transport and decides every request before
	// it is sent, including each redirect.
	var resp *http.Response
	if c.web != nil {
		resp, err = c.http.Transport.RoundTrip(req)
	} else {
		resp, err = c.http.Do(req)
	}
	if resp != nil {
		// A failed redirect check returns both a response and an error.
		defer func() { _ = resp.Body.Close() }()
	}
	if err != nil {
		return nil, c.fail(req, err)
	}
	var (
		body      []byte
		truncated bool
	)
	if c.web == nil {
		// A front page is read for what the server says about itself in the header
		// block. Its body is never read: the connection is closed behind the
		// response, and whatever the server was going to send is not pulled in.
		body, truncated, err = readCapped(resp.Body, c.layer.http.MaxBodyBytes)
		if err != nil {
			return nil, c.fail(req, err)
		}
	}
	final := *req.URL
	if resp.Request != nil && resp.Request.URL != nil {
		final = *resp.Request.URL
	}
	return &Response{
		URL:        &final,
		StatusCode: resp.StatusCode,
		Proto:      resp.Proto,
		Header:     resp.Header,
		Body:       body,
		Truncated:  truncated,
		TLS:        resp.TLS,
	}, nil
}

// newRequest turns a Request into an http.Request, refusing anything the layer
// will not send. The enforcer checks the same things again at send time.
func (c *Client) newRequest(ctx context.Context, r Request) (*http.Request, error) {
	method := strings.ToUpper(strings.TrimSpace(r.Method))
	if method == "" {
		method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, method, r.URL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	keys := make([]string, 0, len(r.Header))
	for k := range r.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		ck := http.CanonicalHeaderKey(k)
		if !allowedRequestHeaders[ck] {
			return nil, fmt.Errorf("%w: the %s header cannot be set; only Accept and Accept-Language can", ErrInvalidRequest, ck)
		}
		for _, v := range r.Header[k] {
			req.Header.Add(ck, v)
		}
	}
	if err := validateRequest(req); err != nil {
		return nil, err
	}
	return req, nil
}

// checkRedirect applies the redirect limit from the settings. Whether the
// next hop may be contacted is decided by the enforcer when it is sent.
func (c *Client) checkRedirect(_ *http.Request, via []*http.Request) error {
	if c.source != nil || c.web != nil {
		// A source is asked one fixed question at one host, and a front page is
		// asked for once. Where a server points the client next is its own choice,
		// so the redirect itself is handed back and nothing more is requested.
		return http.ErrUseLastResponse
	}
	max := c.layer.http.MaxRedirects
	if max == 0 {
		// Hand back the redirect itself; seeing it is often the point.
		return http.ErrUseLastResponse
	}
	if len(via) > max {
		return fmt.Errorf("%w: followed more than %d", ErrTooManyRedirects, max)
	}
	return nil
}

// fail turns a transport error into one an operator can read, keeping the
// cause available to errors.Is.
func (c *Client) fail(req *http.Request, err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return fmt.Errorf("%s %s: %w", req.Method, describeURL(req.URL), err)
}

// readCapped reads at most limit bytes and reports whether there was more.
func readCapped(r io.Reader, limit int64) (body []byte, truncated bool, err error) {
	body, err = io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(body)) > limit {
		return body[:limit], true, nil
	}
	return body, false, nil
}

// enforcer is the http.Client's transport. It is the only way a request
// reaches the network, and it decides each one first.
type enforcer struct {
	client *Client
	inner  http.RoundTripper
}

// RoundTrip decides, records and then sends. The request that is decided is
// the very request that is sent: it is copied once, checked, and that copy is
// handed on, so nothing can change between the decision and the send.
func (e *enforcer) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	if err := ctx.Err(); err != nil {
		// Nothing can be sent, so nothing is recorded as allowed.
		return nil, err
	}
	if err := validateRequest(req); err != nil {
		return nil, err
	}
	out := req.Clone(ctx)
	out.Header = e.client.outgoingHeader(req.Header)

	c := e.client
	if b := c.admission(); b != nil {
		// A source client sends the one request its binding allows, and a front
		// page client one of a fixed shape. A request that is anything else stops
		// here, before it takes a slot or is decided.
		if err := b.admit(out); err != nil {
			return nil, err
		}
	}
	// Wait for a slot under the rate limits first, so the decision below is
	// made right before the send. Decided first, a request could sit in the
	// queue past the end of the warrant's window or its revocation and still
	// go out. A request the engine then refuses has used up its slot, which
	// only ever slows scanning down.
	if err := c.layer.limiter.wait(ctx, out.URL.Hostname()); err != nil {
		return nil, err
	}
	err := c.decide(out)
	if err != nil {
		// The caller's error already names the request it made. A redirect is a
		// different URL from that one, so say which hop was refused.
		if out.Response != nil {
			err = fmt.Errorf("the redirect to %s: %w", describeURL(out.URL), err)
		}
		return nil, refusal(err)
	}
	return e.inner.RoundTrip(out)
}

// binding is the fixed shape a client's requests must have. A client with none
// sends what the caller asked for (within the rules every client keeps); a
// client with one sends only a request its binding admits.
type binding interface {
	// admit refuses a request that is not one the binding allows. It only ever
	// refuses: passing it permits nothing, as the engine still has to agree.
	admit(out *http.Request) error
}

// admission is the client's binding, or nil when it has none. It is written out
// so that a nil *sourceBinding is never mistaken for a binding.
func (c *Client) admission() binding {
	switch {
	case c.source != nil:
		return c.source
	case c.web != nil:
		return c.web
	}
	return nil
}

// decide asks the engine whether the request may be sent, and the engine
// records the answer. A client of a passive lookup asks about the subject at the
// passive tier, naming the source's host so the engine can refuse one the
// warrant covers; every other client asks about the host it is about to
// contact, at the tier of its check.
func (c *Client) decide(out *http.Request) error {
	if b := c.source; b != nil {
		return c.layer.engine.DecideSource(authz.Request{
			WarrantID: c.check.WarrantID,
			RunID:     c.check.RunID,
			Host:      b.subject,
			Action:    actionSource,
			Detail:    b.detail(out),
		}, b.host, c.layer.now())
	}
	return c.layer.engine.Decide(authz.Request{
		WarrantID: c.check.WarrantID,
		RunID:     c.check.RunID,
		Tier:      c.check.Tier,
		Approval:  c.check.Approval,
		Host:      out.URL.Hostname(),
		Action:    actionFor(out.Method),
		Detail:    describe(out),
	}, c.layer.now())
}

// outgoingHeader builds the headers that are sent from scratch: the allowed
// ones the caller set, and the User-Agent from the settings. Nothing else, such
// as the Referer the client adds on a redirect, is passed on.
func (c *Client) outgoingHeader(in http.Header) http.Header {
	out := make(http.Header, 3)
	for k, vs := range in {
		if ck := http.CanonicalHeaderKey(k); allowedRequestHeaders[ck] {
			out[ck] = append([]string(nil), vs...)
		}
	}
	out.Set("User-Agent", c.layer.http.UserAgent)
	return out
}

func actionFor(method string) string {
	if method == http.MethodHead {
		return actionHead
	}
	return actionGet
}

// validateRequest refuses what the layer never sends, whatever the warrant
// allows: other methods, bodies, other schemes, credentials in the URL and a
// Host header that differs from the URL. It only ever refuses; passing it
// permits nothing, as the engine still has to agree.
func validateRequest(req *http.Request) error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", ErrInvalidRequest, fmt.Sprintf(format, a...))
	}
	u := req.URL
	switch {
	case u == nil:
		return bad("the request has no URL")
	case u.Scheme != "http" && u.Scheme != "https":
		return bad("only http and https URLs can be requested")
	case u.User != nil:
		return bad("a URL with a username or password in it is not allowed")
	case u.Opaque != "":
		return bad("the URL is not in the usual scheme://host/path form")
	case u.Hostname() == "":
		return bad("the URL has no host")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return bad("the port in the URL must be between 1 and 65535")
		}
	}
	switch req.Method {
	case "", http.MethodGet, http.MethodHead:
	default:
		return bad("%s requests are not allowed: Tessera only sends GET and HEAD", req.Method)
	}
	if (req.Body != nil && req.Body != http.NoBody) || req.ContentLength > 0 ||
		len(req.TransferEncoding) > 0 || len(req.Trailer) > 0 {
		return bad("a request cannot carry a body")
	}
	if req.Host != "" && !strings.EqualFold(req.Host, u.Host) {
		return bad("the Host header cannot differ from the URL's host")
	}
	// Only the allowed headers are ever sent, so only their values matter. A
	// value net/http would refuse at send time is refused here instead, before
	// a decision is recorded as allowed for a request that cannot go out.
	for k, vs := range req.Header {
		if !allowedRequestHeaders[http.CanonicalHeaderKey(k)] {
			continue
		}
		for _, v := range vs {
			if !validHeaderValue(v) {
				return bad("the %s header holds a control character", http.CanonicalHeaderKey(k))
			}
		}
	}
	return nil
}

// validHeaderValue reports whether v has no control characters other than tab.
func validHeaderValue(v string) bool {
	for i := 0; i < len(v); i++ {
		if c := v[i]; (c < 0x20 && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}

// describe is the evidence recorded with a request: the method and URL, with
// the query, fragment and any credentials left out, and where it was
// redirected from, if it was.
func describe(req *http.Request) string {
	s := req.Method + " " + describeURL(req.URL)
	if r := req.Response; r != nil && r.Request != nil && r.Request.URL != nil {
		s += fmt.Sprintf(" (redirect %d from %s)", r.StatusCode, describeURL(r.Request.URL))
	}
	return s
}

func describeURL(u *url.URL) string {
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	s := u.Scheme + "://" + u.Host + path
	if u.RawQuery != "" || u.ForceQuery {
		s += "?<query omitted>"
	}
	return s
}
