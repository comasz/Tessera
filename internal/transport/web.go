package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// Front pages.
//
// Active-safe enumeration asks a web server what it says about itself: the
// status and the headers of its answer to one GET of the path /. The request is
// the only one of Tessera's that carries an HTTP request to a target on behalf
// of a scanner, so it is as narrow as the other doors are:
//
//   - The caller names a host, a port and whether to use TLS. It never supplies a
//     URL, a path, a query or a header: the transport builds the one request, a
//     GET of / with an Accept header and the User-Agent from the settings.
//   - The port must be one the settings list (checks.ports and
//     checks.exposed_ports), as for a banner or a handshake, so a front page
//     cannot turn into a port sweep.
//   - A redirect is never followed. Where a server says to go is a fact about
//     the server and is reported as one; the next request would be a second
//     decision about a second host that nobody asked for.
//   - The body is never read. The connection is closed once the header block has
//     been read, so what a server was going to send is not pulled in.
//   - The request waits for its slot under the rate limits, is decided and
//     recorded by the engine, and connects to an address checked against the
//     warrant, in the same order and by the same code as every HTTP request. An
//     https answer is read only over a TLS connection whose certificate verifies
//     against the layer's roots; a server whose certificate does not is reported
//     as an error and nothing is said to it.

// pageAccept is what the request says it can take. A server that varies its
// answer by it gives a page to a visitor, and that is the answer to report.
const pageAccept = "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8"

// ErrNoConnection marks a request that could not be made because no connection
// was accepted: the port is closed, filtered, or the dial timed out. It is a
// fact about the port, not a refusal and not a failure to ask. The error also
// wraps what the dial said.
var ErrNoConnection = errors.New("nothing accepted a connection")

// Redirect is where a server says to go next. It is read from the Location of a
// 301, 302, 303, 307 or 308 answer, and it is not followed: nothing is looked up
// or requested because of it. Every text in it comes from the target.
type Redirect struct {
	// Status is the redirect status the server answered with.
	Status int
	// Readable reports that the Location was an address that could be read. When
	// it is not (there is no Location, or it is not a URL), the fields below are
	// empty.
	Readable bool
	// Scheme is the lower-cased scheme of the target, such as "https", and is not
	// limited to web schemes: a server can point at anything.
	Scheme string
	// Host is the host of the target as the server wrote it, without a port and
	// without the brackets of an address. It is empty for a scheme that has none.
	Host string
	// Port is the port of the target, the written one or the scheme's own for http
	// and https. It is zero for any other scheme.
	Port int
	// Path is the escaped path of the target. The query and the fragment are not
	// kept, nor is anything before the host, because a query is where tokens go.
	Path string
}

// Page is what a web server answered to a request for its front page. It is a
// report about one server at one time. All of it came from the target, so all of
// it is untrusted text and numbers: treat it as data and clean it before it is
// shown or kept.
type Page struct {
	// Port and Secure are what was asked: http or https, on that port.
	Port   int
	Secure bool
	// Status is the status code of the answer.
	Status int
	// Proto is the protocol the server answered in, such as "HTTP/1.1".
	Proto string
	// Header is the header block of the answer, keyed by the canonical header
	// name, in a copy that is the caller's own. It is bounded by
	// http.max_header_bytes. It holds everything the server sent, cookies
	// included, so a reader keeps what it needs and nothing else.
	Header map[string][]string
	// Redirect is set when the answer is a redirect, and is only a report.
	Redirect *Redirect
}

// webBinding fixes the shape of the one request a front page client may make.
// The enforcer admits that shape and nothing else, as a second guard behind the
// way the request is built.
type webBinding struct {
	// ports are the ports a request may be made to, which are the settings'.
	ports map[int]struct{}
}

// admit refuses any request that is not a GET of the path / at a plain host on a
// port the settings list. It runs in the enforcer before the rate limit and the
// decision: a different path, a query, a redirect hop, another method or a port
// the settings do not list never gets as far as the engine.
func (b *webBinding) admit(out *http.Request) error {
	bad := func(why string) error {
		return fmt.Errorf("%w: a front page is one GET of the path / and %s", ErrInvalidRequest, why)
	}
	u := out.URL
	switch {
	case out.Response != nil:
		return bad("a redirect is never followed")
	case out.Method != http.MethodGet:
		return bad("only a GET is made")
	case u.Scheme != "http" && u.Scheme != "https":
		return bad("the scheme is http or https")
	case u.EscapedPath() != "/" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "":
		return bad("the path is always / with no query or fragment")
	}
	if err := checkProbeHost(u.Hostname()); err != nil {
		return bad("the host must be a plain name or address: " + err.Error())
	}
	if port := effectivePort(u); !b.listed(port) {
		return bad(fmt.Sprintf("port %d is not one the settings list for probing (checks.ports and checks.exposed_ports)", port))
	}
	return nil
}

func (b *webBinding) listed(port int) bool {
	_, ok := b.ports[port]
	return ok
}

// effectivePort is the port a URL is requested on: the one written, or the
// scheme's own. It is zero for a URL it cannot say that of.
func effectivePort(u *url.URL) int {
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return 0
		}
		return n
	}
	switch u.Scheme {
	case "http":
		return 80
	case "https":
		return 443
	}
	return 0
}

// Page asks the web server at host and port for its front page: one GET of /,
// over TLS when secure is set. The answer is read as far as its header block, the
// body is not read, and a redirect is reported and not followed.
//
// The port must be one the settings list (checks.ports or checks.exposed_ports)
// and the host a plain name or an address in its usual form, as for a probe;
// anything else fails before a decision, so nothing is recorded and nothing is
// sent. The request is rate limited, then decided and recorded by the engine as a
// GET of the host, and the addresses the host resolves to are checked before any
// connection is made. A refusal returns an error wrapping ErrRefused and nothing
// is sent. A host that does not exist gives ErrNoSuchHost and a port nothing
// accepts on gives ErrNoConnection, neither of which is a refusal; any other
// failure (a server that is not speaking HTTP, a certificate that does not
// verify, a header block that is too large, a timeout) is an ordinary error.
func (p *Prober) Page(ctx context.Context, host string, port int, secure bool) (*Page, error) {
	if err := p.layer.checkProbeTarget(host, port); err != nil {
		return nil, err
	}
	target := pageURL(host, port, secure)
	resp, err := p.web.Do(ctx, Request{
		Method: http.MethodGet,
		URL:    target,
		Header: http.Header{"Accept": {pageAccept}},
	})
	if err != nil {
		return nil, targetError(host, err)
	}
	return newPage(resp, port, secure), nil
}

// pageURL is the one URL a front page request has: the scheme the caller chose,
// the host and port, and the path /. The port is left out when it is the
// scheme's own. The host has been checked to be a plain name or an address, so
// nothing in it can read as a path, a query or a second host.
func pageURL(host string, port int, secure bool) string {
	scheme, own := "http", 80
	if secure {
		scheme, own = "https", 443
	}
	hostport := host
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
		hostport = "[" + host + "]"
	}
	if port != own {
		hostport = net.JoinHostPort(host, strconv.Itoa(port))
	}
	return (&url.URL{Scheme: scheme, Host: hostport, Path: "/"}).String()
}

// targetError tells apart the failures a scanner reads differently. A name that
// does not exist, and a connection that was not accepted, are facts about the
// target and carry their own error; a refusal, a rate limit and a request the
// layer would not build already do. The front page door and the TLS offer door
// both read their errors through it, so the two say the same thing about the
// same failure.
func targetError(host string, err error) error {
	err = noSuchHost(host, err)
	if errors.Is(err, ErrRefused) || errors.Is(err, ErrRateLimited) || errors.Is(err, ErrInvalidRequest) || errors.Is(err, ErrNoSuchHost) {
		return err
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return fmt.Errorf("%w: %w", ErrNoConnection, err)
	}
	return err
}

// newPage turns a response into a report. The header map is copied so that the
// caller's page shares nothing with the response.
func newPage(resp *Response, port int, secure bool) *Page {
	pg := &Page{
		Port: port, Secure: secure, Status: resp.StatusCode, Proto: resp.Proto,
		Header:   make(map[string][]string, len(resp.Header)),
		Redirect: redirectOf(resp),
	}
	for name, values := range resp.Header {
		pg.Header[name] = slices.Clone(values)
	}
	return pg
}

// redirectOf reports where a redirect answer points, or nil for an answer that is
// not one. A relative Location is read against the URL that was asked, as a
// browser would, and the result is only ever described.
func redirectOf(resp *Response) *Redirect {
	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther,
		http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
	default:
		return nil
	}
	r := &Redirect{Status: resp.StatusCode}
	loc := strings.TrimSpace(resp.Header.Get("Location"))
	if loc == "" || resp.URL == nil {
		return r
	}
	u, err := resp.URL.Parse(loc)
	if err != nil || u.Scheme == "" {
		return r
	}
	r.Readable = true
	r.Scheme = strings.ToLower(u.Scheme)
	r.Host = u.Hostname()
	r.Port = effectivePort(u)
	r.Path = u.EscapedPath()
	return r
}
