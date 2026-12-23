package transport

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
)

// Passive lookups at third-party sources.
//
// A passive check sends nothing to the target. It asks somebody else, such as a
// certificate transparency search, what they know about a domain. That is the
// one case where the layer talks to a host the warrant does not name, so it is
// built to be as narrow as it can be:
//
//   - The caller names the warrant, the run and the subject domain, and later
//     picks a source by name. It never supplies a URL, a path, a query or a
//     header. The host comes from the settings' allow-list and the request is
//     built here from a fixed shape, so nothing a caller or an answer says can
//     send the lookup anywhere else.
//   - The warrant is asked about the subject, at the passive tier, and the
//     decision is recorded before the source's name is even looked up. A subject
//     the warrant does not cover, a warrant that has ended and a source whose
//     host the warrant covers are all refused there.
//   - The source's host is not the target, so the warrant's scope does not
//     vouch for it. Its addresses must be public, and none may be one the
//     warrant covers. The subject's own hosts are never looked up or contacted.
//   - It is one fixed GET over HTTPS to port 443. A redirect is never followed,
//     there are no cookies, and the only headers are Accept and the User-Agent
//     from the settings.
//
// It shares the enforcer, the dialer, the rate limits and the audit log with
// the HTTP client, so the source's host is rate limited like any other and each
// lookup is one record, plus one more if its address is refused afterwards.

// actionSource labels the audit record of a passive lookup.
const actionSource = "passive-lookup"

// sourcePort is the only port a source is asked on.
const sourcePort = 443

// ErrSourceAnswer marks a source that was reached but did not give an answer
// that can be used: an error status, or a redirect, which is never followed.
var ErrSourceAnswer = errors.New("the source did not give a usable answer")

// sourceShape is the one question a kind of source is asked. It is fixed here,
// in code, so the settings say where to ask and never what.
type sourceShape struct {
	// path is the absolute path of the request. When subjectInPath is set it ends
	// in a slash and the subject follows it.
	path string
	// subjectInPath puts the subject at the end of the path, as one segment
	// escaped so that nothing in it can read as a slash, a dot segment, a query
	// or a fragment.
	subjectInPath bool
	// query builds the query from the subject. Nil means the request has none.
	query func(subject string) url.Values
	// accept is the media type the request asks for.
	accept string
}

// values is the query a request of this shape carries for a subject.
func (s sourceShape) values(subject string) url.Values {
	if s.query == nil {
		return nil
	}
	return s.query(subject)
}

// build builds the one URL a request of this shape may have, at host, for the
// subject. Every place the subject lands is escaped for that place, so however
// odd the subject is, the scheme, the host and the start of the path stay as the
// shape and the settings give them.
func (s sourceShape) build(host, subject string) string {
	u := url.URL{Scheme: "https", Host: host, Path: s.path, RawQuery: s.values(subject).Encode()}
	if s.subjectInPath {
		// Path holds the decoded form and RawPath the escaped one; they must agree
		// for the escaped one to be used when the URL is written out.
		u.Path = s.path + subject
		u.RawPath = s.path + pathSegment(subject)
	}
	return u.String()
}

// pathSegment escapes a value so it is exactly one segment of a path. A slash,
// a question mark, a percent sign and the like are escaped, and a segment made
// only of dots, which a server or a proxy would read as a step up the path, has
// its dots escaped too.
func pathSegment(s string) string {
	switch s {
	case ".":
		return "%2E"
	case "..":
		return "%2E%2E"
	}
	return url.PathEscape(s)
}

// sourceShapes holds a shape for every name in settings.KnownSources, and the
// tests keep the two lists the same.
var sourceShapes = map[string]sourceShape{
	// A certificate transparency search in the form common aggregators answer:
	// every host name with a certificate under the subject, as a JSON list.
	settings.SourceCertificateTransparency: {
		path: "/",
		query: func(subject string) url.Values {
			return url.Values{"q": {"%." + subject}, "output": {"json"}}
		},
		accept: "application/json",
	},
	// A passive DNS search in the common output format: every record the
	// database holds for a name below the subject, one JSON object per line. The
	// shape is Tessera's own and deliberately plain; the operator points it at a
	// server that answers it (their own store, or a small gateway in front of a
	// service), and no credential is sent with it.
	settings.SourcePassiveDNS: {
		path: "/pdns/query",
		query: func(subject string) url.Values {
			return url.Values{"name": {"*." + subject}}
		},
		accept: "application/x-ndjson",
	},
	// A registration record in the form registries publish over RDAP: one JSON
	// object for the subject, with its name servers. The subject is the last
	// segment of the path and there is no query. The path is Tessera's own, like
	// the others: the operator lists a server that answers it (their own store or
	// a small gateway), no real service is named, and no credential is sent. A
	// redirect is never followed, so a bootstrap service that answers by
	// redirecting to the registry cannot be listed; list the server that answers.
	settings.SourcePublicRecords: {
		path:          "/rdap/domain/",
		subjectInPath: true,
		accept:        "application/rdap+json",
	},
}

// sourceServer is one allow-listed source: where it is and what it is asked.
type sourceServer struct {
	host  string
	shape sourceShape
}

// newSourceServers builds the allow-list from the settings. It copies the
// settings' map, so changing that afterwards cannot change where the layer
// asks, and refuses a name it has no shape for.
func newSourceServers(listed map[string]string) (map[string]sourceServer, error) {
	out := make(map[string]sourceServer, len(listed))
	for name, host := range listed {
		shape, ok := sourceShapes[name]
		if !ok {
			return nil, fmt.Errorf("transport: the settings list a source named %q, which the transport does not know how to ask", name)
		}
		out[name] = sourceServer{host: host, shape: shape}
	}
	return out, nil
}

// sourceBinding fixes what one source client may do: the source, the subject
// and the single URL it may request. The enforcer admits that URL and nothing
// else, and the dialer connects only to its host.
type sourceBinding struct {
	name    string
	host    string
	subject string
	accept  string
	// target is the one URL a request may have.
	target string
}

func newSourceBinding(name string, srv sourceServer, subject string) *sourceBinding {
	return &sourceBinding{name: name, host: srv.host, subject: subject, accept: srv.shape.accept, target: srv.shape.build(srv.host, subject)}
}

// admit refuses any request that is not exactly the one this binding allows. It
// runs in the enforcer before the rate limit and the decision, as a second
// guard behind the way the request is built: a different URL, a redirect hop,
// another method or another scheme never gets as far as the engine.
func (b *sourceBinding) admit(out *http.Request) error {
	bad := func(why string) error {
		return fmt.Errorf("%w: a source is asked one fixed question and %s", ErrInvalidRequest, why)
	}
	switch {
	case out.Response != nil:
		return bad("a redirect is never followed")
	case out.Method != http.MethodGet:
		return bad("only a GET is made")
	case out.URL.String() != b.target:
		return bad("the URL is not the one the settings and the subject give")
	}
	return nil
}

// detail is what the audit record says about a lookup: which source, and the
// request, without its query.
func (b *sourceBinding) detail(out *http.Request) string {
	return "source " + b.name + ": " + describe(out)
}

// answerRequest describes the lookup to the engine when the source's address is
// checked. Host is the subject the warrant was asked about.
func (b *sourceBinding) answerRequest(c Check) authz.Request {
	return authz.Request{
		WarrantID: c.WarrantID,
		RunID:     c.RunID,
		Host:      b.subject,
		Action:    actionSource,
		Detail:    "source " + b.name + " at " + b.host,
	}
}

// PassiveCheck is the authority a passive lookup acts under: the warrant it
// relies on, the run it belongs to, and the domain it is about. There is no
// tier, because a lookup at a source is passive by definition, and no URL,
// because the transport builds every request itself.
type PassiveCheck struct {
	WarrantID string
	RunID     string
	// Subject is the domain the lookup is about, such as example.com. The
	// warrant must cover it. It is lower-cased and a trailing dot is dropped; it
	// must be a plain ASCII (punycode) name of at least two labels.
	Subject string
}

// SourceAnswer is what a source said, read in full up to the size limit in the
// settings. It comes from a third party over the network, so all of it is
// untrusted input.
type SourceAnswer struct {
	// Source is the name of the source that answered.
	Source string
	// Body is the answer.
	Body []byte
	// Truncated reports that the answer was longer than http.max_body_bytes and
	// was cut.
	Truncated bool
}

// Sources asks the third-party sources listed in the settings about one
// subject, for one check. The binding is fixed: the warrant, run and subject
// cannot be changed through it. It is safe for concurrent use.
type Sources struct {
	layer   *Layer
	check   Check
	subject string
	clients map[string]*Client
}

// Sources returns the sources for a passive check. It fails if no source is
// listed in the settings, or if the check is not well formed, and nothing is
// recorded because nothing was attempted.
func (l *Layer) Sources(c PassiveCheck) (*Sources, error) {
	switch {
	case strings.TrimSpace(c.WarrantID) == "":
		return nil, errors.New("transport: name the warrant the lookup runs under")
	case strings.TrimSpace(c.RunID) == "":
		return nil, errors.New("transport: name the run the lookup belongs to")
	}
	subject, err := normalizeSubject(c.Subject)
	if err != nil {
		return nil, fmt.Errorf("%w: the subject %q: %w", ErrInvalidRequest, c.Subject, err)
	}
	if len(l.sources) == 0 {
		return nil, errors.New("transport: no source is listed in the settings (discovery.sources), so there is nowhere to ask")
	}
	// The tier is fixed here and not taken from the caller.
	check := Check{WarrantID: c.WarrantID, RunID: c.RunID, Tier: authz.TierPassive}
	s := &Sources{layer: l, check: check, subject: subject, clients: make(map[string]*Client, len(l.sources))}
	for name, srv := range l.sources {
		s.clients[name] = newClient(l, check, newSourceBinding(name, srv, subject), nil)
	}
	return s, nil
}

// Subject is the domain every lookup through s is about, as the transport
// normalised it. A collector reads it from here instead of keeping a copy, so
// what is asked and what an answer is judged against cannot differ.
func (s *Sources) Subject() string { return s.subject }

// Names lists the sources that can be asked, in order.
func (s *Sources) Names() []string {
	names := make([]string, 0, len(s.clients))
	for n := range s.clients {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// Fetch asks the named source about the subject and returns its answer.
//
// The lookup is rate limited, then decided and recorded by the engine as a
// passive lookup about the subject, then the source's own host is resolved and
// every address checked, and only then is the connection made. A refusal
// returns an error wrapping ErrRefused and nothing is sent. Only a 200 answer
// is returned; any other status, including a redirect, is an error wrapping
// ErrSourceAnswer.
func (s *Sources) Fetch(ctx context.Context, name string) (*SourceAnswer, error) {
	c, ok := s.clients[name]
	if !ok {
		return nil, fmt.Errorf("%w: %q is not a source listed in the settings (discovery.sources)", ErrInvalidRequest, name)
	}
	b := c.source
	resp, err := c.Do(ctx, Request{Method: http.MethodGet, URL: b.target, Header: http.Header{"Accept": {b.accept}}})
	if err != nil {
		return nil, fmt.Errorf("source %s: %w", name, err)
	}
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		// Where it points is not looked at, or shown: it is the source's to choose
		// and Tessera does not follow it.
		return nil, fmt.Errorf("source %s: answered with a redirect (HTTP %d), which is never followed: %w", name, resp.StatusCode, ErrSourceAnswer)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("source %s: answered with HTTP %d: %w", name, resp.StatusCode, ErrSourceAnswer)
	}
	return &SourceAnswer{Source: name, Body: resp.Body, Truncated: resp.Truncated}, nil
}

// normalizeSubject lower-cases a subject domain and checks it is a plain ASCII
// host name of at least two labels. It is stricter than a host name needs to be
// (no underscore, no address, no label that is not LDH) because the subject is
// put into a query, and what a lookup is about must be unambiguous. It never
// accepts a character that means something in a URL.
func normalizeSubject(s string) (string, error) {
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if s == "" {
		return "", errors.New("no domain was given")
	}
	if len(s) > maxHostLen {
		return "", errors.New("the name is too long")
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", errors.New("it is an IP address, and a lookup is about a domain")
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return "", errors.New("a domain needs at least two labels, such as example.com")
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("not a valid domain name")
		}
		for i := 0; i < len(label); i++ {
			if c := label[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", errors.New("only ASCII letters, digits and hyphens are allowed (use punycode for other scripts); no ports, paths, wildcards or spaces")
			}
		}
	}
	if last := labels[len(labels)-1][0]; last < 'a' || last > 'z' {
		return "", errors.New("the last label must start with a letter; an address is not a domain")
	}
	return s, nil
}
