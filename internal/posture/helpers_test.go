package posture

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/discovery"
	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

var base = time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

// sampleRun is a finished run, written by hand and held to the same rules a
// stored record is. Its names, in order:
//
//	a.example.com     warrant host, live on 443. Services: 443 open with TLS, 80 and 22 no answer.
//	                  Web: 443 answered (Server, Strict-Transport-Security), 80 a redirect to https.
//	b.example.com     discovered by certificate transparency, live on 80 (443 tried first).
//	                  Services: 22 open with a banner, 80 open and silent, 443 no answer.
//	                  Web: 443 failed (certificate), 80 answered (Server, X-Powered-By).
//	c.example.com     resolves, nothing accepts on 443 or 80: not live
//	gone.example.com  the resolver says there is no such name
func sampleRun(t testing.TB) enum.Run {
	t.Helper()
	at := func(m int) time.Time { return base.Add(time.Duration(m) * time.Minute) }
	step := func(name enum.StepName, from int) enum.StepInfo {
		return enum.StepInfo{Name: name, State: enum.StepDone, StartedAt: at(from), EndedAt: at(from + 1)}
	}
	line := func(action string, n int) enum.AuditLine {
		return enum.AuditLine{Action: action, Asked: n, Recorded: n}
	}

	live := enum.Step[enum.Result]{StepInfo: step(enum.StepLiveness, 0)}
	live.Audit.Lines = []enum.AuditLine{line(transport.ActionResolve, 4), line(transport.ActionBanner, 5)}
	live.Result = enum.Result{
		Hosts: []enum.Host{
			{Name: "a.example.com", Origin: enum.OriginWarrant, State: enum.StateLive, Addrs: []netip.Addr{addr("192.0.2.10")},
				Tried: []int{443}, Port: 443, Addr: addr("192.0.2.10"), CheckedAt: at(1)},
			{Name: "b.example.com", Origin: enum.OriginDiscovered, Sources: []discovery.Source{discovery.SourceCT}, State: enum.StateLive,
				Addrs: []netip.Addr{addr("192.0.2.11")}, Tried: []int{443, 80}, Port: 80, Addr: addr("192.0.2.11"), CheckedAt: at(1)},
			{Name: "c.example.com", Origin: enum.OriginDiscovered, Sources: []discovery.Source{discovery.SourceCT}, State: enum.StateNoAnswer,
				Why: "nothing accepted a connection on the ports tried", Addrs: []netip.Addr{addr("192.0.2.12")}, Tried: []int{443, 80}, CheckedAt: at(1)},
			{Name: "gone.example.com", Origin: enum.OriginDiscovered, Sources: []discovery.Source{discovery.SourceCT}, State: enum.StateNoSuchName,
				Why: "the resolver says the name has no address", CheckedAt: at(1)},
		},
		Lookups: 4, Contacts: 5,
	}

	cert := &enum.CertInfo{Subject: "a.example.com", Issuer: "Example CA", NotBefore: at(-1000), NotAfter: at(1000),
		Names: []string{"a.example.com", "www.example.com"}, NamesTotal: 2}
	tls := &enum.TLSInfo{Addr: addr("192.0.2.10"), Version: "TLS 1.3", CipherSuite: "TLS_AES_128_GCM_SHA256",
		ServerName: "a.example.com", Trusted: true, ChainLength: 2, Certificate: cert}
	closed := func(port int) enum.PortResult {
		return enum.PortResult{Port: port, State: enum.PortNoAnswer, Why: "nothing accepted a connection on this port"}
	}
	svc := enum.Step[enum.ServiceResult]{StepInfo: step(enum.StepServices, 2)}
	svc.Audit.Lines = []enum.AuditLine{line(transport.ActionBanner, 6), line(transport.ActionHandshake, 2)}
	svc.Result = enum.ServiceResult{
		Hosts: []enum.HostServices{
			{Name: "a.example.com", Origin: enum.OriginWarrant, CheckedAt: at(3), Ports: []enum.PortResult{
				{Port: 443, State: enum.PortOpen, Service: &enum.Service{Addr: addr("192.0.2.10"), TLS: tls}}, closed(80), closed(22)}},
			{Name: "b.example.com", Origin: enum.OriginDiscovered, Sources: []discovery.Source{discovery.SourceCT}, CheckedAt: at(3), Ports: []enum.PortResult{
				closed(443),
				{Port: 80, State: enum.PortOpen, Service: &enum.Service{Addr: addr("192.0.2.11")}},
				{Port: 22, State: enum.PortOpen, Service: &enum.Service{Addr: addr("192.0.2.11"), Banner: "SSH-2.0-example", BannerBytes: 17}}}},
		},
		NotLive: 2, Contacts: 6, Handshakes: 2,
	}

	web := enum.Step[enum.WebResult]{StepInfo: step(enum.StepWeb, 4)}
	web.Audit.Lines = []enum.AuditLine{line(transport.ActionGet, 4)}
	web.Result = enum.WebResult{
		Hosts: []enum.HostWeb{
			{Name: "a.example.com", Origin: enum.OriginWarrant, CheckedAt: at(5), Endpoints: []enum.EndpointResult{
				{Port: 443, Secure: true, State: enum.WebAnswered, Page: &enum.WebPage{Status: 200, Proto: "HTTP/1.1", Headers: []enum.HeaderFact{
					{Name: "Server", Value: "example-httpd/1.2", Count: 1}, {Name: "Strict-Transport-Security", Value: "max-age=31536000", Count: 1}}}},
				{Port: 80, State: enum.WebAnswered, Page: &enum.WebPage{Status: 301, Proto: "HTTP/1.1",
					Redirect: &enum.RedirectFact{Status: 301, Readable: true, Scheme: "https", Host: "a.example.com", Port: 443, Path: "/", SameName: true}}}}},
			{Name: "b.example.com", Origin: enum.OriginDiscovered, Sources: []discovery.Source{discovery.SourceCT}, CheckedAt: at(5), Endpoints: []enum.EndpointResult{
				{Port: 443, Secure: true, State: enum.WebFailed, Why: "its certificate did not verify"},
				{Port: 80, State: enum.WebAnswered, Page: &enum.WebPage{Status: 200, Proto: "HTTP/1.1", Headers: []enum.HeaderFact{
					{Name: "Server", Value: "Apache/2.4.1", Count: 1}, {Name: "X-Powered-By", Value: "PHP/5.6", Count: 1}}}}}},
		},
		NotLive: 2, Requests: 4,
	}
	// The headers a run keeps are in the order of its list; the fixture must keep to it.
	order := enum.WebHeaderNames()
	for _, h := range web.Result.Hosts {
		last := -1
		for _, e := range h.Endpoints {
			if e.Page == nil {
				continue
			}
			for _, hf := range e.Page.Headers {
				i := -1
				for k, n := range order {
					if n == hf.Name {
						i = k
					}
				}
				if i <= last {
					t.Fatalf("the fixture lists %s out of order", hf.Name)
				}
				last = i
			}
			last = -1
		}
	}

	run := enum.Run{
		ID: "run-1", WarrantID: "w-1", Tier: authz.TierActiveSafe, StartedAt: at(0), EndedAt: at(6), State: enum.RunComplete,
		Liveness: live, Services: svc, Web: web, Records: 21,
		// The offers step is off in this fixture; the tests that read it build their own.
		TLS: enum.Step[enum.OffersResult]{StepInfo: enum.StepInfo{Name: enum.StepTLS, State: enum.StepOff, Why: "turned off in the settings: its list of offers is empty (tcp.tls_offers)"}},
	}
	if err := run.Validate(); err != nil {
		t.Fatalf("the fixture run is not valid: %v", err)
	}
	return run
}

// sampleRunWithOffers is sampleRun with the offers step on. The step read the two
// silent open ports of the services step:
//
//	a.example.com:443  a handshake completed on it; TLS 1.0 and TLS 1.2 were both accepted
//	b.example.com:80   silent, with no TLS seen: the first offer was declined by the server
//	                   closing the connection, so the second was not put
func sampleRunWithOffers(t testing.TB) enum.Run {
	t.Helper()
	run := sampleRun(t)
	at := func(m int) time.Time { return base.Add(time.Duration(m) * time.Minute) }
	accepted := func(offer, version, suite string) enum.OfferResult {
		return enum.OfferResult{Offer: offer, State: enum.OfferAccepted, Addr: addr("192.0.2.10"), Version: version, CipherSuite: suite}
	}
	run.TLS = enum.Step[enum.OffersResult]{
		StepInfo: enum.StepInfo{Name: enum.StepTLS, State: enum.StepDone, StartedAt: at(6), EndedAt: at(7),
			Audit: enum.AuditCheck{Lines: []enum.AuditLine{{Action: transport.ActionOffer, Asked: 3, Recorded: 3}}}},
		Result: enum.OffersResult{
			Hosts: []enum.HostOffers{
				{Name: "a.example.com", Origin: enum.OriginWarrant, CheckedAt: at(7), Ports: []enum.PortOffers{{Port: 443, TLSSeen: true, Offers: []enum.OfferResult{
					accepted(settings.TLSOffer10, "TLS 1.0", "TLS_RSA_WITH_AES_128_CBC_SHA"),
					accepted(settings.TLSOffer12, "TLS 1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")}}}},
				{Name: "b.example.com", Origin: enum.OriginDiscovered, Sources: []discovery.Source{discovery.SourceCT}, CheckedAt: at(7), Ports: []enum.PortOffers{{Port: 80, Offers: []enum.OfferResult{
					{Offer: settings.TLSOffer10, State: enum.OfferDeclinedByClose, Addr: addr("192.0.2.11")},
					{Offer: settings.TLSOffer12, State: enum.OfferNotChecked, Why: "the server did not answer offer tls-1.0 like a TLS server, so no more offers were put to this port"}}}}},
			},
			NoPorts: 0, Offers: 3,
		},
	}
	run.Records, run.EndedAt = 24, at(7)
	if err := run.Validate(); err != nil {
		t.Fatalf("the fixture run with offers is not valid: %v", err)
	}
	return run
}

// allNames is the names of sampleRun, sorted.
var allNames = []string{"a.example.com", "b.example.com", "c.example.com", "gone.example.com"}

// fakeDecider stands in for the engine: it answers from err and keeps every request.
type fakeDecider struct {
	mu     sync.Mutex
	reqs   []authz.CheckRequest
	err    func(authz.CheckRequest) error
	onCall func()
}

func (d *fakeDecider) DecideCheck(req authz.CheckRequest, _ time.Time) error {
	d.mu.Lock()
	req.Hosts = append([]string(nil), req.Hosts...)
	d.reqs = append(d.reqs, req)
	err, onCall := d.err, d.onCall
	d.mu.Unlock()
	if onCall != nil {
		onCall()
	}
	if err != nil {
		return err(req)
	}
	return nil
}

func (d *fakeDecider) requests() []authz.CheckRequest {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]authz.CheckRequest(nil), d.reqs...)
}

// fakeCheck is a check whose declaration and behaviour a test sets.
type fakeCheck struct {
	decl  Declaration
	do    func(enum.Run) (Outcome, error)
	mu    sync.Mutex
	views []enum.Run
}

func (c *fakeCheck) Declare() Declaration { return c.decl }

func (c *fakeCheck) Examine(run enum.Run) (Outcome, error) {
	c.mu.Lock()
	c.views = append(c.views, run.Clone())
	c.mu.Unlock()
	if c.do != nil {
		return c.do(run)
	}
	return aNote(c.decl)(run)
}

func (c *fakeCheck) calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.views)
}

// aNote returns a check body that reports one valid note about a.example.com on 443,
// citing the first step the check declared.
func aNote(d Declaration) func(enum.Run) (Outcome, error) {
	return func(enum.Run) (Outcome, error) {
		return Outcome{
			Notes: []Note{{Name: "a.example.com", Port: 443, Title: "an example", Detail: "something an operator can read",
				Evidence: []Fact{{Step: d.Needs[0], Label: "status", Value: "200"}}}},
			Examined: 1, Unreached: 0,
		}, nil
	}
}

func decl(name string, needs ...enum.StepName) Declaration {
	return Declaration{Name: name, Tier: authz.TierActiveSafe, Needs: needs}
}

func newCheck(name string, needs ...enum.StepName) *fakeCheck {
	return &fakeCheck{decl: decl(name, needs...)}
}

func testLimits() Limits { return LimitsFrom(settings.Default().Posture) }

func fixedClock() func() time.Time { return func() time.Time { return base.Add(10 * time.Minute) } }

func newRegistry(t testing.TB, d Decider, checks ...Check) *Registry {
	t.Helper()
	r, err := NewRegistry(Config{Decider: d, Limits: testLimits(), Now: fixedClock()}, checks...)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
