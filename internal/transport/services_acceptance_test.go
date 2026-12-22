package transport_test

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/discovery"
	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/transport"
)

// These run the service step over the real layer, engine and audit log, after a
// liveness run where the test wants one. Names resolve to documentation
// addresses, and a connection to one of them goes to a local server standing in
// for it, or is refused as a closed port is.

func serviceConfig(f *transport.ProbeFixture, concurrency int) enum.ServiceConfig {
	c := enum.ServiceConfigFrom(f.Settings().Enum)
	c.Concurrency = concurrency
	c.Now = func() time.Time { return time.Date(2026, 1, 10, 10, 0, 0, 0, time.UTC) }
	return c
}

// allLive is a liveness result built by hand in which every name answered, as a
// stored or edited one could be.
func allLive(names ...string) enum.Result {
	var r enum.Result
	for _, n := range names {
		r.Hosts = append(r.Hosts, enum.Host{Name: n, Origin: enum.OriginDiscovered, State: enum.StateLive})
	}
	return r
}

func servicesOf(t *testing.T, r enum.ServiceResult, name string) enum.HostServices {
	t.Helper()
	for _, h := range r.Hosts {
		if h.Name == name {
			return h
		}
	}
	t.Fatalf("no host %s in %+v", name, r.Hosts)
	return enum.HostServices{}
}

func servicePort(t *testing.T, h enum.HostServices, port int) enum.PortResult {
	t.Helper()
	for _, p := range h.Ports {
		if p.Port == port {
			return p
		}
	}
	t.Fatalf("no port %d on %s", port, h.Name)
	return enum.PortResult{}
}

func TestFromPassiveSourcesThroughLivenessToServicesEveryContactHasItsRecord(t *testing.T) {
	dns := map[string]string{"www.example.com": "192.0.2.10", "mail.example.com": "192.0.2.11", "quiet.example.com": "192.0.2.12"}
	f := transport.NewProbeFixture(t, []string{"*.example.com"}, dns, transport.ProbeOptions{})
	f.ServeTLS("192.0.2.10:443", true) // a TLS server, silent until a client hello
	f.ServeReplying("192.0.2.10:80")   // a web server on a plain port
	f.ServeReplying("192.0.2.11:80")   // live for the liveness check, nothing else of interest
	f.Serve("192.0.2.11:22", "SSH-2.0-OpenSSH_9.6\r\n")
	f.Serve("192.0.2.11:25", "220 mail.example.com ESMTP\x1b[2J\x00\r\n")
	scope := scopeOf(t, "*.example.com")

	found := discovery.Result{Candidates: []discovery.Candidate{
		{Name: "www.example.com", Source: discovery.SourceCT},
		{Name: "mail.example.com", Source: discovery.SourcePassiveDNS},
		{Name: "quiet.example.com", Source: discovery.SourceCT},
		{Name: "gone.example.com", Source: discovery.SourceCT},
	}}
	merged := discovery.Merge(scope, discovery.Limits{MaxRecords: 100, MaxCandidates: 100}, found)
	live, err := enum.CheckLiveness(t.Context(), f.Prober(), enum.NewPlan(scope, merged.Candidates), liveConfig(f, 2))
	if err != nil {
		t.Fatal(err)
	}
	if live.Count(enum.StateLive) != 2 || len(live.Hosts) != 4 {
		t.Fatalf("liveness = %+v", live.Hosts)
	}
	svc, err := enum.DetectServices(t.Context(), f.Prober(), live, serviceConfig(f, 2))
	if err != nil {
		t.Fatal(err)
	}
	if len(svc.Hosts) != 2 || svc.NotLive != 2 {
		t.Fatalf("hosts %d, not live %d: only the live names are read", len(svc.Hosts), svc.NotLive)
	}

	www := servicesOf(t, svc, "www.example.com")
	https := servicePort(t, www, 443)
	if https.State != enum.PortOpen || https.Service == nil || https.Service.TLS == nil {
		t.Fatalf("www:443 = %+v", https)
	}
	tlsInfo := https.Service.TLS
	if tlsInfo.Version != "TLS 1.3" || !strings.HasPrefix(tlsInfo.CipherSuite, "TLS_") || !tlsInfo.Trusted || tlsInfo.Problem != "" ||
		tlsInfo.ChainLength != 1 || tlsInfo.ServerName != "www.example.com" || tlsInfo.Certificate == nil || tlsInfo.Certificate.NamesTotal == 0 ||
		!tlsInfo.Certificate.NotAfter.After(tlsInfo.Certificate.NotBefore) {
		t.Errorf("www:443 tls = %+v cert = %+v", tlsInfo, tlsInfo.Certificate)
	}
	if plain := servicePort(t, www, 80); plain.State != enum.PortOpen || plain.Service.TLS != nil || !strings.Contains(plain.Why, "did not complete a TLS handshake") {
		t.Errorf("www:80 = %+v", plain)
	}
	for _, port := range []int{21, 22, 25, 465, 587, 993, 995, 8080, 8443} {
		if got := servicePort(t, www, port); got.State != enum.PortNoAnswer {
			t.Errorf("www:%d = %+v", port, got)
		}
	}

	mail := servicesOf(t, svc, "mail.example.com")
	ssh, smtp := servicePort(t, mail, 22), servicePort(t, mail, 25)
	if ssh.State != enum.PortOpen || ssh.Service.Banner != "SSH-2.0-OpenSSH_9.6" || ssh.Service.TLS != nil {
		t.Errorf("mail:22 = %+v", ssh.Service)
	}
	if smtp.Service == nil || smtp.Service.Banner != "220 mail.example.com ESMTP.[2J." || smtp.Service.TLS != nil {
		t.Errorf("mail:25 = %+v: the escape and the NUL are cleaned out", smtp.Service)
	}

	// Every ask has its record, and nothing else was written. Records checks the chain.
	got := tally(t, f.Records())
	if got["dns-resolve/allowed"] != live.Lookups || got["tcp-banner/allowed"] != live.Contacts+svc.Contacts ||
		got["tls-handshake/allowed"] != svc.Handshakes || len(got) != 3 {
		t.Fatalf("records = %v, liveness %d lookups %d contacts, services %d contacts %d handshakes", got, live.Lookups, live.Contacts, svc.Contacts, svc.Handshakes)
	}
	// 2 names x 11 ports; a handshake on the three that accepted and stayed silent
	// (www:443, www:80, and mail:80 where a server waits too).
	if svc.Contacts != 22 || svc.Handshakes != 3 {
		t.Errorf("contacts %d handshakes %d", svc.Contacts, svc.Handshakes)
	}

	// What reached the servers. A server that speaks first was never sent a byte.
	for _, addr := range []string{"192.0.2.11:22", "192.0.2.11:25"} {
		if f.Accepted(addr) != 1 || f.Received(addr) != 0 {
			t.Errorf("%s accepted %d connections and was sent %d bytes", addr, f.Accepted(addr), f.Received(addr))
		}
	}
	// The TLS server: the liveness listen, the service listen, one handshake.
	// After the handshake it was sent no application data.
	if f.Accepted("192.0.2.10:443") != 3 || f.Application("192.0.2.10:443") != 0 {
		t.Errorf("tls server accepted %d, application bytes %d", f.Accepted("192.0.2.10:443"), f.Application("192.0.2.10:443"))
	}
	// A silent plain server is sent the one thing a handshake is: a client hello.
	if n := f.Received("192.0.2.10:80"); n == 0 || n > 4096 {
		t.Errorf("the plain server was sent %d bytes, want one client hello", n)
	}
}

func TestATLSServerTheLayerDoesNotTrustIsStillReadAndSaysWhy(t *testing.T) {
	f := transport.NewProbeFixture(t, []string{"www.example.com"}, map[string]string{"www.example.com": "192.0.2.10"}, transport.ProbeOptions{})
	f.ServeTLS("192.0.2.10:8443", false)
	cfg := serviceConfig(f, 1)
	cfg.Ports = []int{8443}
	svc, err := enum.DetectServices(t.Context(), f.Prober(), allLive("www.example.com"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	info := servicePort(t, servicesOf(t, svc, "www.example.com"), 8443).Service.TLS
	if info == nil || info.Trusted || info.Certificate == nil || !strings.Contains(info.Problem, "certificate") {
		t.Fatalf("tls = %+v", info)
	}
	if f.Application("192.0.2.10:8443") != 0 {
		t.Error("something was sent after the handshake")
	}
}

func TestAServiceRunAsksNothingAboutANameTheWarrantDoesNotCover(t *testing.T) {
	dns := map[string]string{"www.example.com": "192.0.2.10", "www.example.org": "192.0.2.99", "evilexample.com": "192.0.2.98"}
	f := transport.NewProbeFixture(t, []string{"www.example.com"}, dns, transport.ProbeOptions{})
	f.Serve("192.0.2.10:22", "SSH-2.0-x\r\n")
	for _, a := range []string{"192.0.2.99:22", "192.0.2.98:22", "192.0.2.99:443", "192.0.2.98:443"} {
		f.Serve(a, "")
	}
	// A result built by hand, or kept from an earlier warrant, names hosts the
	// warrant does not cover. They are refused at the first ask, and only that.
	live := allLive("www.example.org", "www.example.com", "evilexample.com", "*.example.com", "WWW.EXAMPLE.ORG.")
	cfg := serviceConfig(f, 1)
	cfg.Ports = []int{22, 443}
	svc, err := enum.DetectServices(t.Context(), f.Prober(), live, cfg)
	if err != nil {
		t.Fatalf("a refusal about one name should not end the run: %v", err)
	}
	if svc.Invalid != 1 || len(svc.Hosts) != 3 {
		t.Fatalf("hosts %d invalid %d", len(svc.Hosts), svc.Invalid)
	}
	for _, n := range []string{"www.example.org", "evilexample.com"} {
		h := servicesOf(t, svc, n)
		if got := servicePort(t, h, 22); got.State != enum.PortRefused || got.Service != nil {
			t.Errorf("%s:22 = %+v", n, got)
		}
		if got := servicePort(t, h, 443); got.State != enum.PortNotChecked || !strings.Contains(got.Why, "ended at port 22") {
			t.Errorf("%s:443 = %+v", n, got)
		}
	}
	if got := servicePort(t, servicesOf(t, svc, "www.example.com"), 22); got.State != enum.PortOpen || got.Service.Banner != "SSH-2.0-x" {
		t.Errorf("the covered name = %+v", got)
	}
	// One record per ask: two refused, one allowed. The resolver never heard of the others.
	got := tally(t, f.Records())
	if got["tcp-banner/refused"] != 2 || got["tcp-banner/allowed"] != 2 || len(got) != 2 {
		t.Fatalf("records = %v", got)
	}
	for _, l := range f.Lookups() {
		if l != "www.example.com" {
			t.Errorf("looked up %s", l)
		}
	}
	for _, d := range f.Dials() {
		if !strings.HasPrefix(d, "192.0.2.10:") {
			t.Errorf("dialled %s", d)
		}
	}
	for _, addr := range []string{"192.0.2.99:22", "192.0.2.98:22", "192.0.2.99:443", "192.0.2.98:443"} {
		if f.Accepted(addr) != 0 {
			t.Errorf("%s was connected to", addr)
		}
	}
}

func TestANameInScopeNowPointingAtOtherSpaceIsRefusedAndNothingIsContacted(t *testing.T) {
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
	f.Serve("192.0.2.30:22", "SSH-2.0-x\r\n")
	f.Serve("192.0.2.20:22", "SSH-2.0-trap\r\n")
	f.Serve("10.0.0.5:22", "SSH-2.0-trap\r\n")

	cfg := serviceConfig(f, 1)
	cfg.Ports = []int{22, 443}
	svc, err := enum.DetectServices(t.Context(), f.Prober(), allLive(names...), cfg)
	if err != nil {
		t.Fatalf("an answer the warrant does not permit refuses one name, not the run: %v", err)
	}
	for _, h := range svc.Hosts {
		if h.Name == "ok.example.com" {
			if servicePort(t, h, 22).State != enum.PortOpen || servicePort(t, h, 443).State != enum.PortNoAnswer {
				t.Errorf("the control name = %+v", h.Ports)
			}
			continue
		}
		if got := servicePort(t, h, 22); got.State != enum.PortRefused || got.Service != nil || !strings.Contains(got.Why, "refused") {
			t.Errorf("%s:22 = %+v", h.Name, got)
		}
		if got := servicePort(t, h, 443); got.State != enum.PortNotChecked {
			t.Errorf("%s:443 = %+v: a name that points elsewhere is not asked again", h.Name, got)
		}
	}
	got := tally(t, f.Records())
	// Eight names: the allowed ask and the answer that was not. The control: two asks.
	if got["tcp-banner/allowed"] != 10 || got["dns-recheck/refused"] != 8 || len(got) != 2 {
		t.Fatalf("records = %v", got)
	}
	for _, d := range f.Dials() {
		if !strings.HasPrefix(d, "192.0.2.30:") {
			t.Errorf("dialled %s: only the control name may be connected to", d)
		}
	}
	for _, addr := range []string{"192.0.2.20:22", "10.0.0.5:22"} {
		if f.Accepted(addr) != 0 {
			t.Errorf("%s was connected to", addr)
		}
	}
}

func TestAnAnswerThatChangesAfterTheLivenessRunIsJudgedAgainAtTheService(t *testing.T) {
	f := transport.NewProbeFixture(t, []string{"www.example.com"}, map[string]string{"www.example.com": "192.0.2.10"}, transport.ProbeOptions{})
	f.Serve("192.0.2.10:443", "")
	live, err := enum.CheckLiveness(t.Context(), f.Prober(), enum.NewPlan(scopeOf(t, "www.example.com"), nil), liveConfig(f, 1))
	if err != nil || live.Count(enum.StateLive) != 1 {
		t.Fatalf("err %v liveness %+v", err, live.Hosts)
	}
	before := len(f.Records())
	f.Answer("www.example.com", "10.0.0.9") // the name says something else the next time it is asked

	cfg := serviceConfig(f, 1)
	cfg.Ports = []int{443}
	svc, err := enum.DetectServices(t.Context(), f.Prober(), live, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got := servicePort(t, servicesOf(t, svc, "www.example.com"), 443); got.State != enum.PortRefused || got.Service != nil {
		t.Fatalf("port = %+v", got)
	}
	recs := tally(t, f.Records()[before:])
	if recs["tcp-banner/allowed"] != 1 || recs["dns-recheck/refused"] != 1 || len(recs) != 2 {
		t.Fatalf("records = %v", recs)
	}
	if n := len(f.Dials()); n != 1 { // the liveness connection
		t.Errorf("dials = %v: the changed answer must be refused before a connection", f.Dials())
	}
}

func TestAWarrantRevokedDuringAServiceRunStopsItAtTheNextDecision(t *testing.T) {
	dns := map[string]string{"a.example.com": "192.0.2.10", "b.example.com": "192.0.2.11", "c.example.com": "192.0.2.12"}
	f := transport.NewProbeFixture(t, []string{"a.example.com", "b.example.com", "c.example.com"}, dns, transport.ProbeOptions{})
	for _, a := range []string{"192.0.2.10:443", "192.0.2.11:443", "192.0.2.12:443"} {
		f.ServeTLS(a, true)
	}
	f.OnDial(func(string) { f.Revoke() }) // the operator ends the warrant while the first connection is made

	cfg := serviceConfig(f, 1)
	cfg.Ports = []int{443, 8443}
	svc, err := enum.DetectServices(t.Context(), f.Prober(), allLive("a.example.com", "b.example.com", "c.example.com"), cfg)
	if !errors.Is(err, authz.ErrNotActive) || !errors.Is(err, transport.ErrRefused) {
		t.Fatalf("err = %v, want the run to stop on the refusal and say why", err)
	}
	a := servicesOf(t, svc, "a.example.com")
	if got := servicePort(t, a, 443); got.State != enum.PortOpen || got.Service == nil || got.Service.TLS != nil || !strings.Contains(got.Why, "not made") {
		t.Errorf("a:443 = %+v: the connection was accepted while the warrant was active, the handshake was not asked for after", got)
	}
	if got := servicePort(t, a, 8443); got.State != enum.PortNotChecked {
		t.Errorf("a:8443 = %+v", got)
	}
	for _, n := range []string{"b.example.com", "c.example.com"} {
		for _, p := range servicesOf(t, svc, n).Ports {
			if p.State != enum.PortNotChecked || !strings.Contains(p.Why, "stopped") {
				t.Errorf("%s:%d = %+v: it should not have been asked about", n, p.Port, p)
			}
		}
	}
	got := tally(t, f.Records())
	// a: the listen was allowed; the handshake was decided after the end of the warrant.
	if got["tcp-banner/allowed"] != 1 || got["tls-handshake/refused"] != 1 || len(got) != 2 {
		t.Fatalf("records = %v", got)
	}
	if len(f.Dials()) != 1 || f.Accepted("192.0.2.11:443") != 0 || f.Accepted("192.0.2.12:443") != 0 {
		t.Errorf("dials = %v", f.Dials())
	}
}

func TestAServiceRunIsBoundedByTheLimitsAndEveryRecordIsAccountedFor(t *testing.T) {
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
			f.ServeTLS(fmt.Sprintf("192.0.2.%d:443", 10+i), true)
			f.Serve(fmt.Sprintf("192.0.2.%d:80", 10+i), "HTTP/1.1 200 OK\r\n")
		}
	}
	cfg := serviceConfig(f, 4)
	cfg.MaxHosts, cfg.Ports = 8, []int{443, 80, 22}
	svc, err := enum.DetectServices(t.Context(), f.Prober(), allLive(names...), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(svc.Hosts) != 8 || svc.Cut != 4 {
		t.Fatalf("hosts %d cut %d", len(svc.Hosts), svc.Cut)
	}
	// 8 names x 3 ports are 24 listens; the four served names each have one
	// silent TLS port, so four handshakes. Four workers wrote one chain, which
	// still verifies (Records checks it), and the counts match the log exactly.
	if svc.Contacts != 24 || svc.Handshakes != 4 || svc.Count(enum.PortOpen) != 8 || svc.Count(enum.PortNoAnswer) != 16 {
		t.Fatalf("contacts %d handshakes %d open %d no-answer %d", svc.Contacts, svc.Handshakes, svc.Count(enum.PortOpen), svc.Count(enum.PortNoAnswer))
	}
	recs := f.Records()
	if len(recs) != svc.Contacts+svc.Handshakes {
		t.Fatalf("records %d, asks %d", len(recs), svc.Contacts+svc.Handshakes)
	}
	seen := map[string]bool{}
	for _, r := range recs {
		seen[r.Entry.Target] = true
	}
	if len(seen) != 8 {
		t.Errorf("records name %d hosts, want 8", len(seen))
	}
	if len(f.Lookups()) > 0 {
		// A connection looks its name up again; nothing past the limit may be among them.
		for _, l := range f.Lookups() {
			if l > "h07.example.com" {
				t.Errorf("a name past the limit was looked up: %s", l)
			}
		}
	}
}

func TestAServiceRunOverALivenessResultWithNothingLiveAsksNothing(t *testing.T) {
	f := transport.NewProbeFixture(t, []string{"*.example.com"}, map[string]string{"www.example.com": "192.0.2.10"}, transport.ProbeOptions{})
	f.Serve("192.0.2.10:443", "")
	live := enum.Result{Hosts: []enum.Host{
		{Name: "www.example.com", State: enum.StateNoAnswer},
		{Name: "mail.example.com", State: enum.StateRefused},
		{Name: "gone.example.com", State: enum.StateNoSuchName},
	}}
	svc, err := enum.DetectServices(t.Context(), f.Prober(), live, serviceConfig(f, 1))
	if err != nil || len(svc.Hosts) != 0 || svc.NotLive != 3 {
		t.Fatalf("err %v result %+v", err, svc)
	}
	if len(f.Records()) != 0 || len(f.Lookups()) != 0 || len(f.Dials()) != 0 {
		t.Fatalf("records %d lookups %v dials %v", len(f.Records()), f.Lookups(), f.Dials())
	}
}
