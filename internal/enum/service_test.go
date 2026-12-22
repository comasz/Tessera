package enum

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/discovery"
	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

// liveHosts is a liveness result in which every name answered. It also fills in
// the things a service run must not read, so a test can tell if it does.
func liveHosts(names ...string) Result {
	var r Result
	for _, n := range names {
		r.Hosts = append(r.Hosts, Host{
			Name: n, Origin: OriginDiscovered, State: StateLive,
			Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.200")}, Tried: []int{9999}, Port: 9999,
			Addr: netip.MustParseAddr("192.0.2.201"),
		})
	}
	return r
}

func serviceCfg(ports ...int) ServiceConfig {
	if len(ports) == 0 {
		ports = []int{22, 80, 443}
	}
	return ServiceConfig{
		Ports: ports, MaxHosts: 100, Concurrency: 1, MaxBannerChars: 200, MaxCertNames: 16,
		Now: func() time.Time { return fixedNow },
	}
}

func detect(t *testing.T, p ServiceProber, live Result, cfg ServiceConfig) ServiceResult {
	t.Helper()
	res, err := DetectServices(t.Context(), p, live, cfg)
	if err != nil {
		t.Fatalf("DetectServices: %v", err)
	}
	return res
}

func hostOf(t testing.TB, r ServiceResult, name string) HostServices {
	t.Helper()
	for _, h := range r.Hosts {
		if h.Name == name {
			return h
		}
	}
	t.Fatalf("no host %q in the result", name)
	return HostServices{}
}

func portOf(t testing.TB, h HostServices, port int) PortResult {
	t.Helper()
	for _, p := range h.Ports {
		if p.Port == port {
			return p
		}
	}
	t.Fatalf("no port %d on %s", port, h.Name)
	return PortResult{}
}

// listening is a banner function for a server with these ports open. A port
// maps to what the server sends when a client connects ("" for one that waits
// for the client); a port not listed refuses the connection.
func listening(open map[int]string) func(context.Context, string, int) (*transport.Banner, error) {
	return func(_ context.Context, _ string, port int) (*transport.Banner, error) {
		text, ok := open[port]
		if !ok {
			return nil, errConnRefused
		}
		return &transport.Banner{Addr: docAddr, Port: uint16(port), Data: []byte(text)}, nil //nolint:gosec // test ports are small
	}
}

// testCert is a certificate written by hand: nothing here is parsed or signed,
// because a service run only reads fields.
func testCert(cn string, names ...string) *x509.Certificate {
	return &x509.Certificate{
		Subject:   pkix.Name{CommonName: cn},
		Issuer:    pkix.Name{CommonName: "Example Test CA"},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:  time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC),
		DNSNames:  names,
	}
}

// tlsServer answers a handshake with the certificate and the verdict on it.
func tlsServer(cert *x509.Certificate, verdict error) func(context.Context, string, int) (*transport.Handshake, error) {
	return func(_ context.Context, host string, port int) (*transport.Handshake, error) {
		return &transport.Handshake{
			Addr: docAddr, Port: uint16(port), //nolint:gosec // test ports are small
			Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_128_GCM_SHA256, ServerName: host,
			PeerCertificates: []*x509.Certificate{cert}, VerifyError: verdict,
		}, nil
	}
}

func TestAListeningServiceIsReportedWithItsBannerAndNothingWasSent(t *testing.T) {
	p := &fakeProber{banner: listening(map[int]string{22: "SSH-2.0-OpenSSH_9.6\r\n"})}
	res := detect(t, p, liveHosts("a.example.com"), serviceCfg(22))
	h := hostOf(t, res, "a.example.com")
	pr := portOf(t, h, 22)
	if pr.State != PortOpen || pr.Why != "" || pr.Service == nil {
		t.Fatalf("port = %+v", pr)
	}
	s := pr.Service
	if s.Banner != "SSH-2.0-OpenSSH_9.6" || s.BannerBytes != 21 || s.BannerCut || s.TLS != nil || s.Addr != docAddr {
		t.Fatalf("service = %+v", s)
	}
	if res.Contacts != 1 || res.Handshakes != 0 || len(p.kinds("handshake")) != 0 {
		t.Errorf("contacts %d handshakes %d: a server that speaks first is not asked for a handshake", res.Contacts, res.Handshakes)
	}
	if !h.CheckedAt.Equal(fixedNow) || h.Origin != OriginDiscovered {
		t.Errorf("host = %+v", h)
	}
}

func TestEveryServerThatSpeaksFirstIsLeftAloneWhateverItSays(t *testing.T) {
	// Even a greeting that is only a blank line or a byte nobody can print is
	// something the server said first.
	for name, said := range map[string]string{
		"a line":        "220 mail.example.com ESMTP\r\n",
		"no line break": "SSH-2.0-x",
		"one blank":     "\n",
		"one NUL":       "\x00",
		"binary":        "\x4a\x00\x00\x00\x0a5.7.30-log\x00",
		"a TLS alert":   "\x15\x03\x03\x00\x02\x02\x28",
	} {
		t.Run(name, func(t *testing.T) {
			p := &fakeProber{banner: listening(map[int]string{25: said})}
			res := detect(t, p, liveHosts("a.example.com"), serviceCfg(25))
			if got := portOf(t, hostOf(t, res, "a.example.com"), 25); got.State != PortOpen || got.Service.BannerBytes != len(said) || got.Service.TLS != nil {
				t.Errorf("port = %+v service = %+v", got, got.Service)
			}
			if len(p.kinds("handshake")) != 0 {
				t.Errorf("a handshake was asked for after the server spoke: %v", p.all())
			}
		})
	}
}

func TestASilentServerIsAskedForOneHandshakeAndItsCertificateIsSummarised(t *testing.T) {
	cert := testCert("www.example.com", "www.example.com", "example.com", "*.example.com")
	p := &fakeProber{banner: listening(map[int]string{443: ""}), handshake: tlsServer(cert, nil)}
	res := detect(t, p, liveHosts("www.example.com"), serviceCfg(443))
	pr := portOf(t, hostOf(t, res, "www.example.com"), 443)
	if pr.State != PortOpen || pr.Why != "" || pr.Service == nil || pr.Service.TLS == nil {
		t.Fatalf("port = %+v", pr)
	}
	s := pr.Service
	if s.Banner != "" || s.BannerBytes != 0 || s.BannerCut {
		t.Errorf("a silent server has no banner: %+v", s)
	}
	info := s.TLS
	if info.Version != "TLS 1.3" || info.CipherSuite != "TLS_AES_128_GCM_SHA256" || info.ServerName != "www.example.com" ||
		!info.Trusted || info.Problem != "" || info.ChainLength != 1 || info.Addr != docAddr {
		t.Errorf("tls = %+v", info)
	}
	c := info.Certificate
	if c == nil || c.Subject != "www.example.com" || c.Issuer != "Example Test CA" || c.NamesTotal != 3 ||
		strings.Join(c.Names, ",") != "www.example.com,example.com,*.example.com" ||
		!c.NotBefore.Equal(cert.NotBefore) || !c.NotAfter.Equal(cert.NotAfter) || c.NotAfter.Location() != time.UTC {
		t.Errorf("certificate = %+v", c)
	}
	if res.Contacts != 1 || res.Handshakes != 1 {
		t.Errorf("contacts %d handshakes %d", res.Contacts, res.Handshakes)
	}
	// The handshake is the plain one: a normal client's offer, the name as the server name.
	hs := p.kinds("handshake")
	if len(hs) != 1 || hs[0].opts != (transport.HandshakeOptions{}) || hs[0].host != "www.example.com" || hs[0].port != 443 {
		t.Errorf("handshake calls = %+v", hs)
	}
}

func TestACertificateThatIsNotTrustedIsStillReadAndSaysWhy(t *testing.T) {
	cert := testCert("www.example.com", "www.example.com")
	why := errors.New("x509: certificate signed by unknown authority \x1b[2J\r\nand a second line")
	p := &fakeProber{banner: listening(map[int]string{443: ""}), handshake: tlsServer(cert, why)}
	res := detect(t, p, liveHosts("www.example.com"), serviceCfg(443))
	info := portOf(t, hostOf(t, res, "www.example.com"), 443).Service.TLS
	if info.Trusted || info.Certificate == nil {
		t.Fatalf("tls = %+v", info)
	}
	if info.Problem != "x509: certificate signed by unknown authority [2J and a second line" {
		t.Errorf("problem = %q", info.Problem)
	}
}

func TestAHandshakeWithNoCertificateIsReportedAsThat(t *testing.T) {
	p := &fakeProber{banner: listening(map[int]string{443: ""}), handshake: func(context.Context, string, int) (*transport.Handshake, error) {
		return &transport.Handshake{Addr: docAddr, Version: tls.VersionTLS12, CipherSuite: tls.TLS_RSA_WITH_AES_128_CBC_SHA, VerifyError: errors.New("the server sent no certificate")}, nil
	}}
	res := detect(t, p, liveHosts("a.example.com"), serviceCfg(443))
	info := portOf(t, hostOf(t, res, "a.example.com"), 443).Service.TLS
	if info == nil || info.Certificate != nil || info.ChainLength != 0 || info.Trusted || info.Version != "TLS 1.2" || info.CipherSuite != "TLS_RSA_WITH_AES_128_CBC_SHA" {
		t.Fatalf("tls = %+v", info)
	}
	// And a chain whose first entry is missing cannot crash the summary.
	p.handshake = func(context.Context, string, int) (*transport.Handshake, error) {
		return &transport.Handshake{PeerCertificates: []*x509.Certificate{nil}}, nil
	}
	res = detect(t, p, liveHosts("a.example.com"), serviceCfg(443))
	if info := portOf(t, hostOf(t, res, "a.example.com"), 443).Service.TLS; info == nil || info.Certificate != nil || info.ChainLength != 1 {
		t.Fatalf("tls = %+v", info)
	}
}

func TestASilentServerThatIsNotTLSIsOpenAndSaysSo(t *testing.T) {
	p := &fakeProber{banner: listening(map[int]string{80: ""})} // the default handshake is refused as not TLS
	res := detect(t, p, liveHosts("a.example.com"), serviceCfg(80))
	pr := portOf(t, hostOf(t, res, "a.example.com"), 80)
	if pr.State != PortOpen || pr.Service == nil || pr.Service.TLS != nil || pr.Service.BannerBytes != 0 {
		t.Fatalf("port = %+v", pr)
	}
	if pr.Why != "the server stayed silent and did not complete a TLS handshake" {
		t.Errorf("why = %q", pr.Why)
	}
	if strings.Contains(pr.Why, "first record") {
		t.Errorf("the words of the error were copied: %q", pr.Why)
	}
	if res.Handshakes != 1 {
		t.Errorf("handshakes = %d", res.Handshakes)
	}
}

func TestAPortNothingAcceptsOnIsNoAnswerAndIsNotRetried(t *testing.T) {
	p := &fakeProber{banner: listening(map[int]string{80: "x"})}
	res := detect(t, p, liveHosts("a.example.com"), serviceCfg(22, 80, 443))
	h := hostOf(t, res, "a.example.com")
	for _, port := range []int{22, 443} {
		pr := portOf(t, h, port)
		if pr.State != PortNoAnswer || pr.Service != nil || !strings.Contains(pr.Why, "nothing accepted a connection") || !strings.Contains(pr.Why, "connection refused") {
			t.Errorf("port %d = %+v", port, pr)
		}
	}
	if portOf(t, h, 80).State != PortOpen {
		t.Errorf("port 80 = %+v", portOf(t, h, 80))
	}
	// One attempt per port, in the order of the list, and nothing after it.
	var got []string
	for _, c := range p.all() {
		got = append(got, fmt.Sprintf("%s:%d", c.kind, c.port))
	}
	if strings.Join(got, " ") != "banner:22 banner:80 banner:443" || res.Contacts != 3 || res.Handshakes != 0 {
		t.Errorf("calls = %v, contacts %d, handshakes %d", got, res.Contacts, res.Handshakes)
	}
	if res.Count(PortNoAnswer) != 2 || res.Count(PortOpen) != 1 || res.Count(PortNotChecked) != 0 {
		t.Errorf("counts: no-answer %d open %d", res.Count(PortNoAnswer), res.Count(PortOpen))
	}
}

func TestOnlyLiveNamesAreAskedAboutAndEachOnceWhateverWayItIsWritten(t *testing.T) {
	live := liveHosts("a.example.com", "A.Example.COM.", "b.example.com", "bad name.example.com", "c.example.com")
	for _, st := range []State{StateNoAnswer, StateNoSuchName, StateRefused, StateFailed, StateNotChecked, ""} {
		live.Hosts = append(live.Hosts, Host{Name: "skip-" + string(st) + ".example.com", State: st})
	}
	live.Hosts = append(live.Hosts, Host{Name: "192.0.2.5", State: StateLive, Origin: OriginWarrant})
	p := &fakeProber{banner: listening(map[int]string{80: "hi"})}
	res := detect(t, p, live, serviceCfg(80))
	if got := strings.Join(hostsOf(p.all()), ","); got != "192.0.2.5,a.example.com,b.example.com,c.example.com" {
		t.Errorf("asked about %s", got)
	}
	if res.NotLive != 6 || res.Invalid != 1 || res.Cut != 0 || len(res.Hosts) != 4 {
		t.Errorf("not live %d invalid %d cut %d hosts %d", res.NotLive, res.Invalid, res.Cut, len(res.Hosts))
	}
	if h := hostOf(t, res, "192.0.2.5"); h.Origin != OriginWarrant {
		t.Errorf("the warrant's own host lost its origin: %+v", h)
	}
}

func TestTheResultKeepsTheOriginAndSourcesAndDoesNotBelieveJunkInThem(t *testing.T) {
	live := Result{Hosts: []Host{
		{Name: "a.example.com", State: StateLive, Origin: "an origin nobody defined", Sources: []discovery.Source{discovery.SourcePassiveDNS, "made-up", discovery.SourceCT}},
		{Name: "b.example.com", State: StateLive, Origin: OriginWarrant},
	}}
	res := detect(t, &fakeProber{}, live, serviceCfg(80))
	a, b := hostOf(t, res, "a.example.com"), hostOf(t, res, "b.example.com")
	if a.Origin != OriginDiscovered || fmt.Sprint(a.Sources) != "[certificate-transparency passive-dns]" || b.Origin != OriginWarrant {
		t.Errorf("a = %+v b = %+v", a, b)
	}
}

func TestOnlyThePortsOfTheConfigAreEverTriedWhateverTheLivenessResultSaid(t *testing.T) {
	p := &fakeProber{banner: listening(map[int]string{443: "x", 9999: "y", 8080: "z"})}
	res := detect(t, p, liveHosts("a.example.com"), serviceCfg(443))
	for _, c := range p.all() {
		if c.port != 443 {
			t.Errorf("a port the config does not list was asked for: %v", c)
		}
	}
	if len(hostOf(t, res, "a.example.com").Ports) != 1 {
		t.Errorf("ports = %+v", hostOf(t, res, "a.example.com").Ports)
	}
}

func TestEveryAskIsForTheNameNeverForAnAddressTheLivenessCheckReported(t *testing.T) {
	live := liveHosts("a.example.com", "b.example.com")
	p := &fakeProber{banner: listening(map[int]string{22: "x", 443: ""}), handshake: tlsServer(testCert("a"), nil)}
	detect(t, p, live, serviceCfg(22, 443))
	for _, c := range p.all() {
		if !strings.HasSuffix(c.host, ".example.com") || strings.Contains(c.host, "192.0.2.") {
			t.Errorf("asked about %q", c.host)
		}
		if c.kind == "resolve" {
			t.Errorf("a service run looked a name up: %v", c)
		}
	}
}

func TestAnAddressTheWarrantListsIsAskedAboutAsThatAddress(t *testing.T) {
	live := Result{Hosts: []Host{{Name: "2001:db8::1", State: StateLive, Origin: OriginWarrant}}}
	p := &fakeProber{banner: listening(map[int]string{22: "x"})}
	detect(t, p, live, serviceCfg(22))
	if got := hostsOf(p.all()); len(got) != 1 || got[0] != "2001:db8::1" {
		t.Errorf("asked about %v", got)
	}
}

func TestAServerThatSpeaksOnOnePortAndWaitsOnAnotherIsSplitCorrectly(t *testing.T) {
	cert := testCert("a.example.com", "a.example.com")
	p := &fakeProber{
		banner: listening(map[int]string{22: "SSH-2.0-x", 25: "220 mail ESMTP", 443: "", 8080: ""}),
		handshake: func(ctx context.Context, h string, port int) (*transport.Handshake, error) {
			if port == 443 {
				return tlsServer(cert, nil)(ctx, h, port)
			}
			return nil, errNotTLS
		},
	}
	res := detect(t, p, liveHosts("a.example.com"), serviceCfg(22, 25, 443, 8080, 8443))
	h := hostOf(t, res, "a.example.com")
	want := map[int]string{22: "open banner", 25: "open banner", 443: "open tls", 8080: "open silent", 8443: "no-answer"}
	for port, w := range want {
		pr := portOf(t, h, port)
		got := string(pr.State)
		if pr.Service != nil {
			switch {
			case pr.Service.TLS != nil:
				got += " tls"
			case pr.Service.BannerBytes > 0:
				got += " banner"
			default:
				got += " silent"
			}
		}
		if got != w {
			t.Errorf("port %d = %s, want %s", port, got, w)
		}
	}
	var hs []int
	for _, c := range p.kinds("handshake") {
		hs = append(hs, c.port)
	}
	if fmt.Sprint(hs) != "[443 8080]" {
		t.Errorf("handshakes on %v, want only the two silent ports", hs)
	}
	if res.Contacts != 5 || res.Handshakes != 2 {
		t.Errorf("contacts %d handshakes %d", res.Contacts, res.Handshakes)
	}
}

func TestEachPortOfOneNameIsReadAfterTheLastEndedNeverAtTheSameTime(t *testing.T) {
	// The names run side by side; the ports of one name do not.
	p := &fakeProber{banner: listening(map[int]string{22: "x", 80: "y", 443: "z"})}
	cfg := serviceCfg(22, 80, 443)
	cfg.Concurrency = 4
	var names []string
	for i := range 8 {
		names = append(names, fmt.Sprintf("h%d.example.com", i))
	}
	open := map[string]int{}
	var bad []string
	p.enter = func(c call) {
		p.mu.Lock()
		defer p.mu.Unlock()
		open[c.host]++
		if open[c.host] > 1 {
			bad = append(bad, c.host)
		}
	}
	inner := p.banner
	p.banner = func(ctx context.Context, host string, port int) (*transport.Banner, error) {
		defer func() { p.mu.Lock(); open[host]--; p.mu.Unlock() }()
		time.Sleep(time.Millisecond)
		return inner(ctx, host, port)
	}
	res := detect(t, p, liveHosts(names...), cfg)
	if len(bad) != 0 {
		t.Errorf("two ports of one name were open at once: %v", bad)
	}
	if res.Count(PortOpen) != 24 {
		t.Errorf("open ports = %d", res.Count(PortOpen))
	}
}

func TestARefusalAboutOneNameEndsThatNameAndTheRunGoesOn(t *testing.T) {
	for name, reason := range map[string]error{
		"not in scope":           authz.ErrOutOfScope,
		"an address not allowed": fmt.Errorf("%w: 10.0.0.1 is a private address", authz.ErrAddressNotPermitted),
	} {
		t.Run(name, func(t *testing.T) {
			p := &fakeProber{banner: func(_ context.Context, host string, port int) (*transport.Banner, error) {
				if host == "b.example.com" {
					return nil, refusal(reason)
				}
				return &transport.Banner{Addr: docAddr, Data: []byte("x")}, nil
			}}
			res := detect(t, p, liveHosts("a.example.com", "b.example.com", "c.example.com"), serviceCfg(22, 80, 443))
			b := hostOf(t, res, "b.example.com")
			if got := portOf(t, b, 22); got.State != PortRefused || !strings.Contains(got.Why, "refused") {
				t.Fatalf("b:22 = %+v", got)
			}
			for _, port := range []int{80, 443} {
				got := portOf(t, b, port)
				if got.State != PortNotChecked || !strings.Contains(got.Why, "ended at port 22") {
					t.Errorf("b:%d = %+v: the ports after a refusal about the name are not asked", port, got)
				}
			}
			for _, n := range []string{"a.example.com", "c.example.com"} {
				if hostOf(t, res, n).Ports[2].State != PortOpen {
					t.Errorf("%s was not read through: the run should go on after a refusal about another name", n)
				}
			}
			bannerCalls := 0
			for _, c := range p.kinds("banner") {
				if c.host == "b.example.com" {
					bannerCalls++
				}
			}
			if bannerCalls != 1 {
				t.Errorf("b was asked %d times, want once", bannerCalls)
			}
			if b.CheckedAt.IsZero() {
				t.Error("a name that was reached has a time")
			}
		})
	}
}

func TestARefusalAboutTheWholeRunStopsItAndSaysSoOnEveryPortNotReached(t *testing.T) {
	for name, reason := range map[string]error{
		"warrant ended":    authz.ErrNotActive,
		"unknown warrant":  authz.ErrWarrantNotFound,
		"tier too high":    authz.ErrTierTooHigh,
		"needs approval":   authz.ErrNeedsApproval,
		"audit failed":     errors.New("refused because the decision could not be recorded: disk full"),
		"a reason unknown": errors.New("some reason a later version adds"),
	} {
		for _, at := range []string{"the banner", "the handshake"} {
			t.Run(name+" at "+at, func(t *testing.T) {
				p := &fakeProber{
					banner: func(_ context.Context, host string, port int) (*transport.Banner, error) {
						if host == "b.example.com" && at == "the banner" {
							return nil, refusal(reason)
						}
						return &transport.Banner{Addr: docAddr}, nil // silent
					},
					handshake: func(_ context.Context, host string, port int) (*transport.Handshake, error) {
						if host == "b.example.com" && at == "the handshake" {
							return nil, refusal(reason)
						}
						return nil, errNotTLS
					},
				}
				res, err := DetectServices(t.Context(), p, liveHosts("a.example.com", "b.example.com", "c.example.com", "d.example.com"), serviceCfg(80, 443))
				if !errors.Is(err, transport.ErrRefused) || !errors.Is(err, reason) {
					t.Fatalf("err = %v, want it to wrap the refusal and its reason", err)
				}
				a, b := hostOf(t, res, "a.example.com"), hostOf(t, res, "b.example.com")
				if portOf(t, a, 443).State != PortOpen {
					t.Errorf("a = %+v", a)
				}
				first := portOf(t, b, 80)
				if at == "the banner" && first.State != PortRefused {
					t.Errorf("b:80 = %+v", first)
				}
				if at == "the handshake" && (first.State != PortOpen || !strings.Contains(first.Why, "not made")) {
					t.Errorf("b:80 = %+v: the port was accepted, and the handshake was refused", first)
				}
				if got := portOf(t, b, 443); got.State != PortNotChecked || !strings.Contains(got.Why, "ended at port 80") {
					t.Errorf("b:443 = %+v", got)
				}
				for _, n := range []string{"c.example.com", "d.example.com"} {
					for _, pr := range hostOf(t, res, n).Ports {
						if pr.State != PortNotChecked || !strings.Contains(pr.Why, "stopped") {
							t.Errorf("%s:%d = %+v: not reached, and should say the run stopped", n, pr.Port, pr)
						}
					}
				}
				if at == "the banner" && len(p.all()) != 5 {
					t.Errorf("asked %v: a banner and a handshake on two ports of a, one banner of b, and nothing after the stop", p.all())
				}
				for _, c := range p.all() {
					if c.host == "c.example.com" || c.host == "d.example.com" {
						t.Errorf("a name after the stop was asked about: %v", c)
					}
				}
			})
		}
	}
}

func TestTheRateLimitABadRequestAndAVanishedNameEndTheNameButNotTheRun(t *testing.T) {
	for name, reason := range map[string]error{
		"rate limit":      transport.ErrRateLimited,
		"a bad request":   fmt.Errorf("%w: port 9 is not listed", transport.ErrInvalidRequest),
		"name has gone":   transport.ErrNoSuchHost,
		"wrapped in text": fmt.Errorf("while reading: %w", transport.ErrRateLimited),
	} {
		t.Run(name, func(t *testing.T) {
			p := &fakeProber{banner: func(_ context.Context, host string, port int) (*transport.Banner, error) {
				if host == "b.example.com" {
					return nil, reason
				}
				return &transport.Banner{Addr: docAddr, Data: []byte("x")}, nil
			}}
			res := detect(t, p, liveHosts("a.example.com", "b.example.com", "c.example.com"), serviceCfg(22, 80))
			b := hostOf(t, res, "b.example.com")
			if got := portOf(t, b, 22); got.State != PortFailed || got.Why == "" {
				t.Errorf("b:22 = %+v", got)
			}
			if got := portOf(t, b, 80); got.State != PortNotChecked || !strings.Contains(got.Why, "ended at port 22") {
				t.Errorf("b:80 = %+v", got)
			}
			if hostOf(t, res, "c.example.com").Ports[1].State != PortOpen {
				t.Error("the run should go on")
			}
		})
	}
}

func TestAHandshakeThatTheTransportTurnsAwayEndsTheNameWithThePortStillOpen(t *testing.T) {
	for name, reason := range map[string]error{
		"refused about the name": refusal(authz.ErrAddressNotPermitted),
		"rate limit":             transport.ErrRateLimited,
	} {
		t.Run(name, func(t *testing.T) {
			p := &fakeProber{
				banner:    listening(map[int]string{80: "", 443: ""}),
				handshake: func(context.Context, string, int) (*transport.Handshake, error) { return nil, reason },
			}
			res, err := DetectServices(t.Context(), p, liveHosts("a.example.com", "b.example.com"), serviceCfg(80, 443))
			if err != nil {
				t.Fatal(err)
			}
			a := hostOf(t, res, "a.example.com")
			if got := portOf(t, a, 80); got.State != PortOpen || got.Service == nil || got.Service.TLS != nil || !strings.Contains(got.Why, "not made") {
				t.Errorf("a:80 = %+v", got)
			}
			if got := portOf(t, a, 443); got.State != PortNotChecked {
				t.Errorf("a:443 = %+v", got)
			}
			if got := portOf(t, hostOf(t, res, "b.example.com"), 80); got.State != PortOpen {
				t.Errorf("the next name was not read: %+v", got)
			}
		})
	}
}

func TestAnEmptyAnswerFromTheProberToAServiceRunClaimsNothing(t *testing.T) {
	p := &fakeProber{
		banner:    func(context.Context, string, int) (*transport.Banner, error) { return nil, nil },
		handshake: func(context.Context, string, int) (*transport.Handshake, error) { return nil, nil },
	}
	res := detect(t, p, liveHosts("a.example.com"), serviceCfg(80))
	if got := portOf(t, hostOf(t, res, "a.example.com"), 80); got.State != PortNoAnswer || got.Service != nil {
		t.Errorf("a missing banner = %+v", got)
	}
	p.banner = listening(map[int]string{80: ""})
	res = detect(t, p, liveHosts("a.example.com"), serviceCfg(80))
	if got := portOf(t, hostOf(t, res, "a.example.com"), 80); got.State != PortOpen || got.Service.TLS != nil || got.Why == "" {
		t.Errorf("a missing handshake = %+v", got)
	}
}

func TestACancelledServiceRunKeepsWhatItHasAndSaysWhatItDidNot(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := &fakeProber{banner: listening(map[int]string{22: "x", 80: "y", 443: "z"})}
	p.enter = func(c call) {
		if c.host == "b.example.com" && c.port == 80 {
			cancel()
		}
	}
	// A banner that sees the end of the context gives up, as the transport's does.
	inner := p.banner
	p.banner = func(ctx context.Context, host string, port int) (*transport.Banner, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return inner(ctx, host, port)
	}
	res, err := DetectServices(ctx, p, liveHosts("a.example.com", "b.example.com", "c.example.com"), serviceCfg(22, 80, 443))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if got := portOf(t, hostOf(t, res, "a.example.com"), 443).State; got != PortOpen {
		t.Errorf("a:443 = %s: what was found before the end stays", got)
	}
	b := hostOf(t, res, "b.example.com")
	if portOf(t, b, 22).State != PortOpen || portOf(t, b, 80).State != PortNotChecked || portOf(t, b, 443).State != PortNotChecked {
		t.Errorf("b = %+v", b.Ports)
	}
	for _, pr := range hostOf(t, res, "c.example.com").Ports {
		if pr.State != PortNotChecked || !strings.Contains(pr.Why, "stopped") {
			t.Errorf("c:%d = %+v", pr.Port, pr)
		}
	}
	if !hostOf(t, res, "c.example.com").CheckedAt.IsZero() || hostOf(t, res, "b.example.com").CheckedAt.IsZero() {
		t.Error("a name that was reached has a time and one that was not has none")
	}
	for _, c := range p.all() {
		if c.host == "c.example.com" {
			t.Errorf("a name after the end was asked about: %v", c)
		}
	}
}

func TestACancelDuringAHandshakeLeavesThePortOpenAndSaysItWasStopped(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := &fakeProber{
		banner: listening(map[int]string{443: "", 8443: ""}),
		handshake: func(ctx context.Context, _ string, _ int) (*transport.Handshake, error) {
			cancel()
			return nil, ctx.Err()
		},
	}
	res, err := DetectServices(ctx, p, liveHosts("a.example.com"), serviceCfg(443, 8443))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	h := hostOf(t, res, "a.example.com")
	if got := portOf(t, h, 443); got.State != PortOpen || !strings.Contains(got.Why, "stopped") || got.Service.TLS != nil {
		t.Errorf("a:443 = %+v", got)
	}
	if got := portOf(t, h, 8443); got.State != PortNotChecked || !strings.Contains(got.Why, "stopped") {
		t.Errorf("a:8443 = %+v", got)
	}
}

func TestAServiceRunThatIsAlreadyCancelledAsksNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	p := &fakeProber{banner: listening(map[int]string{80: "x"})}
	res, err := DetectServices(ctx, p, liveHosts("a.example.com", "b.example.com"), serviceCfg(80))
	if !errors.Is(err, context.Canceled) || len(p.all()) != 0 {
		t.Fatalf("err = %v, calls = %v", err, p.all())
	}
	if res.Count(PortNotChecked) != 2 {
		t.Errorf("result = %+v", res)
	}
	for _, h := range res.Hosts {
		if !h.CheckedAt.IsZero() {
			t.Errorf("%s has a time", h.Name)
		}
	}
}

func TestACompletedServiceRunIsNotAnErrorEvenIfTheContextEndsRightAfter(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := &fakeProber{banner: listening(map[int]string{80: "x"})}
	p.enter = func(call) {}
	res, err := DetectServices(ctx, p, liveHosts("a.example.com"), serviceCfg(80))
	cancel()
	if err != nil || res.Count(PortOpen) != 1 {
		t.Fatalf("err = %v, result = %+v", err, res)
	}
}

func TestTheCapOnAServiceRunLeavesTheRestUnaskedAndCounted(t *testing.T) {
	var names []string
	for i := range 10 {
		names = append(names, fmt.Sprintf("h%d.example.com", i))
	}
	p := &fakeProber{banner: listening(map[int]string{80: "x"})}
	cfg := serviceCfg(80)
	cfg.MaxHosts = 4
	res := detect(t, p, liveHosts(names...), cfg)
	if len(res.Hosts) != 4 || res.Cut != 6 || len(p.all()) != 4 {
		t.Fatalf("hosts %d cut %d calls %d", len(res.Hosts), res.Cut, len(p.all()))
	}
	for i, h := range res.Hosts {
		if h.Name != names[i] {
			t.Errorf("host %d = %s: the first names in order are kept", i, h.Name)
		}
	}
	// A name given twice costs one place, not two.
	live := liveHosts("a.example.com", "a.example.com", "b.example.com")
	cfg.MaxHosts = 2
	res = detect(t, &fakeProber{}, live, cfg)
	if len(res.Hosts) != 2 || res.Cut != 0 {
		t.Errorf("hosts %d cut %d", len(res.Hosts), res.Cut)
	}
}

func TestTheWorstCaseOfAServiceRunIsBoundedByTheLimits(t *testing.T) {
	var names []string
	for i := range 30 {
		names = append(names, fmt.Sprintf("h%02d.example.com", i))
	}
	p := &fakeProber{banner: listening(map[int]string{21: "", 22: "", 25: "", 80: ""}), handshake: func(context.Context, string, int) (*transport.Handshake, error) { return nil, errNotTLS }}
	cfg := serviceCfg(21, 22, 25, 80, 443)
	cfg.MaxHosts, cfg.Concurrency = 10, 3
	res := detect(t, p, liveHosts(names...), cfg)
	// 10 names x 5 ports: a banner each, and a handshake on the four that are open and silent.
	if res.Contacts != 50 || res.Handshakes != 40 || len(p.all()) != 90 || p.peakOpen() > 3 {
		t.Errorf("contacts %d handshakes %d calls %d peak %d", res.Contacts, res.Handshakes, len(p.all()), p.peakOpen())
	}
	seen := map[string]int{}
	for _, c := range p.all() {
		seen[fmt.Sprintf("%s %s:%d", c.kind, c.host, c.port)]++
	}
	for k, n := range seen {
		if n != 1 {
			t.Errorf("%s was asked %d times: nothing is retried", k, n)
		}
	}
}

func TestTheResultIsInTheOrderOfTheLivenessResultWhateverFinishesFirst(t *testing.T) {
	order := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com"}
	p := &fakeProber{banner: listening(map[int]string{80: "x"})}
	p.enter = func(c call) {
		if c.host == "a.example.com" || c.host == "b.example.com" {
			time.Sleep(20 * time.Millisecond)
		}
	}
	cfg := serviceCfg(80)
	cfg.Concurrency = 5
	res := detect(t, p, liveHosts(order...), cfg)
	for i, h := range res.Hosts {
		if h.Name != order[i] {
			t.Errorf("host %d = %s, want %s", i, h.Name, order[i])
		}
	}
}

func TestTheTimeOfACheckIsInUTCAndTheClockDefaultsToTheRealOne(t *testing.T) {
	zone := time.FixedZone("far", 5*3600)
	cfg := serviceCfg(80)
	cfg.Now = func() time.Time { return time.Date(2026, 1, 10, 15, 0, 0, 0, zone) }
	res := detect(t, &fakeProber{banner: listening(map[int]string{80: "x"})}, liveHosts("a.example.com"), cfg)
	if at := res.Hosts[0].CheckedAt; !at.Equal(fixedNow) || at.Location() != time.UTC {
		t.Errorf("at = %v", at)
	}
	cfg.Now = nil
	before := time.Now()
	res = detect(t, &fakeProber{banner: listening(map[int]string{80: "x"})}, liveHosts("a.example.com"), cfg)
	if at := res.Hosts[0].CheckedAt; at.Before(before) || time.Since(at) > time.Minute {
		t.Errorf("at = %v", at)
	}
}

func TestACallerChangingThePortsDuringAServiceRunChangesNothing(t *testing.T) {
	cfg := serviceCfg(22, 80)
	p := &fakeProber{banner: listening(map[int]string{22: "x", 80: "y", 443: "z"})}
	p.enter = func(c call) { cfg.Ports[1] = 443 }
	res := detect(t, p, liveHosts("a.example.com", "b.example.com"), cfg)
	for _, c := range p.all() {
		if c.port == 443 {
			t.Errorf("a port added during the run was asked for: %v", c)
		}
	}
	if res.Count(PortOpen) != 4 {
		t.Errorf("open = %d", res.Count(PortOpen))
	}
}

func TestAServiceRunNeedsAProberAndALimitOnEverything(t *testing.T) {
	good := serviceCfg(80)
	if _, err := DetectServices(t.Context(), nil, liveHosts("a.example.com"), good); err == nil {
		t.Error("a run without a prober was started")
	}
	for name, edit := range map[string]func(*ServiceConfig){
		"no names":            func(c *ServiceConfig) { c.MaxHosts = 0 },
		"no workers":          func(c *ServiceConfig) { c.Concurrency = 0 },
		"no banner text":      func(c *ServiceConfig) { c.MaxBannerChars = 0 },
		"no certificate text": func(c *ServiceConfig) { c.MaxCertNames = 0 },
		"no ports":            func(c *ServiceConfig) { c.Ports = nil },
		"too many ports": func(c *ServiceConfig) {
			c.Ports = nil
			for p := 1000; len(c.Ports) < 17; p++ {
				c.Ports = append(c.Ports, p)
			}
		},
		"a port twice":      func(c *ServiceConfig) { c.Ports = []int{80, 80} },
		"port zero":         func(c *ServiceConfig) { c.Ports = []int{0} },
		"a port too large":  func(c *ServiceConfig) { c.Ports = []int{70000} },
		"a negative port":   func(c *ServiceConfig) { c.Ports = []int{-1} },
		"the zero value":    func(c *ServiceConfig) { *c = ServiceConfig{} },
		"negative workers":  func(c *ServiceConfig) { c.Concurrency = -3 },
		"negative cert max": func(c *ServiceConfig) { c.MaxCertNames = -1 },
	} {
		cfg := good
		cfg.Ports = append([]int(nil), good.Ports...)
		edit(&cfg)
		p := &fakeProber{}
		if _, err := DetectServices(t.Context(), p, liveHosts("a.example.com"), cfg); err == nil {
			t.Errorf("%s: the run was started", name)
		} else if !strings.Contains(err.Error(), "enum") {
			t.Errorf("%s: %v", name, err)
		}
		if len(p.all()) != 0 {
			t.Errorf("%s: a refused run asked the prober", name)
		}
	}
	// Exactly sixteen is allowed.
	cfg := good
	cfg.Ports = nil
	for p := 1000; len(cfg.Ports) < 16; p++ {
		cfg.Ports = append(cfg.Ports, p)
	}
	if _, err := DetectServices(t.Context(), &fakeProber{}, liveHosts("a.example.com"), cfg); err != nil {
		t.Errorf("sixteen ports were refused: %v", err)
	}
}

func TestTheDefaultSettingsMakeAValidServiceRunAndAreNotShared(t *testing.T) {
	s := settings.Default()
	cfg := ServiceConfigFrom(s.Enum)
	if err := cfg.validate(); err != nil {
		t.Fatalf("the defaults are not a valid run: %v", err)
	}
	if fmt.Sprint(cfg.Ports) != "[21 22 25 80 443 465 587 993 995 8080 8443]" || cfg.MaxHosts != 200 || cfg.Concurrency != 4 || cfg.MaxBannerChars != 200 || cfg.MaxCertNames != 16 {
		t.Fatalf("cfg = %+v", cfg)
	}
	cfg.Ports[0] = 1
	if s.Enum.ServicePorts[0] != 21 {
		t.Error("the run's ports share memory with the settings")
	}
}

func TestAnEmptyLivenessResultAsksNothing(t *testing.T) {
	p := &fakeProber{}
	res := detect(t, p, Result{}, serviceCfg(80))
	if len(res.Hosts) != 0 || len(p.all()) != 0 || res.Contacts != 0 {
		t.Errorf("result = %+v calls = %v", res, p.all())
	}
}

func TestAServiceRunDoesNotChangeTheResultItWasGiven(t *testing.T) {
	live := liveHosts("A.example.com.", "b.example.com")
	before := fmt.Sprintf("%#v", live)
	detect(t, &fakeProber{banner: listening(map[int]string{80: "x"})}, live, serviceCfg(80))
	if after := fmt.Sprintf("%#v", live); after != before {
		t.Errorf("the liveness result changed:\n%s\n%s", before, after)
	}
}

func TestPortCountsAddUpOverAllNames(t *testing.T) {
	p := &fakeProber{banner: listening(map[int]string{80: "x"})}
	res := detect(t, p, liveHosts("a.example.com", "b.example.com"), serviceCfg(80, 443))
	if res.Count(PortOpen) != 2 || res.Count(PortNoAnswer) != 2 || res.Count(PortRefused) != 0 || res.Count(PortFailed) != 0 {
		t.Errorf("counts open %d no-answer %d", res.Count(PortOpen), res.Count(PortNoAnswer))
	}
}

func TestWhatAServerSaysFirstIsKeptOnlyAsCleanBoundedText(t *testing.T) {
	// Every byte value, in a banner longer than the limit: nothing but printable
	// ASCII and single blanks gets through, and the cut is marked.
	var hostile []byte
	for range 3 {
		for b := range 256 {
			hostile = append(hostile, byte(b), 'v')
		}
	}
	p := &fakeProber{banner: func(context.Context, string, int) (*transport.Banner, error) {
		return &transport.Banner{Addr: docAddr, Data: hostile}, nil
	}}
	cfg := serviceCfg(25)
	cfg.MaxBannerChars = 64
	res := detect(t, p, liveHosts("a.example.com"), cfg)
	s := portOf(t, hostOf(t, res, "a.example.com"), 25).Service
	if len(s.Banner) != 64 || !s.BannerCut || s.BannerBytes != len(hostile) {
		t.Fatalf("banner %q (%d) cut %v bytes %d", s.Banner, len(s.Banner), s.BannerCut, s.BannerBytes)
	}
	for i := range len(s.Banner) {
		if c := s.Banner[i]; c != ' ' && (c < 0x21 || c > 0x7e) {
			t.Fatalf("byte %#x in the kept text %q", c, s.Banner)
		}
	}
	if len(p.kinds("handshake")) != 0 {
		t.Error("a server that spoke was asked for a handshake")
	}
}

func TestABannerTheTransportCutIsMarkedCutWhateverItsLength(t *testing.T) {
	p := &fakeProber{banner: func(context.Context, string, int) (*transport.Banner, error) {
		return &transport.Banner{Addr: docAddr, Data: []byte("SSH-2.0-x"), Truncated: true}, nil
	}}
	res := detect(t, p, liveHosts("a.example.com"), serviceCfg(22))
	if s := portOf(t, hostOf(t, res, "a.example.com"), 22).Service; s.Banner != "SSH-2.0-x" || !s.BannerCut {
		t.Errorf("service = %+v", s)
	}
}

func TestWhatACertificateSaysIsCleanedAndBounded(t *testing.T) {
	esc, rlo := "\x1b[2J", string(rune(0x202e))
	long := strings.Repeat("a", 10_000)
	cert := testCert("evil"+esc+"\r\nname"+rlo+"x", "ok.example.com", "bad"+esc+".example.com", long+".example.com", rlo+"x\x00y.example.com")
	cert.Issuer.CommonName = long
	why := errors.New("x509: certificate is valid for " + long + ", not a.example.com")
	p := &fakeProber{banner: listening(map[int]string{443: ""}), handshake: tlsServer(cert, why)}
	res := detect(t, p, liveHosts("a.example.com"), serviceCfg(443))
	info := portOf(t, hostOf(t, res, "a.example.com"), 443).Service.TLS
	c := info.Certificate
	if c.Subject != "evil [2J name x" {
		t.Errorf("subject = %q", c.Subject)
	}
	if n := len([]rune(c.Issuer)); n != maxNameText+1 || !strings.HasSuffix(c.Issuer, "…") {
		t.Errorf("issuer has %d characters, want the cut at %d and a mark", n, maxNameText)
	}
	if c.NamesTotal != 4 || len(c.Names) != 4 {
		t.Fatalf("names = %d of %d", len(c.Names), c.NamesTotal)
	}
	for _, n := range c.Names {
		if len([]rune(n)) > maxNameText+1 {
			t.Errorf("a name of %d characters was kept", len([]rune(n)))
		}
		for _, r := range n {
			if r < ' ' || r == 0x7f || r == 0x202e {
				t.Errorf("a control or invisible character in %q", n)
			}
		}
	}
	if len([]rune(info.Problem)) != maxWhy+1 {
		t.Errorf("the reason has %d characters", len([]rune(info.Problem)))
	}
}

func TestAThousandNamesInACertificateAreCountedAndOnlyTheLimitIsKept(t *testing.T) {
	var names []string
	for i := range 5000 {
		names = append(names, fmt.Sprintf("h%d.example.com", i))
	}
	p := &fakeProber{banner: listening(map[int]string{443: ""}), handshake: tlsServer(testCert("a", names...), nil)}
	cfg := serviceCfg(443)
	cfg.MaxCertNames = 3
	res := detect(t, p, liveHosts("a.example.com"), cfg)
	c := portOf(t, hostOf(t, res, "a.example.com"), 443).Service.TLS.Certificate
	if c.NamesTotal != 5000 || strings.Join(c.Names, ",") != "h0.example.com,h1.example.com,h2.example.com" {
		t.Errorf("names = %v of %d", c.Names, c.NamesTotal)
	}
	// None named is asked about: a name on a certificate is a fact, not a lead for this run.
	for _, call := range p.all() {
		if call.host != "a.example.com" {
			t.Errorf("a name from a certificate was asked about: %v", call)
		}
	}
}

func TestACertificateWithoutACommonNameUsesTheOrganisationAndOtherwiseNothing(t *testing.T) {
	c := testCert("")
	c.Subject.Organization = []string{"Example Org", "second"}
	c.Issuer = pkix.Name{}
	p := &fakeProber{banner: listening(map[int]string{443: ""}), handshake: tlsServer(c, nil)}
	res := detect(t, p, liveHosts("a.example.com"), serviceCfg(443))
	got := portOf(t, hostOf(t, res, "a.example.com"), 443).Service.TLS.Certificate
	if got.Subject != "Example Org" || got.Issuer != "" || got.Names != nil || got.NamesTotal != 0 {
		t.Errorf("certificate = %+v", got)
	}
}

func TestAHandshakeToAnAddressHasNoServerName(t *testing.T) {
	p := &fakeProber{banner: listening(map[int]string{443: ""}), handshake: func(_ context.Context, host string, port int) (*transport.Handshake, error) {
		return &transport.Handshake{Addr: docAddr, Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_256_GCM_SHA384, PeerCertificates: []*x509.Certificate{testCert("x")}}, nil
	}}
	live := Result{Hosts: []Host{{Name: "192.0.2.5", State: StateLive, Origin: OriginWarrant}}}
	res := detect(t, p, live, serviceCfg(443))
	info := portOf(t, hostOf(t, res, "192.0.2.5"), 443).Service.TLS
	if info.ServerName != "" || info.CipherSuite != "TLS_AES_256_GCM_SHA384" {
		t.Errorf("tls = %+v", info)
	}
}

func TestTheTextOfAFailureIsCleanedAndBoundedInAPortToo(t *testing.T) {
	hostile := errors.New("dial tcp: " + strings.Repeat("x", 5000) + "\x1b[31m\r\nsecond line")
	p := &fakeProber{banner: func(context.Context, string, int) (*transport.Banner, error) { return nil, hostile }}
	res := detect(t, p, liveHosts("a.example.com"), serviceCfg(22, 80))
	for _, pr := range hostOf(t, res, "a.example.com").Ports {
		if len([]rune(pr.Why)) > maxWhy+1 || strings.ContainsAny(pr.Why, "\x1b\r\n") {
			t.Errorf("port %d: %q", pr.Port, pr.Why)
		}
	}
}

func TestACertificateDatesAreReportedInUTCWhateverZoneTheyAreWritten(t *testing.T) {
	zone := time.FixedZone("far", -7*3600)
	cert := testCert("a.example.com")
	cert.NotBefore = time.Date(2026, 1, 1, 0, 0, 0, 0, zone)
	cert.NotAfter = time.Date(2026, 4, 1, 0, 0, 0, 0, zone)
	p := &fakeProber{banner: listening(map[int]string{443: ""}), handshake: tlsServer(cert, nil)}
	res := detect(t, p, liveHosts("a.example.com"), serviceCfg(443))
	c := portOf(t, hostOf(t, res, "a.example.com"), 443).Service.TLS.Certificate
	if !c.NotBefore.Equal(cert.NotBefore) || !c.NotAfter.Equal(cert.NotAfter) || c.NotBefore.Location() != time.UTC || c.NotAfter.Location() != time.UTC {
		t.Errorf("dates = %v to %v", c.NotBefore, c.NotAfter)
	}
}

func TestThePortsOfAServiceRunAreOneToSixtyFiveThousandFiveHundredAndThirtyFive(t *testing.T) {
	for port, ok := range map[int]bool{0: false, 1: true, 65535: true, 65536: false, -1: false} {
		cfg := serviceCfg(port)
		_, err := DetectServices(t.Context(), &fakeProber{}, liveHosts("a.example.com"), cfg)
		if (err == nil) != ok {
			t.Errorf("port %d: err = %v, want accepted = %v", port, err, ok)
		}
	}
}

func TestANameThatHasNoAddressNowIsSaidToBeThatNotACloseNoAnswer(t *testing.T) {
	p := &fakeProber{banner: func(context.Context, string, int) (*transport.Banner, error) { return nil, transport.ErrNoSuchHost }}
	res := detect(t, p, liveHosts("a.example.com"), serviceCfg(22, 80))
	h := hostOf(t, res, "a.example.com")
	if got := portOf(t, h, 22); got.State != PortFailed || got.Why != "the name has no address now" {
		t.Errorf("a:22 = %+v", got)
	}
	if got := portOf(t, h, 80); got.State != PortNotChecked || !strings.Contains(got.Why, "ended at port 22: the name has no address now") {
		t.Errorf("a:80 = %+v", got)
	}
	if len(p.all()) != 1 {
		t.Errorf("calls = %v: a name with no address is not asked about again", p.all())
	}
}

func TestARefusalIsPassedOnInTheWordsOfTheTransportAndCleaned(t *testing.T) {
	why := fmt.Errorf("%w: %w", transport.ErrRefused, fmt.Errorf("warrant w-1: %w\x1b[2J", authz.ErrOutOfScope))
	p := &fakeProber{banner: func(context.Context, string, int) (*transport.Banner, error) { return nil, why }}
	res := detect(t, p, liveHosts("a.example.com"), serviceCfg(22))
	got := portOf(t, hostOf(t, res, "a.example.com"), 22)
	if got.State != PortRefused || strings.ContainsRune(got.Why, 0x1b) || !strings.Contains(got.Why, "warrant w-1") {
		t.Errorf("port = %+v", got)
	}
}

func TestACancelAtTheFirstAskOfANameLeavesItWithoutATimeAndSaysItWasNotReached(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := &fakeProber{banner: func(ctx context.Context, host string, port int) (*transport.Banner, error) {
		if host == "b.example.com" {
			cancel()
			return nil, ctx.Err()
		}
		return &transport.Banner{Addr: docAddr, Data: []byte("x")}, nil
	}}
	res, err := DetectServices(ctx, p, liveHosts("a.example.com", "b.example.com", "c.example.com"), serviceCfg(22, 80))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	b := hostOf(t, res, "b.example.com")
	if !b.CheckedAt.IsZero() {
		t.Errorf("b has a time (%v): none of its ports was reached", b.CheckedAt)
	}
	if got := portOf(t, b, 22); got.State != PortNotChecked || got.Why != whyStopped {
		t.Errorf("b:22 = %+v: the ask that was cut says the run was stopped while the name was checked", got)
	}
	if got := portOf(t, b, 80); got.State != PortNotChecked || got.Why != whyStopped {
		t.Errorf("b:80 = %+v", got)
	}
	// A name that was reached keeps its time; one that never started says so in its own words.
	if hostOf(t, res, "a.example.com").CheckedAt.IsZero() {
		t.Error("a has no time")
	}
	for _, pr := range hostOf(t, res, "c.example.com").Ports {
		if pr.State != PortNotChecked || pr.Why != "the run was stopped before this port was reached" {
			t.Errorf("c:%d = %+v", pr.Port, pr)
		}
	}
	if !hostOf(t, res, "c.example.com").CheckedAt.IsZero() {
		t.Error("c has a time")
	}
}

func TestPortsAfterTheEndOfTheRunInANameAlreadyStartedAreUnreached(t *testing.T) {
	// The run ends between two ports of one name: the first was read, the rest were
	// never reached, and each says so in the words of the run.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := &fakeProber{banner: func(context.Context, string, int) (*transport.Banner, error) {
		cancel() // the ask succeeds, and the context ends right after it
		return &transport.Banner{Addr: docAddr, Data: []byte("x")}, nil
	}}
	res, err := DetectServices(ctx, p, liveHosts("a.example.com"), serviceCfg(22, 80, 443))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	h := hostOf(t, res, "a.example.com")
	if portOf(t, h, 22).State != PortOpen || h.CheckedAt.IsZero() {
		t.Errorf("a = %+v", h)
	}
	for _, port := range []int{80, 443} {
		if got := portOf(t, h, port); got.State != PortNotChecked || got.Why != "the run was stopped before this port was reached" {
			t.Errorf("a:%d = %+v", port, got)
		}
	}
}

func TestARunThatFinishesIsNotAnErrorEvenIfTheContextEndedDuringTheLastAsk(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := &fakeProber{banner: func(context.Context, string, int) (*transport.Banner, error) {
		cancel()
		return &transport.Banner{Addr: docAddr, Data: []byte("x")}, nil
	}}
	res, err := DetectServices(ctx, p, liveHosts("a.example.com"), serviceCfg(22))
	if err != nil || res.Count(PortOpen) != 1 || res.Count(PortNotChecked) != 0 {
		t.Fatalf("err = %v result = %+v: every port was read", err, res)
	}
}

func TestTheWordsOfAnEndedNameAreBoundedWhateverTheErrorSaid(t *testing.T) {
	long := strings.Repeat("x", 5000) + "\x1b[31m\r\nsecond line"
	p := &fakeProber{banner: func(context.Context, string, int) (*transport.Banner, error) {
		return nil, fmt.Errorf("%w: %s", transport.ErrInvalidRequest, long)
	}}
	res := detect(t, p, liveHosts("a.example.com"), serviceCfg(22, 80, 443))
	for _, pr := range hostOf(t, res, "a.example.com").Ports {
		if len([]rune(pr.Why)) > maxWhy+1 || strings.ContainsAny(pr.Why, "\x1b\r\n") {
			t.Errorf("port %d: %d characters %q", pr.Port, len([]rune(pr.Why)), pr.Why[:min(len(pr.Why), 80)])
		}
	}
	if got := portOf(t, hostOf(t, res, "a.example.com"), 80); got.State != PortNotChecked || !strings.Contains(got.Why, "ended at port 22") {
		t.Errorf("a:80 = %+v", got)
	}
}
