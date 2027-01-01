package enum

import (
	"context"
	"crypto/tls"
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
	"github.com/comasz/tessera/internal/discovery"
	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

// The hosts and ports of a service result, written by hand. A port is open and
// silent, open and speaking, or shut.

// silentPort is an open port whose server said nothing; tlsSeen says that the
// service run then completed a TLS handshake on it. It also fills in what an
// offers run must not read (the address, a certificate), so a test can tell if it does.
func silentPort(port int, tlsSeen bool) PortResult {
	s := &Service{Addr: netip.MustParseAddr("192.0.2.211")}
	if tlsSeen {
		s.TLS = &TLSInfo{
			Addr: netip.MustParseAddr("192.0.2.212"), Version: "TLS 1.3", CipherSuite: "TLS_AES_128_GCM_SHA256",
			Trusted: true, ChainLength: 1,
			Certificate: &CertInfo{Subject: "a.example.com", Names: []string{"other.example.com"}, NamesTotal: 1},
		}
	}
	return PortResult{Port: port, State: PortOpen, Service: s}
}

// speakingPort is an open port whose server sent a greeting.
func speakingPort(port int, banner string) PortResult {
	return PortResult{Port: port, State: PortOpen, Service: &Service{
		Addr: netip.MustParseAddr("192.0.2.211"), Banner: banner, BannerBytes: len(banner),
	}}
}

// shutPort is a port nothing accepted a connection on.
func shutPort(port int) PortResult {
	return PortResult{Port: port, State: PortNoAnswer, Why: "nothing accepted a connection on this port"}
}

func hostWith(name string, ports ...PortResult) HostServices {
	return HostServices{Name: name, Origin: OriginDiscovered, Ports: ports}
}

func servicesOf(hosts ...HostServices) ServiceResult { return ServiceResult{Hosts: hosts} }

// tlsHosts is a service result in which every name has a TLS server on each port.
func tlsHosts(ports []int, names ...string) ServiceResult {
	var out []HostServices
	for _, n := range names {
		h := hostWith(n)
		for _, p := range ports {
			h.Ports = append(h.Ports, silentPort(p, true))
		}
		out = append(out, h)
	}
	return servicesOf(out...)
}

func offerCfg(offers ...string) OfferConfig {
	if len(offers) == 0 {
		offers = settings.KnownTLSOffers()
	}
	return OfferConfig{Offers: offers, MaxHosts: 100, Concurrency: 1, Now: func() time.Time { return fixedNow }}
}

func putOffers(t *testing.T, p OfferProber, svc ServiceResult, cfg OfferConfig) OffersResult {
	t.Helper()
	res, err := PutOffers(t.Context(), p, svc, cfg)
	if err != nil {
		t.Fatalf("PutOffers: %v", err)
	}
	return res
}

func offersHost(t testing.TB, r OffersResult, name string) HostOffers {
	t.Helper()
	for _, h := range r.Hosts {
		if h.Name == name {
			return h
		}
	}
	t.Fatalf("no host %q in the result", name)
	return HostOffers{}
}

func offersPort(t testing.TB, h HostOffers, port int) PortOffers {
	t.Helper()
	for _, p := range h.Ports {
		if p.Port == port {
			return p
		}
	}
	t.Fatalf("no port %d on %s", port, h.Name)
	return PortOffers{}
}

func offerOf(t testing.TB, p PortOffers, offer string) OfferResult {
	t.Helper()
	for _, o := range p.Offers {
		if o.Offer == offer {
			return o
		}
	}
	t.Fatalf("no offer %q on port %d", offer, p.Port)
	return OfferResult{}
}

// reply builds the transport's answer to an offer. A server that accepts has chosen
// a version and a cipher suite from what the offer held, as a real one must.
func reply(offer string, port int, answer transport.Answer) *transport.OfferResult {
	r := &transport.OfferResult{Offer: offer, Addr: docAddr, Port: uint16(port), Answer: answer} //nolint:gosec // test ports are small
	switch answer {
	case transport.AnswerAccepted:
		r.Version, r.CipherSuite = chosenFor[offer][0], chosenFor[offer][1]
	case transport.AnswerDeclinedByVersion:
		r.Named = namedBelow[offer]
	}
	return r
}

// answering is an offer function in which every offer is given the same answer.
func answering(answer transport.Answer) func(context.Context, string, int, string) (*transport.OfferResult, error) {
	return func(_ context.Context, _ string, port int, offer string) (*transport.OfferResult, error) {
		return reply(offer, port, answer), nil
	}
}

// answeringBy gives each offer the answer written for it, and a decline by an
// alert to the offers not listed.
func answeringBy(by map[string]transport.Answer) func(context.Context, string, int, string) (*transport.OfferResult, error) {
	return func(_ context.Context, _ string, port int, offer string) (*transport.OfferResult, error) {
		a, ok := by[offer]
		if !ok {
			a = transport.AnswerDeclinedByAlert
		}
		return reply(offer, port, a), nil
	}
}

func TestEveryOfferIsPutOnEachTLSPortInTheOrderOfTheSettings(t *testing.T) {
	p := &fakeProber{offer: answeringBy(map[string]transport.Answer{settings.TLSOffer12: transport.AnswerAccepted})}
	cfg := offerCfg(settings.TLSOffer13, settings.TLSOffer10, settings.TLSOffer12)
	res := putOffers(t, p, tlsHosts([]int{443, 8443}, "a.example.com"), cfg)

	want := []call{
		{kind: "offer", host: "a.example.com", port: 443, offer: settings.TLSOffer13},
		{kind: "offer", host: "a.example.com", port: 443, offer: settings.TLSOffer10},
		{kind: "offer", host: "a.example.com", port: 443, offer: settings.TLSOffer12},
		{kind: "offer", host: "a.example.com", port: 8443, offer: settings.TLSOffer13},
		{kind: "offer", host: "a.example.com", port: 8443, offer: settings.TLSOffer10},
		{kind: "offer", host: "a.example.com", port: 8443, offer: settings.TLSOffer12},
	}
	if got := p.all(); !slices.Equal(got, want) {
		t.Fatalf("asked %+v, want %+v", got, want)
	}
	if res.Offers != 6 || len(p.kinds("resolve"))+len(p.kinds("banner"))+len(p.kinds("handshake"))+len(p.kinds("page")) != 0 {
		t.Errorf("offers %d: an offers run asks nothing but offers", res.Offers)
	}
	h := offersHost(t, res, "a.example.com")
	if !h.CheckedAt.Equal(fixedNow) || h.Origin != OriginDiscovered || len(h.Ports) != 2 {
		t.Errorf("host = %+v", h)
	}
	for _, pr := range h.Ports {
		if !pr.TLSSeen || len(pr.Offers) != 3 {
			t.Fatalf("port = %+v", pr)
		}
		for i, name := range []string{settings.TLSOffer13, settings.TLSOffer10, settings.TLSOffer12} {
			if pr.Offers[i].Offer != name {
				t.Errorf("port %d offer %d is %s, want %s", pr.Port, i, pr.Offers[i].Offer, name)
			}
		}
		if offerOf(t, pr, settings.TLSOffer12).State != OfferAccepted || offerOf(t, pr, settings.TLSOffer10).State != OfferDeclinedByAlert {
			t.Errorf("port %d = %+v", pr.Port, pr)
		}
	}
}

func TestAnAnswerNoOfferCouldHaveGivenIsAFailureThatEndsNothing(t *testing.T) {
	// A server that was asked TLS 1.0 alone and says it chose TLS 1.3 gave no answer
	// to that offer. It says nothing about the next one, which is put as usual.
	p := &fakeProber{}
	p.offer = func(_ context.Context, _ string, port int, offer string) (*transport.OfferResult, error) {
		r := reply(offer, port, transport.AnswerAccepted)
		if offer == settings.TLSOffer10 {
			r.Version = tls.VersionTLS13
		}
		return r, nil
	}
	res := putOffers(t, p, tlsHosts([]int{443}, "a.example.com"), offerCfg(settings.TLSOffer10, settings.TLSOffer12))
	got := res.Hosts[0].Ports[0].Offers
	if got[0].State != OfferFailed || got[1].State != OfferAccepted || res.Offers != 2 || len(p.all()) != 2 {
		t.Errorf("offers = %+v, asked %d, calls %d: want a failure, then the next offer put and accepted", got, res.Offers, len(p.all()))
	}
}

func TestAnAcceptedGroupOfferThatReportsWhatTheOfferCannotGiveIsAFailure(t *testing.T) {
	// The group offer is TLS 1.3 with one key exchange group. An answer that says
	// the handshake was at an older version, or with a suite of an older version, is
	// not an answer to that offer and is not read as the server having taken the group.
	for name, c := range map[string]struct {
		version, suite uint16
		want           OfferState
	}{
		"TLS 1.3 and a suite of TLS 1.3": {tls.VersionTLS13, tls.TLS_AES_256_GCM_SHA384, OfferAccepted},
		"TLS 1.2":                        {tls.VersionTLS12, tls.TLS_AES_128_GCM_SHA256, OfferFailed},
		"TLS 1.2 and a suite of its own": {tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, OfferFailed},
		"TLS 1.3 and a suite of TLS 1.2": {tls.VersionTLS13, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, OfferFailed},
		"no version":                     {0, tls.TLS_AES_128_GCM_SHA256, OfferFailed},
	} {
		t.Run(name, func(t *testing.T) {
			p := &fakeProber{offer: func(_ context.Context, _ string, port int, offer string) (*transport.OfferResult, error) {
				r := reply(offer, port, transport.AnswerAccepted)
				r.Version, r.CipherSuite = c.version, c.suite
				return r, nil
			}}
			res := putOffers(t, p, tlsHosts([]int{443}, "a.example.com"), offerCfg(settings.TLSOfferX25519MLKEM768))
			o := res.Hosts[0].Ports[0].Offers[0]
			if o.State != c.want {
				t.Fatalf("%+v, want %s", o, c.want)
			}
			if c.want == OfferFailed && (o.Version != "" || o.CipherSuite != "" || o.Addr.IsValid() || o.Why == "") {
				t.Errorf("%+v: a failure holds no version, suite or address, and says why", o)
			}
		})
	}
}

func TestWhatAnAcceptedOfferCanReportIsFixedForEachOffer(t *testing.T) {
	// The versions a server can have chosen, offer by offer. A weak family is offered
	// at the three versions before TLS 1.3, which has none of those suites.
	old := []string{"TLS 1.0", "TLS 1.1", "TLS 1.2"}
	want := map[string][]string{
		settings.TLSOffer10:     {"TLS 1.0"},
		settings.TLSOffer11:     {"TLS 1.1"},
		settings.TLSOffer12:     {"TLS 1.2"},
		settings.TLSOffer13:     {"TLS 1.3"},
		settings.TLSOfferRC4:    old,
		settings.TLSOffer3DES:   old,
		settings.TLSOfferRSAKex: old,

		settings.TLSOfferX25519MLKEM768: {"TLS 1.3"},
	}
	if len(versionsOf) != len(want) || len(want) != len(settings.KnownTLSOffers()) {
		t.Fatalf("the table holds %d offers, the settings know %d", len(versionsOf), len(settings.KnownTLSOffers()))
	}
	for offer, vs := range want {
		for _, v := range []string{"TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3", "SSL 3.0", "", "tls 1.0"} {
			if got, fits := slices.Contains(versionsOf[offer], v), slices.Contains(vs, v); got != fits {
				t.Errorf("%s accepted at %q: table says %v, want %v", offer, v, got, fits)
			}
		}
	}

	// The suites, by name. Each family is told by its name, and a name that does not
	// begin as a suite's does fits no offer.
	const (
		rc4  = "TLS_ECDHE_RSA_WITH_RC4_128_SHA"
		des  = "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"
		rsa  = "TLS_RSA_WITH_AES_128_CBC_SHA"
		cbc  = "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"
		t13  = "TLS_AES_128_GCM_SHA256"
		t13b = "TLS_AES_256_GCM_SHA384"
		t13c = "TLS_CHACHA20_POLY1305_SHA256"
	)
	for _, c := range []struct {
		offer, suite string
		fits         bool
	}{
		{settings.TLSOffer10, cbc, true}, {settings.TLSOffer10, rc4, true}, {settings.TLSOffer10, t13, false},
		{settings.TLSOffer10, "ECDHE_RSA_WITH_AES_128_CBC_SHA", false}, {settings.TLSOffer10, "", false}, {settings.TLSOffer10, "0xBEEF", false},
		{settings.TLSOffer11, cbc, true}, {settings.TLSOffer11, t13b, false}, {settings.TLSOffer11, "AES", false},
		{settings.TLSOffer12, cbc, true}, {settings.TLSOffer12, t13c, false}, {settings.TLSOffer12, "AES", false},
		{settings.TLSOffer13, t13, true}, {settings.TLSOffer13, t13b, true}, {settings.TLSOffer13, t13c, true},
		{settings.TLSOffer13, cbc, false}, {settings.TLSOffer13, rc4, false}, {settings.TLSOffer13, "TLS_AES_128_GCM_SHA384", false}, {settings.TLSOffer13, "", false},
		{settings.TLSOfferX25519MLKEM768, t13, true}, {settings.TLSOfferX25519MLKEM768, t13b, true}, {settings.TLSOfferX25519MLKEM768, t13c, true},
		{settings.TLSOfferX25519MLKEM768, cbc, false}, {settings.TLSOfferX25519MLKEM768, rc4, false}, {settings.TLSOfferX25519MLKEM768, rsa, false},
		{settings.TLSOfferX25519MLKEM768, "TLS_AES_128_GCM_SHA384", false}, {settings.TLSOfferX25519MLKEM768, "", false},
		{settings.TLSOfferRC4, rc4, true}, {settings.TLSOfferRC4, "TLS_RSA_WITH_RC4_128_SHA", true}, {settings.TLSOfferRC4, des, false},
		{settings.TLSOfferRC4, cbc, false}, {settings.TLSOfferRC4, t13, false}, {settings.TLSOfferRC4, "ECDHE_RSA_WITH_RC4_128_SHA", false},
		{settings.TLSOfferRC4, "TLS_ECDHE_RSA_WITH_XRC4_128_SHA", false},
		{settings.TLSOffer3DES, des, true}, {settings.TLSOffer3DES, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", true}, {settings.TLSOffer3DES, rc4, false},
		{settings.TLSOffer3DES, cbc, false}, {settings.TLSOffer3DES, t13, false}, {settings.TLSOffer3DES, "ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", false},
		{settings.TLSOffer3DES, "TLS_RSA_WITH_X3DES_EDE_CBC_SHA", false},
		{settings.TLSOfferRSAKex, rsa, true}, {settings.TLSOfferRSAKex, "TLS_RSA_WITH_RC4_128_SHA", true}, {settings.TLSOfferRSAKex, cbc, false},
		{settings.TLSOfferRSAKex, des, false}, {settings.TLSOfferRSAKex, t13, false}, {settings.TLSOfferRSAKex, "RSA_WITH_AES_128_CBC_SHA", false},
	} {
		if got := suiteFits(c.offer, c.suite); got != c.fits {
			t.Errorf("suiteFits(%s, %q) = %v, want %v", c.offer, c.suite, got, c.fits)
		}
	}
}

func TestASuiteIsOfAFamilyOnlyForTheThreeWeakFamilyOffersAndByItsName(t *testing.T) {
	const (
		rc4rsa = "TLS_RSA_WITH_RC4_128_SHA"
		des    = "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"
		rsa    = "TLS_RSA_WITH_AES_128_CBC_SHA"
		gcm    = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
		t13    = "TLS_AES_128_GCM_SHA256"
	)
	families := []string{settings.TLSOfferRC4, settings.TLSOffer3DES, settings.TLSOfferRSAKex}
	for _, c := range []struct {
		suite string
		in    string // the families the suite belongs to, comma separated, in the order of the offers
	}{
		{rc4rsa, "suites-rc4,suites-rsa-kex"}, // one suite, two weaknesses
		{des, "suites-3des"},
		{"TLS_RSA_WITH_3DES_EDE_CBC_SHA", "suites-3des,suites-rsa-kex"},
		{"TLS_ECDHE_RSA_WITH_RC4_128_SHA", "suites-rc4"},
		{rsa, "suites-rsa-kex"},
		{gcm, ""}, {t13, ""}, {"", ""}, {"RSA_WITH_RC4_128_SHA", ""}, {"tls_rsa_with_rc4_128_sha", ""}, {"XTLS_RSA_WITH_AES_128_CBC_SHA", ""},
	} {
		var got []string
		for _, f := range families {
			if SuiteInFamily(f, c.suite) {
				got = append(got, f)
			}
		}
		if strings.Join(got, ",") != c.in {
			t.Errorf("%q is in families %q, want %q", c.suite, strings.Join(got, ","), c.in)
		}
		// The offer of a key exchange group is no family of weak suites: it says nothing
		// about a suite, whichever one the server chose.
		if SuiteInFamily(settings.TLSOfferX25519MLKEM768, c.suite) {
			t.Errorf("%q is taken for a weak family by the group offer", c.suite)
		}
		// The answer is the one the record is held to.
		for _, f := range families {
			if SuiteInFamily(f, c.suite) != suiteFits(f, c.suite) {
				t.Errorf("SuiteInFamily and suiteFits disagree for %s and %q", f, c.suite)
			}
		}
	}
	// A version offer is not a family, and neither is a name nobody knows, whichever
	// suite is asked about: suiteFits would take any ordinary suite for them.
	for _, offer := range append(slices.Clone(settings.KnownTLSOffers()[:4]), "", "suites-rc4 ", "SUITES-RC4", "suites-md5", "tls-1.4") {
		for _, suite := range []string{rc4rsa, des, rsa, gcm, t13} {
			if SuiteInFamily(offer, suite) {
				t.Errorf("%q is read as a family and holds %q", offer, suite)
			}
		}
	}
}

func TestAnAcceptedOfferSaysWhatTheServerChoseInWordsAndWhereItWasMade(t *testing.T) {
	p := &fakeProber{offer: func(_ context.Context, _ string, port int, offer string) (*transport.OfferResult, error) {
		r := reply(offer, port, transport.AnswerAccepted)
		r.Version, r.CipherSuite = tls.VersionTLS10, tls.TLS_RSA_WITH_RC4_128_SHA
		r.Addr = netip.MustParseAddr("::ffff:192.0.2.77").WithZone("en0")
		return r, nil
	}}
	res := putOffers(t, p, tlsHosts([]int{443}, "a.example.com"), offerCfg(settings.TLSOffer10))
	o := res.Hosts[0].Ports[0].Offers[0]
	if o.State != OfferAccepted || o.Version != "TLS 1.0" || o.CipherSuite != "TLS_RSA_WITH_RC4_128_SHA" || o.Why != "" {
		t.Fatalf("offer = %+v", o)
	}
	if o.Addr != netip.MustParseAddr("192.0.2.77") {
		t.Errorf("addr = %v: an address is kept unmapped and without the zone of an interface of this machine", o.Addr)
	}
	// A version or a suite the offer did not hold cannot have been chosen by a server
	// that was asked that offer: the answer is not read as an acceptance.
	for _, c := range []struct {
		name           string
		version, suite uint16
		fits           bool
	}{
		{"what the offer holds", tls.VersionTLS10, tls.TLS_RSA_WITH_RC4_128_SHA, true},
		{"numbers nobody knows", 0x7f7f, 0xbeef, false},
		{"a later version", tls.VersionTLS13, tls.TLS_RSA_WITH_RC4_128_SHA, false},
		{"a version the offer does not hold", tls.VersionTLS11, tls.TLS_RSA_WITH_RC4_128_SHA, false},
		{"a suite of TLS 1.3", tls.VersionTLS10, tls.TLS_AES_128_GCM_SHA256, false},
		{"a suite nobody names", tls.VersionTLS10, 0xbeef, false},
		{"no version and no suite", 0, 0, false},
	} {
		p.offer = func(_ context.Context, _ string, port int, offer string) (*transport.OfferResult, error) {
			r := reply(offer, port, transport.AnswerAccepted)
			r.Version, r.CipherSuite = c.version, c.suite
			return r, nil
		}
		res = putOffers(t, p, tlsHosts([]int{443}, "a.example.com"), offerCfg(settings.TLSOffer10))
		o := res.Hosts[0].Ports[0].Offers[0]
		switch {
		case c.fits && o.State != OfferAccepted:
			t.Errorf("%s: offer = %+v, want accepted", c.name, o)
		case !c.fits && (o.State != OfferFailed || o.Version != "" || o.CipherSuite != "" || o.Why == "" || o.Addr.IsValid()):
			t.Errorf("%s: offer = %+v, want failed with a reason, and no version, suite or address", c.name, o)
		}
	}
}

func TestADeclineByAnAlertAndADeclineByClosingAreToldApartAndCarryNoVersion(t *testing.T) {
	p := &fakeProber{offer: answeringBy(map[string]transport.Answer{
		settings.TLSOffer10: transport.AnswerDeclinedByAlert, settings.TLSOffer11: transport.AnswerDeclinedByClose,
	})}
	res := putOffers(t, p, tlsHosts([]int{443}, "a.example.com"), offerCfg(settings.TLSOffer10, settings.TLSOffer11))
	pr := res.Hosts[0].Ports[0]
	a, c := pr.Offers[0], pr.Offers[1]
	if a.State != OfferDeclinedByAlert || c.State != OfferDeclinedByClose {
		t.Fatalf("offers = %+v", pr.Offers)
	}
	for _, o := range pr.Offers {
		if o.Why != "" || o.Version != "" || o.CipherSuite != "" || o.Addr != docAddr {
			t.Errorf("%+v: a decline has no reason to give, no version and no suite, and was made at an address", o)
		}
	}
}

func TestADeclineByVersionIsItsOwnStateAndKeepsTheVersionTheServerNamedAndNothingNegotiated(t *testing.T) {
	// Every offer, against a server that names the version just below it and one
	// that names SSL 3.0, the lowest a server can name.
	for _, name := range []string{"below the offer", "SSL 3.0"} {
		t.Run(name, func(t *testing.T) {
			p := &fakeProber{offer: func(_ context.Context, _ string, port int, offer string) (*transport.OfferResult, error) {
				r := reply(offer, port, transport.AnswerDeclinedByVersion)
				if name == "SSL 3.0" {
					r.Named = 0x0300
				}
				return r, nil
			}}
			res := putOffers(t, p, tlsHosts([]int{443}, "a.example.com"), offerCfg())
			pr := res.Hosts[0].Ports[0]
			want := map[string]string{
				settings.TLSOffer10: "SSL 3.0", settings.TLSOffer11: "TLS 1.0", settings.TLSOffer12: "TLS 1.1", settings.TLSOffer13: "TLS 1.2",
				settings.TLSOfferRC4: "SSL 3.0", settings.TLSOffer3DES: "SSL 3.0", settings.TLSOfferRSAKex: "SSL 3.0",
				settings.TLSOfferX25519MLKEM768: "TLS 1.2",
			}
			if len(pr.Offers) != len(settings.KnownTLSOffers()) {
				t.Fatalf("%d offers", len(pr.Offers))
			}
			for _, o := range pr.Offers {
				named := want[o.Offer]
				if name == "SSL 3.0" {
					named = "SSL 3.0"
				}
				if o.State != OfferDeclinedByVersion || o.Named != named {
					t.Errorf("%s: %+v, want declined by version naming %s", o.Offer, o, named)
				}
				if o.Why != "" || o.Version != "" || o.CipherSuite != "" || o.Addr != docAddr {
					t.Errorf("%s: %+v: a decline has no reason, negotiated nothing, and was made at an address", o.Offer, o)
				}
			}
			if res.Count(OfferDeclinedByVersion) != len(pr.Offers) || res.Count(OfferAccepted) != 0 || res.Count(OfferDeclinedByAlert) != 0 {
				t.Errorf("counts: %d by version, %d accepted", res.Count(OfferDeclinedByVersion), res.Count(OfferAccepted))
			}
			if res.Offers != len(pr.Offers) || len(p.all()) != len(pr.Offers) {
				t.Errorf("%d offers counted, %d asked", res.Offers, len(p.all()))
			}
		})
	}
}

func TestAVersionAnOfferCouldNotHaveBeenDeclinedWithIsAFailureAndNotADecline(t *testing.T) {
	// A server that names a version at or above the lowest the offer held, a number
	// that is no version, or nothing, has not said it will speak something older.
	for _, c := range []struct {
		offer string
		named uint16
		fits  bool
	}{
		{settings.TLSOffer10, 0x0300, true},
		{settings.TLSOffer10, 0x0301, false},
		{settings.TLSOffer10, 0x0302, false},
		{settings.TLSOffer10, 0x0303, false},
		{settings.TLSOffer10, 0x0304, false},
		{settings.TLSOffer11, 0x0300, true},
		{settings.TLSOffer11, 0x0301, true},
		{settings.TLSOffer11, 0x0302, false},
		{settings.TLSOffer12, 0x0301, true},
		{settings.TLSOffer12, 0x0302, true},
		{settings.TLSOffer12, 0x0303, false},
		{settings.TLSOffer13, 0x0302, true},
		{settings.TLSOffer13, 0x0303, true},
		{settings.TLSOffer13, 0x0304, false},
		{settings.TLSOfferX25519MLKEM768, 0x0300, true},
		{settings.TLSOfferX25519MLKEM768, 0x0303, true},
		{settings.TLSOfferX25519MLKEM768, 0x0304, false},
		{settings.TLSOfferRC4, 0x0300, true},
		{settings.TLSOfferRC4, 0x0301, false},
		{settings.TLSOffer3DES, 0x0300, true},
		{settings.TLSOffer3DES, 0x0303, false},
		{settings.TLSOfferRSAKex, 0x0300, true},
		{settings.TLSOfferRSAKex, 0x0302, false},
		{settings.TLSOffer12, 0x02ff, false},
		{settings.TLSOffer12, 0x0000, false},
		{settings.TLSOffer12, 0x0200, false},
		{settings.TLSOffer12, 0x7a7a, false},
		{settings.TLSOffer12, 0xffff, false},
	} {
		p := &fakeProber{offer: func(_ context.Context, _ string, port int, offer string) (*transport.OfferResult, error) {
			r := reply(offer, port, transport.AnswerDeclinedByVersion)
			r.Named = c.named
			return r, nil
		}}
		res := putOffers(t, p, tlsHosts([]int{443}, "a.example.com"), offerCfg(c.offer))
		o := res.Hosts[0].Ports[0].Offers[0]
		switch {
		case c.fits && (o.State != OfferDeclinedByVersion || o.Named == ""):
			t.Errorf("%s naming %#04x: %+v, want a decline by version", c.offer, c.named, o)
		case !c.fits && (o.State != OfferFailed || o.Named != "" || o.Why == "" || o.Addr.IsValid() || o.Version != "" || o.CipherSuite != ""):
			t.Errorf("%s naming %#04x: %+v, want a failure with a reason and nothing else", c.offer, c.named, o)
		}
	}
}

func TestWhichVersionsAServerCanHaveNamedWhenItDeclinedAnOffer(t *testing.T) {
	// Written out here, offer by offer: a version is one a server can have named when
	// it is below the lowest the offer held.
	words := []string{"SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3", "", "TLS 1.9", "SSL 2.0", "tls 1.0", "TLS 1.0 ", "TLS 1.0\n"}
	want := map[string][]string{
		settings.TLSOffer10:             {"SSL 3.0"},
		settings.TLSOffer11:             {"SSL 3.0", "TLS 1.0"},
		settings.TLSOffer12:             {"SSL 3.0", "TLS 1.0", "TLS 1.1"},
		settings.TLSOffer13:             {"SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2"},
		settings.TLSOfferRC4:            {"SSL 3.0"},
		settings.TLSOffer3DES:           {"SSL 3.0"},
		settings.TLSOfferRSAKex:         {"SSL 3.0"},
		"tls-0.9":                       nil,
		settings.TLSOfferX25519MLKEM768: {"SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2"},
		"":                              nil,
	}
	for _, offer := range settings.KnownTLSOffers() {
		if _, ok := want[offer]; !ok {
			t.Errorf("no expectation for the offer %s", offer)
		}
	}
	for offer, fits := range want {
		for _, w := range words {
			if got, want := namedFits(offer, w), slices.Contains(fits, w); got != want {
				t.Errorf("namedFits(%q, %q) = %v, want %v", offer, w, got, want)
			}
		}
	}
}

func TestOnlyAnAcceptedOfferAnAlertOrANamedVersionShowsATLSServer(t *testing.T) {
	for state, want := range map[OfferState]bool{
		OfferAccepted: true, OfferDeclinedByAlert: true, OfferDeclinedByVersion: true,
		OfferDeclinedByClose: false, OfferNoAnswer: false, OfferRefused: false, OfferFailed: false, OfferNotChecked: false,
		"": false, "maybe": false,
	} {
		if got := showsTLS(state); got != want {
			t.Errorf("showsTLS(%q) = %v, want %v", state, got, want)
		}
	}
}

func TestAnErrorIsNeverReadAsADeclineAndTheNextOfferIsStillAsked(t *testing.T) {
	boom := errors.New("the server did not complete a TLS handshake: tls: first record does not look like a TLS handshake")
	for name, answer := range map[string]func(string, int) (*transport.OfferResult, error){
		"not TLS":                func(string, int) (*transport.OfferResult, error) { return nil, boom },
		"a timeout":              func(string, int) (*transport.OfferResult, error) { return nil, context.DeadlineExceeded },
		"no result and no error": func(string, int) (*transport.OfferResult, error) { return nil, nil },
		"a result nobody filled": func(o string, p int) (*transport.OfferResult, error) { return reply(o, p, transport.AnswerNone), nil },
		"an unknown answer":      func(o string, p int) (*transport.OfferResult, error) { return reply(o, p, transport.Answer(200)), nil },
		"an answer to another": func(_ string, p int) (*transport.OfferResult, error) {
			return reply("suites-rc4", p, transport.AnswerAccepted), nil
		},
		"an answer to the empty": func(_ string, p int) (*transport.OfferResult, error) {
			return reply("", p, transport.AnswerAccepted), nil
		},
		"a wrapped dial timeout": func(string, int) (*transport.OfferResult, error) {
			return nil, fmt.Errorf("dial: %w", context.DeadlineExceeded)
		},
		"an alert text as error": func(string, int) (*transport.OfferResult, error) {
			return nil, errors.New("remote error: tls: handshake failure")
		},
		"an empty (unknown) text": func(string, int) (*transport.OfferResult, error) { return nil, errors.New("") },
	} {
		t.Run(name, func(t *testing.T) {
			p := &fakeProber{offer: func(_ context.Context, _ string, port int, offer string) (*transport.OfferResult, error) {
				return answer(offer, port)
			}}
			// A port the service run found to be TLS: an unanswered offer does not end it.
			res := putOffers(t, p, tlsHosts([]int{443}, "a.example.com"), offerCfg(settings.TLSOffer10, settings.TLSOffer11, settings.TLSOffer12))
			if len(p.all()) != 3 {
				t.Fatalf("asked %d times, want each of the three offers once", len(p.all()))
			}
			for _, o := range res.Hosts[0].Ports[0].Offers {
				if o.State != OfferFailed || o.Why == "" || o.Version != "" || o.CipherSuite != "" || o.Addr.IsValid() {
					t.Errorf("offer = %+v, want failed with a reason and nothing else", o)
				}
			}
			if res.Count(OfferDeclinedByAlert)+res.Count(OfferDeclinedByClose)+res.Count(OfferAccepted) != 0 {
				t.Error("an error was read as an answer")
			}
		})
	}
}

func TestAnOfferToAPortNothingAcceptsOnEndsThatPortAndNotTheName(t *testing.T) {
	p := &fakeProber{offer: func(_ context.Context, _ string, port int, offer string) (*transport.OfferResult, error) {
		if port == 443 {
			return nil, errNoConnection
		}
		return reply(offer, port, transport.AnswerAccepted), nil
	}}
	res := putOffers(t, p, tlsHosts([]int{443, 8443}, "a.example.com"), offerCfg(settings.TLSOffer12, settings.TLSOffer13))
	h := offersHost(t, res, "a.example.com")
	first := offersPort(t, h, 443)
	if first.Offers[0].State != OfferNoAnswer || !strings.HasPrefix(first.Offers[0].Why, "nothing accepted a connection") {
		t.Errorf("443 first offer = %+v", first.Offers[0])
	}
	if o := first.Offers[1]; o.State != OfferNotChecked || !strings.Contains(o.Why, "ended at offer tls-1.2") {
		t.Errorf("443 second offer = %+v: the port is not asked again once nothing accepted", o)
	}
	for _, o := range offersPort(t, h, 8443).Offers {
		if o.State != OfferAccepted {
			t.Errorf("8443 = %+v: the next port is still asked", o)
		}
	}
	if got := len(p.all()); got != 3 {
		t.Errorf("asked %d times, want 3 (one on the closed port, two on the other)", got)
	}
}

func TestASilentPortThatWasNotSeenToBeTLSIsAskedOneOfferAndThenOnlyIfItAnsweredLikeATLSServer(t *testing.T) {
	boom := errors.New("the server did not complete a TLS handshake: tls: first record does not look like a TLS handshake")
	// How the words of the offer that was put start. The words about the port being
	// left alone are on the offers that were not put, not on the one that was.
	firstWhy := map[string]string{
		"it is not TLS":                      "the server did not answer this offer",
		"it said nothing before the timeout": "the server did not answer this offer",
		"nothing accepted a connection":      "nothing accepted a connection",
	}
	for _, c := range []struct {
		name     string
		first    func(offer string, port int) (*transport.OfferResult, error)
		goesOn   bool
		sayingIn string
	}{
		{"it accepted the offer", func(o string, p int) (*transport.OfferResult, error) {
			return reply(o, p, transport.AnswerAccepted), nil
		}, true, ""},
		{"it answered with an alert", func(o string, p int) (*transport.OfferResult, error) {
			return reply(o, p, transport.AnswerDeclinedByAlert), nil
		}, true, ""},
		{"it named a version below the offer", func(o string, p int) (*transport.OfferResult, error) {
			return reply(o, p, transport.AnswerDeclinedByVersion), nil
		}, true, ""},
		{"it closed the connection", func(o string, p int) (*transport.OfferResult, error) {
			return reply(o, p, transport.AnswerDeclinedByClose), nil
		}, false, "like a TLS server"},
		{"it is not TLS", func(string, int) (*transport.OfferResult, error) { return nil, boom }, false, "like a TLS server"},
		{"it said nothing before the timeout", func(string, int) (*transport.OfferResult, error) { return nil, context.DeadlineExceeded }, false, "like a TLS server"},
		{"nothing accepted a connection", func(string, int) (*transport.OfferResult, error) { return nil, errNoConnection }, false, "ended at offer"},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := &fakeProber{offer: func(_ context.Context, _ string, port int, offer string) (*transport.OfferResult, error) {
				if offer == settings.TLSOffer10 {
					return c.first(offer, port)
				}
				return reply(offer, port, transport.AnswerDeclinedByAlert), nil
			}}
			svc := servicesOf(hostWith("a.example.com", silentPort(80, false)))
			res := putOffers(t, p, svc, offerCfg(settings.TLSOffer10, settings.TLSOffer11, settings.TLSOffer12))
			pr := res.Hosts[0].Ports[0]
			if pr.TLSSeen {
				t.Fatal("the port was not seen to be TLS")
			}
			if c.goesOn {
				if len(p.all()) != 3 || res.Count(OfferNotChecked) != 0 {
					t.Errorf("asked %d times: a server that answered like a TLS server is asked every offer", len(p.all()))
				}
				return
			}
			if len(p.all()) != 1 {
				t.Fatalf("asked %d times, want one offer and no more", len(p.all()))
			}
			if got, want := pr.Offers[0].Why, firstWhy[c.name]; !strings.HasPrefix(got, want) || (want == "" && got != "") {
				t.Errorf("the offer that was put says %q, want words starting %q", got, want)
			}
			for _, o := range pr.Offers[1:] {
				if o.State != OfferNotChecked || !strings.Contains(o.Why, c.sayingIn) || !strings.Contains(o.Why, settings.TLSOffer10) {
					t.Errorf("offer = %+v, want not checked and saying why", o)
				}
			}
		})
	}
}

func TestAPortTheServiceRunSawTLSOnIsAskedEveryOfferWhateverTheFirstOneSaid(t *testing.T) {
	// The same answers that end a port nobody saw TLS on do not end one that was.
	for name, first := range map[string]func(string, int) (*transport.OfferResult, error){
		"closed": func(o string, p int) (*transport.OfferResult, error) {
			return reply(o, p, transport.AnswerDeclinedByClose), nil
		},
		"error":   func(string, int) (*transport.OfferResult, error) { return nil, errors.New("a timeout of some kind") },
		"nothing": func(string, int) (*transport.OfferResult, error) { return nil, nil },
	} {
		t.Run(name, func(t *testing.T) {
			p := &fakeProber{offer: func(_ context.Context, _ string, port int, offer string) (*transport.OfferResult, error) {
				if offer == settings.TLSOffer10 {
					return first(offer, port)
				}
				return reply(offer, port, transport.AnswerAccepted), nil
			}}
			res := putOffers(t, p, tlsHosts([]int{443}, "a.example.com"), offerCfg(settings.TLSOffer10, settings.TLSOffer11, settings.TLSOffer12))
			if len(p.all()) != 3 || res.Count(OfferAccepted) != 2 {
				t.Errorf("asked %d times, accepted %d", len(p.all()), res.Count(OfferAccepted))
			}
		})
	}
}

func TestOnlyOpenPortsWhoseServerStayedSilentAreAskedAbout(t *testing.T) {
	p := &fakeProber{offer: answering(transport.AnswerAccepted)}
	notChecked := PortResult{Port: 8080, State: PortNotChecked, Why: whyNotReached}
	refused := PortResult{Port: 8443, State: PortRefused, Why: "refused"}
	failed := PortResult{Port: 9443, State: PortFailed, Why: "failed"}
	// An open port the service run left without a Service, which no result of its
	// own does, and a server that spoke: neither is a server to put an offer to.
	bare := PortResult{Port: 2222, State: PortOpen}
	cutOnly := speakingPort(2525, "")
	cutOnly.Service.BannerCut = true
	// Results no step of this package makes, which a record read back or a caller
	// could hold, and which still must not draw an offer: a port that is not open
	// with a silent service attached, a server that sent a line break and nothing
	// printable (bytes, but no banner text), and text with no bytes behind it.
	notOpenButSilent := PortResult{Port: 8444, State: PortRefused, Why: "refused", Service: &Service{}}
	blankGreeting := PortResult{Port: 2626, State: PortOpen, Service: &Service{BannerBytes: 1}}
	textWithoutBytes := PortResult{Port: 2727, State: PortOpen, Service: &Service{Banner: "x"}}
	svc := servicesOf(hostWith("a.example.com",
		speakingPort(22, "SSH-2.0-x"), shutPort(25), silentPort(443, true), notChecked, refused, failed, bare, silentPort(993, false), cutOnly,
		notOpenButSilent, blankGreeting, textWithoutBytes,
		speakingPort(21, ""), // a banner of no bytes and no text is a silent server
	))
	// The last is open and silent, so it is asked, as is 443 and 993; the one that
	// says it was cut is not.
	res := putOffers(t, p, svc, offerCfg(settings.TLSOffer12))
	var got []int
	for _, c := range p.all() {
		got = append(got, c.port)
	}
	if !slices.Equal(got, []int{443, 993, 21}) {
		t.Errorf("ports asked = %v, want 443, 993 and 21 in the order of the result", got)
	}
	if res.NoPorts != 0 || res.BadPorts != 0 || len(res.Hosts[0].Ports) != 3 {
		t.Errorf("result = %+v", res)
	}
}

func TestANameWithNoPortToAskAboutIsCountedAndCostsNothingAgainstTheCap(t *testing.T) {
	p := &fakeProber{offer: answering(transport.AnswerAccepted)}
	svc := servicesOf(
		hostWith("quiet.example.com", shutPort(443)),
		hostWith("talker.example.com", speakingPort(22, "SSH-2.0-x")),
		hostWith("a.example.com", silentPort(443, true)),
		hostWith("b.example.com", silentPort(443, true)),
		hostWith("c.example.com", silentPort(443, true)),
	)
	cfg := offerCfg(settings.TLSOffer12)
	cfg.MaxHosts = 2
	res := putOffers(t, p, svc, cfg)
	if hostNamesOffers(res) != "a.example.com,b.example.com" || res.NoPorts != 2 || res.Cut != 1 {
		t.Errorf("hosts %s, no ports %d, cut %d", hostNamesOffers(res), res.NoPorts, res.Cut)
	}
	for _, c := range p.all() {
		if c.host == "c.example.com" || c.host == "quiet.example.com" || c.host == "talker.example.com" {
			t.Errorf("asked about %s", c.host)
		}
	}
}

func hostNamesOffers(r OffersResult) string {
	out := make([]string, len(r.Hosts))
	for i, h := range r.Hosts {
		out[i] = h.Name
	}
	return strings.Join(out, ",")
}

func TestEveryOfferIsForTheNameNeverForAnAddressTheServiceRunReported(t *testing.T) {
	p := &fakeProber{offer: answering(transport.AnswerAccepted)}
	svc := tlsHosts([]int{443}, "A.Example.COM.", "192.0.2.5", "::ffff:192.0.2.6")
	putOffers(t, p, svc, offerCfg(settings.TLSOffer12))
	var got []string
	for _, c := range p.all() {
		got = append(got, c.host)
		if c.port != 443 {
			t.Errorf("asked on port %d", c.port)
		}
	}
	if !slices.Equal(got, []string{"a.example.com", "192.0.2.5", "192.0.2.6"}) {
		t.Errorf("asked %v: the name as the run takes it, and an address only where the warrant lists one as the name", got)
	}
	for _, c := range p.all() {
		if strings.Contains(c.host, "192.0.2.21") {
			t.Errorf("asked about an address the service run reported: %s", c.host)
		}
	}
}

func TestTheNamesAndPortsOfAServiceResultAreCheckedAgain(t *testing.T) {
	p := &fakeProber{offer: answering(transport.AnswerAccepted)}
	svc := servicesOf(
		hostWith("a.example.com", silentPort(443, true), silentPort(443, false), silentPort(0, true), silentPort(65536, true), silentPort(-1, false), silentPort(8443, true)),
		hostWith("A.EXAMPLE.COM", silentPort(80, true)), // the same name again
		hostWith("a.example.com.", silentPort(80, true)),
		hostWith("bad name.example.com", silentPort(443, true)),
		hostWith("bad/name", silentPort(443, true)),
		hostWith("", silentPort(443, true)),
		hostWith("fe80::1%eth0", silentPort(443, true)),
		hostWith(strings.Repeat("a", 300)+".example.com", silentPort(443, true)),
		hostWith("b.example.com", silentPort(65535, true), silentPort(1, true)),
	)
	res := putOffers(t, p, svc, offerCfg(settings.TLSOffer12))
	if hostNamesOffers(res) != "a.example.com,b.example.com" || res.Invalid != 5 || res.BadPorts != 4 {
		t.Fatalf("hosts %s invalid %d bad ports %d", hostNamesOffers(res), res.Invalid, res.BadPorts)
	}
	var got []string
	for _, c := range p.all() {
		got = append(got, fmt.Sprintf("%s:%d", c.host, c.port))
	}
	if !slices.Equal(got, []string{"a.example.com:443", "a.example.com:8443", "b.example.com:65535", "b.example.com:1"}) {
		t.Errorf("asked %v", got)
	}
}

func TestTheOriginAndSourcesAreKeptAndJunkInThemIsNotBelieved(t *testing.T) {
	p := &fakeProber{offer: answering(transport.AnswerAccepted)}
	in := hostWith("a.example.com", silentPort(443, true))
	in.Origin = Origin("something else")
	in.Sources = []discovery.Source{discovery.SourceCT, discovery.Source("made up")}
	other := hostWith("b.example.com", silentPort(443, true))
	other.Origin = OriginWarrant
	res := putOffers(t, p, servicesOf(in, other), offerCfg(settings.TLSOffer12))
	a, b := offersHost(t, res, "a.example.com"), offersHost(t, res, "b.example.com")
	if a.Origin != OriginDiscovered || !slices.Equal(a.Sources, []discovery.Source{discovery.SourceCT}) || b.Origin != OriginWarrant {
		t.Errorf("a = %+v, b = %+v", a, b)
	}
	// The result does not share memory with what it was given.
	in.Sources[0] = discovery.SourcePassiveDNS
	if a.Sources[0] != discovery.SourceCT {
		t.Error("the result's sources are the input's")
	}
}

func TestARefusalAboutOneNameEndsThatNameAndTheOffersRunGoesOn(t *testing.T) {
	for name, reason := range map[string]error{
		"not in scope":           authz.ErrOutOfScope,
		"an address not allowed": fmt.Errorf("%w: 10.0.0.1 is a private address", authz.ErrAddressNotPermitted),
	} {
		t.Run(name, func(t *testing.T) {
			p := &fakeProber{offer: func(_ context.Context, host string, port int, offer string) (*transport.OfferResult, error) {
				if host == "b.example.com" {
					return nil, refusal(reason)
				}
				return reply(offer, port, transport.AnswerAccepted), nil
			}}
			res := putOffers(t, p, tlsHosts([]int{443, 8443}, "a.example.com", "b.example.com", "c.example.com"), offerCfg(settings.TLSOffer12, settings.TLSOffer13))
			b := offersHost(t, res, "b.example.com")
			if got := b.Ports[0].Offers[0]; got.State != OfferRefused || !strings.Contains(got.Why, "refused") {
				t.Fatalf("b:443 first = %+v", got)
			}
			if got := b.Ports[0].Offers[1]; got.State != OfferNotChecked || !strings.Contains(got.Why, "ended at port 443") || !strings.Contains(got.Why, "refused") {
				t.Errorf("b:443 second = %+v: it should say the check of the name ended and why", got)
			}
			for _, o := range b.Ports[1].Offers {
				if o.State != OfferNotChecked || !strings.Contains(o.Why, "ended at port 443") || !strings.Contains(o.Why, "refused") {
					t.Errorf("b:8443 = %+v: the ports after a refusal about the name are not asked, and say why", o)
				}
			}
			for _, n := range []string{"a.example.com", "c.example.com"} {
				if offersHost(t, res, n).Ports[1].Offers[1].State != OfferAccepted {
					t.Errorf("%s was not read through: the run should go on after a refusal about another name", n)
				}
			}
			asked := 0
			for _, c := range p.all() {
				if c.host == "b.example.com" {
					asked++
				}
			}
			if asked != 1 || b.CheckedAt.IsZero() {
				t.Errorf("b was asked %d times (want once) and has time %v", asked, b.CheckedAt)
			}
		})
	}
}

func TestARefusalAboutTheWholeRunStopsItAndSaysSoOnEveryOfferNotReached(t *testing.T) {
	for name, reason := range map[string]error{
		"warrant ended":    authz.ErrNotActive,
		"unknown warrant":  authz.ErrWarrantNotFound,
		"tier too high":    authz.ErrTierTooHigh,
		"needs approval":   authz.ErrNeedsApproval,
		"audit failed":     errors.New("refused because the decision could not be recorded: disk full"),
		"a reason unknown": errors.New("some reason a later version adds"),
	} {
		t.Run(name, func(t *testing.T) {
			p := &fakeProber{offer: func(_ context.Context, host string, port int, offer string) (*transport.OfferResult, error) {
				if host == "b.example.com" {
					return nil, refusal(reason)
				}
				return reply(offer, port, transport.AnswerAccepted), nil
			}}
			res, err := PutOffers(t.Context(), p, tlsHosts([]int{443}, "a.example.com", "b.example.com", "c.example.com", "d.example.com"), offerCfg(settings.TLSOffer12, settings.TLSOffer13))
			if !errors.Is(err, transport.ErrRefused) || !errors.Is(err, reason) {
				t.Fatalf("err = %v, want it to wrap the refusal and its reason", err)
			}
			if offersHost(t, res, "a.example.com").Ports[0].Offers[1].State != OfferAccepted {
				t.Error("a name before the refusal was read through")
			}
			if got := offersHost(t, res, "b.example.com").Ports[0].Offers[0]; got.State != OfferRefused {
				t.Errorf("b = %+v", got)
			}
			for _, n := range []string{"c.example.com", "d.example.com"} {
				for _, o := range offersHost(t, res, n).Ports[0].Offers {
					if o.State != OfferNotChecked || !strings.Contains(o.Why, "stopped") || !strings.Contains(o.Why, "refused") {
						t.Errorf("%s: %+v, not reached, and should say the run stopped and why", n, o)
					}
				}
			}
			for _, c := range p.all() {
				if c.host == "c.example.com" || c.host == "d.example.com" {
					t.Errorf("a name after the stop was asked about: %v", c)
				}
			}
			if len(p.all()) != 3 {
				t.Errorf("asked %d times, want two offers on a and one on b", len(p.all()))
			}
		})
	}
}

func TestTheRateLimitABadRequestAndAVanishedNameEndTheNameButNotTheOffersRun(t *testing.T) {
	for name, reason := range map[string]error{
		"rate limit":      transport.ErrRateLimited,
		"a bad request":   fmt.Errorf("%w: port 9 is not listed", transport.ErrInvalidRequest),
		"a vanished name": fmt.Errorf("gone.example.com: %w", transport.ErrNoSuchHost),
	} {
		t.Run(name, func(t *testing.T) {
			p := &fakeProber{offer: func(_ context.Context, host string, port int, offer string) (*transport.OfferResult, error) {
				if host == "b.example.com" {
					return nil, reason
				}
				return reply(offer, port, transport.AnswerAccepted), nil
			}}
			res := putOffers(t, p, tlsHosts([]int{443, 8443}, "a.example.com", "b.example.com", "c.example.com"), offerCfg(settings.TLSOffer12))
			b := offersHost(t, res, "b.example.com")
			if got := b.Ports[0].Offers[0]; got.State != OfferFailed || got.Why == "" {
				t.Errorf("b:443 = %+v", got)
			}
			if got := b.Ports[0].Offers[0]; name == "a vanished name" && got.Why != "the name has no address now" {
				t.Errorf("b:443 says %q, want the words for a name that has no address", got.Why)
			}
			if got := b.Ports[1].Offers[0]; got.State != OfferNotChecked || !strings.Contains(got.Why, "ended at port 443") {
				t.Errorf("b:8443 = %+v", got)
			}
			if offersHost(t, res, "c.example.com").Ports[1].Offers[0].State != OfferAccepted {
				t.Error("the run did not go on to the next name")
			}
		})
	}
}

func TestACancelledOffersRunKeepsWhatItHasAndSaysWhatItDidNot(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := &fakeProber{offer: answering(transport.AnswerAccepted)}
	p.enter = func(c call) {
		if c.host == "b.example.com" && c.offer == settings.TLSOffer12 {
			cancel()
		}
	}
	inner := p.offer
	p.offer = func(ctx context.Context, host string, port int, offer string) (*transport.OfferResult, error) {
		// An offer that sees the end of the context gives up, as the transport's does.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return inner(ctx, host, port, offer)
	}
	cfg := offerCfg(settings.TLSOffer10, settings.TLSOffer12, settings.TLSOffer13)
	res, err := PutOffers(ctx, p, tlsHosts([]int{443}, "a.example.com", "b.example.com", "c.example.com"), cfg)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if offersHost(t, res, "a.example.com").Ports[0].Offers[2].State != OfferAccepted {
		t.Error("what was found before the end stays")
	}
	b := offersHost(t, res, "b.example.com").Ports[0]
	if b.Offers[0].State != OfferAccepted || b.Offers[1].State != OfferNotChecked || b.Offers[2].State != OfferNotChecked {
		t.Errorf("b = %+v", b.Offers)
	}
	for _, o := range b.Offers[1:] {
		if !strings.Contains(o.Why, "stopped") {
			t.Errorf("b offer %+v does not say the run was stopped", o)
		}
	}
	for _, o := range offersHost(t, res, "c.example.com").Ports[0].Offers {
		if o.State != OfferNotChecked || !strings.Contains(o.Why, "stopped") {
			t.Errorf("c = %+v", o)
		}
	}
	if offersHost(t, res, "c.example.com").CheckedAt.IsZero() == false || offersHost(t, res, "b.example.com").CheckedAt.IsZero() {
		t.Error("a name that was reached has a time and one that was not has none")
	}
	for _, c := range p.all() {
		if c.host == "c.example.com" {
			t.Errorf("a name after the end was asked about: %v", c)
		}
	}
}

func TestAnOffersRunThatIsAlreadyCancelledAsksNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	p := &fakeProber{offer: answering(transport.AnswerAccepted)}
	res, err := PutOffers(ctx, p, tlsHosts([]int{443}, "a.example.com", "b.example.com"), offerCfg(settings.TLSOffer12))
	if !errors.Is(err, context.Canceled) || len(p.all()) != 0 {
		t.Fatalf("err = %v, calls = %v", err, p.all())
	}
	if res.Count(OfferNotChecked) != 2 || res.Offers != 0 {
		t.Errorf("result = %+v", res)
	}
	for _, h := range res.Hosts {
		if !h.CheckedAt.IsZero() {
			t.Errorf("%s has a time", h.Name)
		}
	}
}

func TestACancelDuringAnOfferLeavesItNotCheckedAndEndsTheName(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := &fakeProber{offer: func(ctx context.Context, _ string, _ int, _ string) (*transport.OfferResult, error) {
		cancel()
		return nil, ctx.Err()
	}}
	res, err := PutOffers(ctx, p, tlsHosts([]int{443, 8443}, "a.example.com"), offerCfg(settings.TLSOffer12, settings.TLSOffer13))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	for _, pr := range res.Hosts[0].Ports {
		for _, o := range pr.Offers {
			if o.State != OfferNotChecked || !strings.Contains(o.Why, "stopped") {
				t.Errorf("port %d = %+v", pr.Port, o)
			}
		}
	}
	if len(p.all()) != 1 {
		t.Errorf("asked %d times after the end", len(p.all()))
	}
}

func TestWhatEndedAPortBeforeTheRunWasStoppedIsNotRewrittenAsTheRunStopping(t *testing.T) {
	// The words on an offer say why it was not put. A port that nothing accepted a
	// connection on said so; a later end of the run does not take that away.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := &fakeProber{offer: func(ctx context.Context, _ string, port int, _ string) (*transport.OfferResult, error) {
		if port == 443 {
			return nil, errNoConnection
		}
		cancel()
		return nil, ctx.Err()
	}}
	res, err := PutOffers(ctx, p, tlsHosts([]int{443, 8443, 9443}, "a.example.com"), offerCfg(settings.TLSOffer12, settings.TLSOffer13))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	h := res.Hosts[0]
	if o := h.Ports[0].Offers[1]; o.State != OfferNotChecked || !strings.Contains(o.Why, "ended at offer tls-1.2") {
		t.Errorf("443 second offer = %+v: it was left because nothing accepted, and keeps saying so", o)
	}
	for _, pr := range h.Ports[1:] {
		for _, o := range pr.Offers {
			if o.State != OfferNotChecked || !strings.Contains(o.Why, "stopped") {
				t.Errorf("port %d offer = %+v, want not checked and the run stopped", pr.Port, o)
			}
		}
	}
}

func TestTheWordsThatEndANameQuoteTheOfferThatEndedItAndNotTheFirstOnThePort(t *testing.T) {
	p := &fakeProber{offer: func(_ context.Context, _ string, port int, offer string) (*transport.OfferResult, error) {
		if offer == settings.TLSOffer13 {
			return nil, refusal(authz.ErrOutOfScope)
		}
		return reply(offer, port, transport.AnswerAccepted), nil
	}}
	res := putOffers(t, p, tlsHosts([]int{443, 8443}, "a.example.com"), offerCfg(settings.TLSOffer12, settings.TLSOffer13))
	h := res.Hosts[0]
	if o := h.Ports[0].Offers[1]; o.State != OfferRefused {
		t.Fatalf("443 second offer = %+v", o)
	}
	for _, o := range h.Ports[1].Offers {
		if o.State != OfferNotChecked || !strings.Contains(o.Why, "ended at port 443") || !strings.Contains(o.Why, "refused") {
			t.Errorf("8443 offer = %+v: it should quote the refusal that ended the name, which was the second offer of 443", o)
		}
	}
}

func TestACancelBetweenTwoOffersOnOnePortStopsTheSecondAndKeepsTheFirst(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := &fakeProber{offer: func(_ context.Context, _ string, port int, offer string) (*transport.OfferResult, error) {
		cancel() // the first offer is answered, and the run is ended right after
		return reply(offer, port, transport.AnswerAccepted), nil
	}}
	res, err := PutOffers(ctx, p, tlsHosts([]int{443, 8443}, "a.example.com"), offerCfg(settings.TLSOffer12, settings.TLSOffer13))
	if !errors.Is(err, context.Canceled) || len(p.all()) != 1 {
		t.Fatalf("err = %v, asked %d times, want the context's error and one offer", err, len(p.all()))
	}
	h := res.Hosts[0]
	if h.Ports[0].Offers[0].State != OfferAccepted || h.CheckedAt.IsZero() {
		t.Errorf("what was answered before the end stays: %+v", h.Ports[0].Offers[0])
	}
	if o := h.Ports[0].Offers[1]; o.State != OfferNotChecked || o.Why != "the run was stopped before this offer was reached" {
		t.Errorf("second offer = %+v", o)
	}
	if o := h.Ports[1].Offers[0]; o.State != OfferNotChecked || o.Why != "the run was stopped before this offer was reached" {
		t.Errorf("next port = %+v", o)
	}
}

func TestACompletedOffersRunIsNotAnErrorEvenIfTheContextEndsRightAfter(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := &fakeProber{offer: func(_ context.Context, _ string, port int, offer string) (*transport.OfferResult, error) {
		cancel()
		return reply(offer, port, transport.AnswerAccepted), nil
	}}
	res, err := PutOffers(ctx, p, tlsHosts([]int{443}, "a.example.com"), offerCfg(settings.TLSOffer13))
	if err != nil || res.Count(OfferAccepted) != 1 {
		t.Errorf("err = %v, result = %+v", err, res)
	}
}

func TestTheOffersOfOnePortAndTheOffersOfOnePortAfterAnotherAreNeverAskedAtTheSameTime(t *testing.T) {
	// The names run side by side; the ports and offers of one name do not.
	p := &fakeProber{offer: answering(transport.AnswerAccepted)}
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
	inner := p.offer
	p.offer = func(ctx context.Context, host string, port int, offer string) (*transport.OfferResult, error) {
		defer func() { p.mu.Lock(); open[host]--; p.mu.Unlock() }()
		time.Sleep(time.Millisecond)
		return inner(ctx, host, port, offer)
	}
	cfg := offerCfg(settings.TLSOffer12, settings.TLSOffer13)
	cfg.Concurrency = 4
	res := putOffers(t, p, tlsHosts([]int{443, 8443}, names...), cfg)
	if len(bad) != 0 {
		t.Errorf("two offers to one name were open at once: %v", bad)
	}
	if res.Count(OfferAccepted) != 8*2*2 || p.peakOpen() > 4 {
		t.Errorf("accepted %d, peak %d", res.Count(OfferAccepted), p.peakOpen())
	}
	// On one name the order is the ports in the order of the result and, on each, the offers in order.
	var order []string
	for _, c := range p.all() {
		if c.host == "h0.example.com" {
			order = append(order, fmt.Sprintf("%d/%s", c.port, c.offer))
		}
	}
	if !slices.Equal(order, []string{"443/tls-1.2", "443/tls-1.3", "8443/tls-1.2", "8443/tls-1.3"}) {
		t.Errorf("h0 was asked %v", order)
	}
}

func TestTheWorstCaseOfAnOffersRunIsBoundedByTheLimits(t *testing.T) {
	var names []string
	for i := range 30 {
		names = append(names, fmt.Sprintf("h%02d.example.com", i))
	}
	p := &fakeProber{offer: answering(transport.AnswerDeclinedByClose)}
	cfg := offerCfg()
	cfg.MaxHosts, cfg.Concurrency = 10, 3
	res := putOffers(t, p, tlsHosts([]int{443, 465, 993}, names...), cfg)
	// 10 names x 3 ports x every offer there is, and not one more.
	want := 10 * 3 * len(settings.KnownTLSOffers())
	if want != 240 || res.Offers != want || len(p.all()) != want || p.peakOpen() > 3 || res.Cut != 20 {
		t.Errorf("offers %d calls %d peak %d cut %d", res.Offers, len(p.all()), p.peakOpen(), res.Cut)
	}
	for _, c := range p.all() {
		if c.kind != "offer" {
			t.Errorf("asked %s", c.kind)
		}
	}
}

func TestTheResultIsInTheOrderOfTheServiceResultWhateverFinishesFirst(t *testing.T) {
	p := &fakeProber{offer: answering(transport.AnswerAccepted)}
	p.enter = func(c call) {
		if c.host == "a.example.com" {
			time.Sleep(20 * time.Millisecond)
		}
	}
	cfg := offerCfg(settings.TLSOffer12)
	cfg.Concurrency = 3
	res := putOffers(t, p, tlsHosts([]int{443}, "a.example.com", "b.example.com", "c.example.com"), cfg)
	if hostNamesOffers(res) != "a.example.com,b.example.com,c.example.com" {
		t.Errorf("hosts = %s", hostNamesOffers(res))
	}
}

func TestTheTimeOfAnOffersCheckIsInUTCAndTheClockDefaultsToTheRealOne(t *testing.T) {
	zone := time.FixedZone("far", 5*3600)
	cfg := offerCfg(settings.TLSOffer12)
	cfg.Now = func() time.Time { return fixedNow.In(zone) }
	res := putOffers(t, &fakeProber{offer: answering(transport.AnswerAccepted)}, tlsHosts([]int{443}, "a.example.com"), cfg)
	if got := res.Hosts[0].CheckedAt; !got.Equal(fixedNow) || got.Location() != time.UTC {
		t.Errorf("CheckedAt = %v", got)
	}
	cfg.Now = nil
	before := time.Now()
	res = putOffers(t, &fakeProber{offer: answering(transport.AnswerAccepted)}, tlsHosts([]int{443}, "a.example.com"), cfg)
	if got := res.Hosts[0].CheckedAt; got.Before(before) || got.After(time.Now()) {
		t.Errorf("CheckedAt = %v with the real clock", got)
	}
}

func TestAnOffersRunNeedsAProberAndALimitOnEverythingAndOnlyKnownOffers(t *testing.T) {
	good := offerCfg(settings.TLSOffer12)
	svc := tlsHosts([]int{443}, "a.example.com")
	if _, err := PutOffers(t.Context(), nil, svc, good); err == nil {
		t.Error("a run without a prober was accepted")
	}
	p := &fakeProber{offer: answering(transport.AnswerAccepted)}
	for name, mutate := range map[string]func(*OfferConfig){
		"the zero value":      func(c *OfferConfig) { *c = OfferConfig{} },
		"no host limit":       func(c *OfferConfig) { c.MaxHosts = 0 },
		"a negative limit":    func(c *OfferConfig) { c.MaxHosts = -1 },
		"no concurrency":      func(c *OfferConfig) { c.Concurrency = 0 },
		"no offer":            func(c *OfferConfig) { c.Offers = nil },
		"an empty offer list": func(c *OfferConfig) { c.Offers = []string{} },
		"an unknown offer":    func(c *OfferConfig) { c.Offers = []string{"tls-0.9"} },
		"the right case only": func(c *OfferConfig) { c.Offers = []string{"TLS-1.2"} },
		"a padded name":       func(c *OfferConfig) { c.Offers = []string{"tls-1.2 "} },
		"an offer twice":      func(c *OfferConfig) { c.Offers = []string{settings.TLSOffer12, settings.TLSOffer12} },
		"too many offers": func(c *OfferConfig) {
			c.Offers = append(settings.KnownTLSOffers(), settings.TLSOffer12)
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := offerCfg(settings.TLSOffer12)
			mutate(&cfg)
			res, err := PutOffers(t.Context(), p, svc, cfg)
			if err == nil || len(res.Hosts) != 0 || len(p.all()) != 0 {
				t.Errorf("err = %v, hosts %d, calls %d: a bad configuration asks nothing", err, len(res.Hosts), len(p.all()))
			}
		})
	}
	// Every known offer, in the order the settings give them, is a valid run.
	cfg := offerCfg(settings.KnownTLSOffers()...)
	if err := cfg.validate(); err != nil {
		t.Errorf("every known offer: %v", err)
	}
}

func TestTheDefaultSettingsMakeAValidOffersRunAndAreNotShared(t *testing.T) {
	s := settings.Default()
	cfg := OfferConfigFrom(s.Enum, s.TCP)
	if err := cfg.validate(); err != nil {
		t.Fatalf("the defaults make no valid run: %v", err)
	}
	if !slices.Equal(cfg.Offers, settings.KnownTLSOffers()) || cfg.MaxHosts != s.Enum.MaxHosts || cfg.Concurrency != s.Enum.Concurrency {
		t.Errorf("config = %+v", cfg)
	}
	cfg.Offers[0] = "changed"
	if s.TCP.TLSOffers[0] == "changed" {
		t.Error("the config shares its list of offers with the settings")
	}
	// An operator who empties the list has turned the run off.
	s.TCP.TLSOffers = nil
	if err := OfferConfigFrom(s.Enum, s.TCP).validate(); err == nil || !strings.Contains(err.Error(), "tcp.tls_offers") {
		t.Errorf("err = %v, want a refusal that names the setting", err)
	}
}

func TestACallerChangingTheOffersDuringAnOffersRunChangesNothing(t *testing.T) {
	offers := []string{settings.TLSOffer12, settings.TLSOffer13}
	cfg := offerCfg(offers...)
	p := &fakeProber{offer: answering(transport.AnswerAccepted)}
	p.enter = func(call) { offers[1] = settings.TLSOffer10 }
	res := putOffers(t, p, tlsHosts([]int{443, 8443}, "a.example.com"), cfg)
	for _, c := range p.all() {
		if c.offer != settings.TLSOffer12 && c.offer != settings.TLSOffer13 {
			t.Errorf("asked offer %q", c.offer)
		}
	}
	if res.Hosts[0].Ports[1].Offers[1].Offer != settings.TLSOffer13 {
		t.Errorf("offers = %+v", res.Hosts[0].Ports[1].Offers)
	}
}

func TestAnEmptyServiceResultAsksNothing(t *testing.T) {
	p := &fakeProber{offer: answering(transport.AnswerAccepted)}
	res := putOffers(t, p, ServiceResult{}, offerCfg(settings.TLSOffer12))
	if len(res.Hosts) != 0 || len(p.all()) != 0 || res.Offers != 0 {
		t.Errorf("result = %+v", res)
	}
}

func TestAnOffersRunDoesNotChangeTheResultItWasGiven(t *testing.T) {
	build := func() ServiceResult {
		return servicesOf(
			hostWith("a.example.com", silentPort(443, true), speakingPort(22, "SSH-2.0-x"), silentPort(80, false)),
			hostWith("B.example.com.", silentPort(443, true)),
		)
	}
	in := build()
	putOffers(t, &fakeProber{offer: answering(transport.AnswerAccepted)}, in, offerCfg())
	if !reflect.DeepEqual(in, build()) {
		t.Error("the service result was changed by the run")
	}
}

func TestOfferCountsAddUpOverAllNamesAndPorts(t *testing.T) {
	p := &fakeProber{offer: answeringBy(map[string]transport.Answer{settings.TLSOffer10: transport.AnswerAccepted})}
	res := putOffers(t, p, tlsHosts([]int{443, 8443}, "a.example.com", "b.example.com"), offerCfg(settings.TLSOffer10, settings.TLSOffer11))
	if res.Count(OfferAccepted) != 4 || res.Count(OfferDeclinedByAlert) != 4 || res.Count(OfferFailed) != 0 || res.Offers != 8 {
		t.Errorf("accepted %d declined %d offers %d", res.Count(OfferAccepted), res.Count(OfferDeclinedByAlert), res.Offers)
	}
}

func TestTheTextOfAFailureIsCleanedAndBoundedWhatEverTheErrorSaid(t *testing.T) {
	marker := "ZQ9MARKER"
	hostile := "line one\r\nline two\x00\x1b[2J" + string(rune(0x202e)) + strings.Repeat(marker, 200) + "\xff\xfe"
	for name, err := range map[string]error{
		"a plain failure":  errors.New(hostile),
		"no connection":    fmt.Errorf("%w: %s", transport.ErrNoConnection, hostile),
		"a refusal":        refusal(errors.New(hostile)),
		"a bad request":    fmt.Errorf("%w: %s", transport.ErrInvalidRequest, hostile),
		"a rate limit too": fmt.Errorf("%w: %s", transport.ErrRateLimited, hostile),
	} {
		t.Run(name, func(t *testing.T) {
			p := &fakeProber{offer: func(context.Context, string, int, string) (*transport.OfferResult, error) { return nil, err }}
			res, _ := PutOffers(t.Context(), p, tlsHosts([]int{443, 8443}, "a.example.com"), offerCfg(settings.TLSOffer12, settings.TLSOffer13))
			for _, pr := range res.Hosts[0].Ports {
				for _, o := range pr.Offers {
					if o.Why != plain(o.Why) || len([]rune(o.Why)) > maxWhy+1 || strings.ContainsAny(o.Why, "\r\n\x00\x1b") {
						t.Errorf("port %d offer %s: why = %q", pr.Port, o.Offer, o.Why)
					}
				}
			}
		})
	}
}

func TestAnOffersRunReadsNothingTheServiceRunSaidAboutAnAddressOrACertificate(t *testing.T) {
	// The same ports, with every address and certificate field changed to
	// something else: the questions put and the answers kept are the same.
	svc := func(addr string, names ...string) ServiceResult {
		h := hostWith("a.example.com", silentPort(443, true), silentPort(80, false))
		for i := range h.Ports {
			h.Ports[i].Service.Addr = netip.MustParseAddr(addr)
			if tls := h.Ports[i].Service.TLS; tls != nil {
				tls.Addr = netip.MustParseAddr(addr)
				tls.Certificate.Names, tls.Certificate.NamesTotal = names, len(names)
				tls.Certificate.Subject = "someone.example.org"
			}
		}
		return servicesOf(h)
	}
	run := func(in ServiceResult) ([]call, OffersResult) {
		p := &fakeProber{offer: answering(transport.AnswerDeclinedByAlert)}
		res := putOffers(t, p, in, offerCfg(settings.TLSOffer12, settings.TLSOffer13))
		return p.all(), res
	}
	c1, r1 := run(svc("192.0.2.1", "x.example.com"))
	c2, r2 := run(svc("198.51.100.9", "y.example.com", "z.example.com"))
	if !slices.Equal(c1, c2) || !reflect.DeepEqual(r1, r2) {
		t.Errorf("the run changed with what the service run said about addresses and certificates:\n%+v\n%+v", c1, c2)
	}
}

func TestEachAnswerIsKeptOnTheRightOfferWhenSeveralNamesAreAskedAtOnce(t *testing.T) {
	// The answer depends on the name, the port and the offer, so a result that put one
	// in the wrong place would show.
	p := &fakeProber{offer: func(_ context.Context, host string, port int, offer string) (*transport.OfferResult, error) {
		n := int(host[1]-'0') + port + len(offer)
		if n%2 == 0 {
			return reply(offer, port, transport.AnswerAccepted), nil
		}
		return reply(offer, port, transport.AnswerDeclinedByClose), nil
	}}
	var names []string
	for i := range 6 {
		names = append(names, fmt.Sprintf("h%d.example.com", i))
	}
	cfg := offerCfg(settings.TLSOffer10, settings.TLSOffer13, settings.TLSOfferRSAKex)
	cfg.Concurrency = 6
	res := putOffers(t, p, tlsHosts([]int{443, 8443}, names...), cfg)
	var mu sync.Mutex
	mu.Lock()
	defer mu.Unlock()
	for _, h := range res.Hosts {
		for _, pr := range h.Ports {
			for _, o := range pr.Offers {
				n := int(h.Name[1]-'0') + pr.Port + len(o.Offer)
				want := OfferDeclinedByClose
				if n%2 == 0 {
					want = OfferAccepted
				}
				if o.State != want {
					t.Errorf("%s:%d %s = %s, want %s", h.Name, pr.Port, o.Offer, o.State, want)
				}
			}
		}
	}
}
