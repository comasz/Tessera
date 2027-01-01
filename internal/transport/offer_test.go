package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
)

// helloLog records what each client hello said, as the server saw it, so a test
// can prove what an offer put on the wire and not only what came back.
type helloLog struct {
	mu     sync.Mutex
	hellos []helloSeen
}

type helloSeen struct {
	versions []uint16
	suites   []uint16
	sni      string
}

func (h *helloLog) watch(c *tls.Config) {
	prev := c.GetConfigForClient
	c.GetConfigForClient = func(ch *tls.ClientHelloInfo) (*tls.Config, error) {
		h.mu.Lock()
		h.hellos = append(h.hellos, helloSeen{
			versions: slices.Clone(ch.SupportedVersions),
			suites:   slices.Clone(ch.CipherSuites),
			sni:      ch.ServerName,
		})
		h.mu.Unlock()
		if prev != nil {
			return prev(ch)
		}
		return nil, nil
	}
}

func (h *helloLog) all() []helloSeen {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.hellos)
}

// serverKinds are the TLS servers the offers are put to. Each says how the
// server is set up and which offers it must accept.
type serverKind struct {
	name  string
	setup func(c *tls.Config)
	// accepts lists the offers the server completes a handshake for; every other
	// offer must be declined with an alert.
	accepts map[string]bool
}

// suiteExistsIn says whether the tls package knows the suite in some version
// from lo to hi.
func suiteExistsIn(id, lo, hi uint16) bool {
	for _, list := range [][]*tls.CipherSuite{tls.CipherSuites(), tls.InsecureCipherSuites()} {
		for _, s := range list {
			if s.ID != id {
				continue
			}
			for _, v := range s.SupportedVersions {
				if v >= lo && v <= hi {
					return true
				}
			}
		}
	}
	return false
}

func allSuiteIDs() []uint16 {
	var ids []uint16
	for _, s := range tls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		ids = append(ids, s.ID)
	}
	return ids
}

var serverKinds = []serverKind{
	{
		name:    "a modern server (TLS 1.2 and 1.3, the default suites)",
		setup:   func(*tls.Config) {},
		accepts: map[string]bool{settings.TLSOffer12: true, settings.TLSOffer13: true, settings.TLSOfferX25519MLKEM768: true},
	},
	{
		name: "a server that still takes everything",
		setup: func(c *tls.Config) {
			c.MinVersion = tls.VersionTLS10
			c.CipherSuites = allSuiteIDs()
		},
		accepts: map[string]bool{
			settings.TLSOffer10: true, settings.TLSOffer11: true, settings.TLSOffer12: true, settings.TLSOffer13: true,
			settings.TLSOfferRC4: true, settings.TLSOffer3DES: true, settings.TLSOfferRSAKex: true,
			settings.TLSOfferX25519MLKEM768: true,
		},
	},
	{
		// The case a version offer with the default suites would get wrong: the
		// server speaks TLS 1.0, but only through RC4, which the default list
		// leaves out. It must still be found to accept TLS 1.0.
		name: "a TLS 1.0 server whose only suite is RC4",
		setup: func(c *tls.Config) {
			c.MinVersion, c.MaxVersion = tls.VersionTLS10, tls.VersionTLS10
			c.CipherSuites = []uint16{tls.TLS_RSA_WITH_RC4_128_SHA}
		},
		accepts: map[string]bool{settings.TLSOffer10: true, settings.TLSOfferRC4: true},
	},
	{
		name: "a TLS 1.1 server with a CBC suite and RSA key exchange",
		setup: func(c *tls.Config) {
			c.MinVersion, c.MaxVersion = tls.VersionTLS11, tls.VersionTLS11
			c.CipherSuites = []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA}
		},
		accepts: map[string]bool{settings.TLSOffer11: true, settings.TLSOfferRSAKex: true},
	},
	{
		name: "a TLS 1.2 server with only Triple DES",
		setup: func(c *tls.Config) {
			c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
			c.CipherSuites = []uint16{tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA}
		},
		accepts: map[string]bool{settings.TLSOffer12: true, settings.TLSOffer3DES: true},
	},
	{
		name: "a TLS 1.2 server with only RSA key exchange",
		setup: func(c *tls.Config) {
			c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
			c.CipherSuites = []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}
		},
		accepts: map[string]bool{settings.TLSOffer12: true, settings.TLSOfferRSAKex: true},
	},
	{
		name: "a TLS 1.3-only server",
		setup: func(c *tls.Config) {
			c.MinVersion = tls.VersionTLS13
		},
		accepts: map[string]bool{settings.TLSOffer13: true, settings.TLSOfferX25519MLKEM768: true},
	},
	{
		// A server that speaks TLS 1.3 but has no hybrid group: it completes a TLS 1.3
		// handshake with a client that offers X25519, and has nothing to agree on with
		// one that offers only the hybrid.
		name: "a TLS 1.3 server whose only group is X25519",
		setup: func(c *tls.Config) {
			c.MinVersion = tls.VersionTLS13
			c.CurvePreferences = []tls.CurveID{tls.X25519}
		},
		accepts: map[string]bool{settings.TLSOffer13: true},
	},
	{
		name: "a TLS 1.3 server whose only group is P-256",
		setup: func(c *tls.Config) {
			c.MinVersion = tls.VersionTLS13
			c.CurvePreferences = []tls.CurveID{tls.CurveP256}
		},
		accepts: map[string]bool{settings.TLSOffer13: true},
	},
	{
		name: "a TLS 1.3 server whose only group is the hybrid",
		setup: func(c *tls.Config) {
			c.MinVersion = tls.VersionTLS13
			c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
		},
		accepts: map[string]bool{settings.TLSOffer13: true, settings.TLSOfferX25519MLKEM768: true},
	},
}

func TestEveryOfferIsAnsweredTheWayTheServerIsSetUp(t *testing.T) {
	for _, sk := range serverKinds {
		t.Run(sk.name, func(t *testing.T) {
			e := newEnv(t, loopbackScope, authz.TierActiveSafe)
			srv := e.listenTLS(true, sk.setup)
			p := e.prober(authz.TierActiveSafe)

			for _, spec := range offerSpecs() {
				res, err := p.Offer(t.Context(), "127.0.0.1", srv.port, spec.name)
				if err != nil {
					t.Fatalf("%s: %v", spec.name, err)
				}
				if res.Offer != spec.name || int(res.Port) != srv.port || res.Addr.String() != "127.0.0.1" {
					t.Fatalf("%s: the answer says %q at %v:%d", spec.name, res.Offer, res.Addr, res.Port)
				}
				if want := sk.accepts[spec.name]; res.Accepted() != want {
					t.Errorf("%s: accepted = %v (%v), want %v", spec.name, res.Accepted(), res.Answer, want)
					continue
				}
				if !res.Accepted() {
					// A modern TLS stack says no with an alert, and says nothing
					// is negotiated.
					if res.Answer != AnswerDeclinedByAlert || res.Version != 0 || res.CipherSuite != 0 || res.Named != 0 ||
						res.VersionName() != "" || res.CipherSuiteName() != "" || res.NamedVersionName() != "" {
						t.Errorf("%s: declined as %+v, want an alert and nothing negotiated", spec.name, res)
					}
					continue
				}
				// Whatever was negotiated is within what the offer held.
				if res.Version < spec.min || res.Version > spec.max {
					t.Errorf("%s: negotiated %s, outside what was offered", spec.name, res.VersionName())
				}
				if res.Version < tls.VersionTLS13 && !slices.Contains(spec.suites, res.CipherSuite) {
					t.Errorf("%s: negotiated %s, which the offer did not hold", spec.name, res.CipherSuiteName())
				}
				if spec.min == spec.max && res.Version != spec.min {
					t.Errorf("%s: negotiated %s", spec.name, res.VersionName())
				}
				if res.VersionName() == "" || strings.HasPrefix(res.CipherSuiteName(), "0x") {
					t.Errorf("%s: names %q, %q", spec.name, res.VersionName(), res.CipherSuiteName())
				}
				// What was negotiated is not a version a server named instead.
				if res.Named != 0 || res.NamedVersionName() != "" {
					t.Errorf("%s: an accepted offer names a version: %#04x", spec.name, res.Named)
				}
			}
			srv.settle(t)
			if got := srv.received.Load(); got != 0 {
				t.Fatalf("%d bytes of application data were sent: an offer sends none", got)
			}
		})
	}
}

func TestAVersionOfferFindsATLS10ServerThatOnlyKnowsRC4(t *testing.T) {
	// The negotiated suite of an accepted version offer is part of the answer, so
	// a posture check can see that the old version came with a weak suite.
	e := newEnv(t, loopbackScope, authz.TierActiveSafe)
	srv := e.listenTLS(true, serverKinds[2].setup)
	res, err := e.prober(authz.TierActiveSafe).Offer(t.Context(), "127.0.0.1", srv.port, settings.TLSOffer10)
	if err != nil || !res.Accepted() {
		t.Fatalf("res %+v err %v", res, err)
	}
	if res.Version != tls.VersionTLS10 || res.CipherSuite != tls.TLS_RSA_WITH_RC4_128_SHA ||
		res.VersionName() != "TLS 1.0" || res.CipherSuiteName() != "TLS_RSA_WITH_RC4_128_SHA" {
		t.Fatalf("negotiated %s with %s", res.VersionName(), res.CipherSuiteName())
	}
}

func TestWhatAnOfferPutsOnTheWireIsExactlyTheOffer(t *testing.T) {
	// The server records the hello it received. It lists the versions and the
	// suites the offer holds and no others, whatever the server answered.
	e := newEnv(t, loopbackScope, authz.TierActiveSafe)
	var log helloLog
	srv := e.listenTLS(true, func(c *tls.Config) {
		c.MinVersion = tls.VersionTLS10
		c.CipherSuites = allSuiteIDs()
		log.watch(c)
	})
	p := e.prober(authz.TierActiveSafe)
	specs := offerSpecs()
	for _, spec := range specs {
		if _, err := p.Offer(t.Context(), "127.0.0.1", srv.port, spec.name); err != nil {
			t.Fatalf("%s: %v", spec.name, err)
		}
	}
	srv.settle(t)
	hellos := log.all()
	if len(hellos) != len(specs) {
		t.Fatalf("%d hellos for %d offers", len(hellos), len(specs))
	}
	for i, spec := range specs {
		h := hellos[i]
		var wantVersions []uint16
		for v := spec.max; v >= spec.min; v-- {
			wantVersions = append(wantVersions, v)
		}
		if !slices.Equal(h.versions, wantVersions) {
			t.Errorf("%s: versions offered %#x, want %#x", spec.name, h.versions, wantVersions)
		}
		// The TLS package leaves out of a hello the suites that do not exist in any
		// version it offers (a TLS 1.0 hello has no GCM suites).
		var wantSuites []uint16
		for _, id := range spec.suites {
			if suiteExistsIn(id, spec.min, spec.max) {
				wantSuites = append(wantSuites, id)
			}
		}
		if spec.max == tls.VersionTLS13 {
			// A TLS 1.3 client has no say in its suites: they are the package's.
			wantSuites = []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256}
		}
		got := slices.Clone(h.suites)
		slices.Sort(got)
		slices.Sort(wantSuites)
		if !slices.Equal(got, wantSuites) {
			t.Errorf("%s: suites offered %#x, want %#x", spec.name, got, wantSuites)
		}
		if h.sni != "" {
			t.Errorf("%s: a server name %q was sent for an address", spec.name, h.sni)
		}
	}
}

func TestAnOfferToANameSendsTheNameAsTheServerName(t *testing.T) {
	e := newEnv(t, []string{"app.example.com", "127.0.0.1"}, authz.TierActiveSafe,
		withDNS(map[string]string{"app.example.com": "127.0.0.1"}))
	var log helloLog
	srv := e.listenTLS(true, log.watch)
	for _, host := range []string{"app.example.com", "app.example.com."} {
		if _, err := e.prober(authz.TierActiveSafe).Offer(t.Context(), host, srv.port, settings.TLSOffer12); err != nil {
			t.Fatalf("%s: %v", host, err)
		}
	}
	hellos := log.all()
	if len(hellos) != 2 || hellos[0].sni != "app.example.com" || hellos[1].sni != "app.example.com" {
		t.Fatalf("server names sent: %+v", hellos)
	}
}

func TestEachOfferIsOneConnectionAndOneRecordWhetherAcceptedOrNot(t *testing.T) {
	e := newEnv(t, loopbackScope, authz.TierActiveSafe)
	srv := e.listenTLS(true, nil) // a modern server: some are accepted, some are not
	p := e.prober(authz.TierActiveSafe)
	var accepted int
	for i, spec := range offerSpecs() {
		res, err := p.Offer(t.Context(), "127.0.0.1", srv.port, spec.name)
		if err != nil {
			t.Fatal(err)
		}
		if res.Accepted() {
			accepted++
		}
		srv.settle(t)
		if got := srv.accepted.Load(); got != int64(i+1) {
			t.Fatalf("after offer %d the server has %d connections", i+1, got)
		}
		recs := e.records()
		if len(recs) != i+1 {
			t.Fatalf("after offer %d there are %d records", i+1, len(recs))
		}
		r := recs[i].Entry
		wantDetail := "TLS offer " + spec.name + " on port " + itoa(srv.port) + ": " + spec.what
		if r.Action != "tls-offer" || r.Outcome != authz.OutcomeAllowed || r.Tier != "active-safe" ||
			r.WarrantID != "w-1" || r.RunID != "run-1" || r.Target != "127.0.0.1" || r.Detail != wantDetail {
			t.Fatalf("record %d: %+v, want detail %q", i, r, wantDetail)
		}
	}
	if accepted != 3 {
		t.Fatalf("a modern server accepted %d of the offers, want 3 (TLS 1.2, TLS 1.3 and the hybrid group)", accepted)
	}
	// The label other code reads the log by is the one the door writes.
	if action := ActionOffer; action != "tls-offer" {
		t.Fatalf("ActionOffer = %q", action)
	}
}

func TestAnOfferTheTransportDoesNotKnowOrTheSettingsDoNotListIsRefusedBeforeAnything(t *testing.T) {
	long := strings.Repeat("a", 5000)
	for name, offer := range map[string]string{
		"empty":                 "",
		"another case":          "TLS-1.2",
		"a trailing space":      "tls-1.2 ",
		"a leading space":       " tls-1.2",
		"a line break":          "tls-1.2\n",
		"a NUL":                 "tls-1.2\x00",
		"a version that is not": "tls-1.4",
		"SSL 3.0":               "ssl-3.0",
		"two names":             "tls-1.2,tls-1.3",
		"a path":                "../tls-1.2",
		"a version as a number": "0x0303",
		"something long":        long,
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, loopbackScope, authz.TierActiveSafe)
			srv := e.listenTLS(true, nil)
			res, err := e.prober(authz.TierActiveSafe).Offer(t.Context(), "127.0.0.1", srv.port, offer)
			if res != nil || !errors.Is(err, ErrInvalidRequest) || errors.Is(err, ErrRefused) {
				t.Fatalf("res %v err %v, want an invalid request", res, err)
			}
			if !strings.Contains(err.Error(), "is not a TLS offer") || len(err.Error()) > 400 {
				t.Fatalf("err (%d bytes) = %v", len(err.Error()), err)
			}
			if srv.accepted.Load() != 0 || len(e.records()) != 0 || len(e.resolver.Calls()) != 0 {
				t.Fatal("an offer that cannot be made reached the network, a resolver or the audit log")
			}
		})
	}
}

func TestAnOfferTheOperatorHasNotListedIsNotAsked(t *testing.T) {
	for name, listed := range map[string][]string{
		"only 1.2":   {settings.TLSOffer12},
		"none":       {},
		"no 1.2":     {settings.TLSOffer10, settings.TLSOffer13},
		"only weak":  {settings.TLSOfferRC4, settings.TLSOffer3DES},
		"just 1.0":   {settings.TLSOffer10},
		"all but 12": {settings.TLSOffer10, settings.TLSOffer11, settings.TLSOffer13, settings.TLSOfferRC4, settings.TLSOffer3DES, settings.TLSOfferRSAKex},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, loopbackScope, authz.TierActiveSafe,
				withSettings(func(s *settings.Settings) { s.TCP.TLSOffers = listed }))
			srv := e.listenTLS(true, func(c *tls.Config) {
				c.MinVersion = tls.VersionTLS10
				c.CipherSuites = allSuiteIDs()
			})
			p := e.prober(authz.TierActiveSafe)
			var asked int64
			for _, spec := range offerSpecs() {
				res, err := p.Offer(t.Context(), "127.0.0.1", srv.port, spec.name)
				if slices.Contains(listed, spec.name) {
					if err != nil || !res.Accepted() {
						t.Fatalf("%s is listed and was not answered: %v %v", spec.name, res, err)
					}
					asked++
					continue
				}
				if res != nil || !errors.Is(err, ErrInvalidRequest) || !strings.Contains(err.Error(), "tcp.tls_offers") {
					t.Fatalf("%s is not listed: res %v err %v", spec.name, res, err)
				}
			}
			srv.settle(t)
			if srv.accepted.Load() != asked || int64(len(e.records())) != asked {
				t.Fatalf("%d connections and %d records for %d offers asked", srv.accepted.Load(), len(e.records()), asked)
			}
		})
	}
}

func TestChangingTheSettingsAfterTheLayerIsBuiltDoesNotWidenTheOffers(t *testing.T) {
	// The layer copies the list. A caller that kept the slice it passed in cannot
	// switch an offer on by writing to it.
	listed := []string{settings.TLSOffer12}
	e := newEnv(t, loopbackScope, authz.TierActiveSafe,
		withSettings(func(s *settings.Settings) { s.TCP.TLSOffers = listed }))
	srv := e.listenTLS(true, func(c *tls.Config) { c.MinVersion = tls.VersionTLS10; c.CipherSuites = allSuiteIDs() })
	listed[0] = settings.TLSOffer10

	p := e.prober(authz.TierActiveSafe)
	if _, err := p.Offer(t.Context(), "127.0.0.1", srv.port, settings.TLSOffer10); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("an offer switched on after the layer was built was asked: %v", err)
	}
	if res, err := p.Offer(t.Context(), "127.0.0.1", srv.port, settings.TLSOffer12); err != nil || !res.Accepted() {
		t.Fatalf("the offer that was listed when the layer was built: %v %v", res, err)
	}
}

func TestACallerCannotChangeWhatAnOfferHolds(t *testing.T) {
	// The list is built afresh every time, so a change to one copy is gone.
	first := offerSpecs()
	for i := range first {
		first[i].name, first[i].min, first[i].max, first[i].what = "x", 0, 0, "x"
		for j := range first[i].suites {
			first[i].suites[j] = 0
		}
	}
	for i, spec := range offerSpecs() {
		if spec.name != settings.KnownTLSOffers()[i] || spec.max == 0 || spec.what == "x" || slices.Contains(spec.suites, 0) {
			t.Fatalf("offer %d was changed through an earlier copy: %+v", i, spec)
		}
	}
}

// What a server that is not willing says, and how it says it.

// readHello reads one TLS record from the client, which is its hello.
func readHello(c net.Conn) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return
	}
	body := make([]byte, int(hdr[3])<<8|int(hdr[4]))
	_, _ = io.ReadFull(c, body)
}

// alertsWith reads the hello and answers with a fatal TLS alert.
func alertsWith(code byte) func(net.Conn, *rawServer) {
	return func(c net.Conn, s *rawServer) {
		readHello(c)
		_, _ = c.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, code})
		s.drain(c)
	}
}

func TestOnlyAnAlertThatSaysTheServerCannotAgreeIsADecline(t *testing.T) {
	const (
		closeNotify         = 0
		unexpectedMessage   = 10
		handshakeFailure    = 40
		illegalParameter    = 47
		decodeError         = 50
		protocolVersion     = 70
		insufficientSecure  = 71
		internalError       = 80
		inappropriateFallbk = 86
		missingExtension    = 109
		unrecognizedName    = 112
		noApplicationProto  = 120
	)
	for name, tc := range map[string]struct {
		code byte
		want Answer // AnswerNone: the offer was not answered, an error
	}{
		"handshake failure":                {handshakeFailure, AnswerDeclinedByAlert},
		"protocol version":                 {protocolVersion, AnswerDeclinedByAlert},
		"insufficient security":            {insufficientSecure, AnswerDeclinedByAlert},
		"unexpected message":               {unexpectedMessage, AnswerNone},
		"illegal parameter":                {illegalParameter, AnswerNone},
		"decode error":                     {decodeError, AnswerNone},
		"internal error":                   {internalError, AnswerNone},
		"inappropriate fallback":           {inappropriateFallbk, AnswerNone},
		"missing extension":                {missingExtension, AnswerNone},
		"a name it does not know":          {unrecognizedName, AnswerNone},
		"no application protocol":          {noApplicationProto, AnswerNone},
		"an alert nobody assigned":         {250, AnswerNone},
		"a close notice is a close":        {closeNotify, AnswerDeclinedByClose},
		"neighbour below handshake fail":   {handshakeFailure - 1, AnswerNone},
		"neighbour above handshake fail":   {handshakeFailure + 1, AnswerNone},
		"neighbour below protocol version": {protocolVersion - 1, AnswerNone},
		"neighbour above insufficient":     {insufficientSecure + 1, AnswerNone},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, loopbackScope, authz.TierActiveSafe)
			srv := e.listenRaw(alertsWith(tc.code))
			res, err := e.prober(authz.TierActiveSafe).Offer(t.Context(), "127.0.0.1", srv.port, settings.TLSOffer12)
			srv.settle(t)
			if tc.want == AnswerNone {
				if res != nil || err == nil || errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "did not complete a TLS handshake") {
					t.Fatalf("res %v err %v, want an error: the offer was not answered", res, err)
				}
			} else if err != nil || res.Answer != tc.want || res.Accepted() {
				t.Fatalf("res %+v err %v, want %v", res, err, tc.want)
			}
			// The connection was made and decided, so it is recorded either way.
			if recs := e.records(); len(recs) != 1 || recs[0].Entry.Outcome != authz.OutcomeAllowed {
				t.Fatalf("records: %+v", recs)
			}
		})
	}
}

func TestEveryAlertNumberIsJudgedByTheSameRule(t *testing.T) {
	// One server answers each connection with the next alert number, so every
	// number from 0 to 255 is put through the real handshake. Only 40, 70 and 71
	// (RFC 8446 section 6: handshake_failure, protocol_version,
	// insufficient_security) are a server saying it cannot agree, and 0 is a close.
	e := newEnv(t, loopbackScope, authz.TierActiveSafe)
	var mu sync.Mutex
	var next byte
	srv := e.listenRaw(func(c net.Conn, s *rawServer) {
		mu.Lock()
		code := next
		next++
		mu.Unlock()
		alertsWith(code)(c, s)
	})
	p := e.prober(authz.TierActiveSafe)
	for code := range 256 {
		res, err := p.Offer(t.Context(), "127.0.0.1", srv.port, settings.TLSOffer12)
		switch code {
		case 40, 70, 71:
			if err != nil || res.Answer != AnswerDeclinedByAlert {
				t.Errorf("alert %d: res %+v err %v, want a decline by alert", code, res, err)
			}
		case 0:
			if err != nil || res.Answer != AnswerDeclinedByClose {
				t.Errorf("alert %d: res %+v err %v, want a decline by closing", code, res, err)
			}
		default:
			if err == nil || res != nil {
				t.Errorf("alert %d: res %+v err %v, want an error", code, res, err)
			}
		}
	}
	srv.settle(t)
	if got := len(e.records()); got != 256 {
		t.Fatalf("%d records for 256 offers", got)
	}
}

func TestAServerThatEndsTheConnectionDeclinesByClosing(t *testing.T) {
	resets := func(c net.Conn, _ *rawServer) {
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetLinger(0) // closing now sends a reset, not a close
		}
	}
	for name, handler := range map[string]func(net.Conn, *rawServer){
		"closes at once":         func(net.Conn, *rawServer) {},
		"closes after the hello": func(c net.Conn, _ *rawServer) { readHello(c) },
		"resets at once":         resets,
		"resets after the hello": func(c net.Conn, s *rawServer) { readHello(c); resets(c, s) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, loopbackScope, authz.TierActiveSafe)
			srv := e.listenRaw(handler)
			p := e.prober(authz.TierActiveSafe)
			// Every shape of offer meets the same ending, including a TLS 1.3 one,
			// which the TLS package may report as a failed write.
			for _, spec := range offerSpecs() {
				res, err := p.Offer(t.Context(), "127.0.0.1", srv.port, spec.name)
				if err != nil || res.Answer != AnswerDeclinedByClose || res.Accepted() || res.Version != 0 {
					t.Fatalf("%s: res %+v err %v, want a decline by closing", spec.name, res, err)
				}
			}
		})
	}
}

// resetDial is what the dial of one address says when the server accepted the
// connection and reset it before the dial returned.
func resetDial(address string) error {
	return &net.OpError{Op: "dial", Net: "tcp", Addr: net.TCPAddrFromAddrPort(netip.MustParseAddrPort(address)),
		Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNRESET}}
}

// textAddr is a network address that says itself exactly as it was given, so that a
// form a net.TCPAddr would write another way (an IPv4 address in its IPv6 form) can
// be tried.
type textAddr string

func (a textAddr) Network() string { return "tcp" }
func (a textAddr) String() string  { return string(a) }

func TestAResetWhileTheConnectionIsOpenedIsToldFromAClosedPortAndFromARefusal(t *testing.T) {
	closedPort := &net.OpError{Op: "dial", Net: "tcp", Addr: net.TCPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.7:443")),
		Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}}
	for name, tc := range map[string]struct {
		err  error
		want string // the address that reset, or "" for none
	}{
		"a reset by the server":           {resetDial("192.0.2.7:443"), "192.0.2.7:443"},
		"the same, wrapped by the caller": {fmt.Errorf("wrapped: %w", resetDial("192.0.2.7:443")), "192.0.2.7:443"},
		"an address in its mapped form": {&net.OpError{Op: "dial", Net: "tcp", Addr: textAddr("[::ffff:192.0.2.7]:443"),
			Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNRESET}}, "192.0.2.7:443"},
		"an IPv6 address":                              {resetDial("[2001:db8::7]:8443"), "[2001:db8::7]:8443"},
		"a closed port, then a reset":                  {errors.Join(closedPort, resetDial("192.0.2.8:443")), "192.0.2.8:443"},
		"two resets: the first is the one":             {errors.Join(resetDial("192.0.2.7:443"), resetDial("192.0.2.8:443")), "192.0.2.7:443"},
		"a closed port":                                {closedPort, ""},
		"a reset on a read, which is not a dial":       {&net.OpError{Op: "read", Net: "tcp", Addr: net.TCPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.7:443")), Err: syscall.ECONNRESET}, ""},
		"a reset that names no address":                {&net.OpError{Op: "dial", Net: "tcp", Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNRESET}}, ""},
		"a reset of another kind of error":             {fmt.Errorf("dial tcp 192.0.2.7:443: %w", syscall.ECONNRESET), ""},
		"a refusal that holds a reset":                 {refusal(resetDial("192.0.2.7:443")), ""},
		"a refusal of one address, a reset of another": {errors.Join(refusal(errors.New("not permitted")), resetDial("192.0.2.8:443")), ""},
		"the rate limit with a reset":                  {fmt.Errorf("%w: %w", ErrRateLimited, resetDial("192.0.2.7:443")), ""},
		"a request that cannot be built":               {fmt.Errorf("%w: %w", ErrInvalidRequest, resetDial("192.0.2.7:443")), ""},
		"a timeout":                                    {context.DeadlineExceeded, ""},
		"nothing":                                      {nil, ""},
	} {
		t.Run(name, func(t *testing.T) {
			got, ok := resetWhileOpening(tc.err)
			switch {
			case tc.want == "" && ok:
				t.Fatalf("resetWhileOpening = %v, true; want no reset", got)
			case tc.want != "" && (!ok || got.String() != tc.want):
				t.Fatalf("resetWhileOpening = %v, %v; want %s", got, ok, tc.want)
			}
		})
	}
}

func TestAnOfferToAServerThatResetsTheConnectionAsItIsOpenedIsDeclinedByClosing(t *testing.T) {
	// Whether a reset from a server that accepts and closes at once is met while the
	// connection is opened or on the first read depends on timing. The answer must
	// not: the dial is made to fail here the way the first would, every time.
	e := newEnv(t, []string{"*.example.com", "127.0.0.1"}, authz.TierActiveSafe, pageDNS())
	const port = 4443
	e.layer.ports[port] = struct{}{}
	var dialed []string
	e.layer.dial = func(_ context.Context, _ *net.Dialer, address string) (net.Conn, error) {
		dialed = append(dialed, address)
		return nil, resetDial(address)
	}
	p := e.prober(authz.TierActiveSafe)
	specs := offerSpecs()
	for _, spec := range specs {
		res, err := p.Offer(t.Context(), "app.example.com", port, spec.name)
		if err != nil || res == nil || res.Answer != AnswerDeclinedByClose || res.Offer != spec.name || res.Accepted() || res.Version != 0 || res.CipherSuite != 0 {
			t.Fatalf("%s: res %+v err %v, want a decline by closing", spec.name, res, err)
		}
		if res.Addr != netip.MustParseAddr("127.0.0.1") || res.Port != port {
			t.Errorf("%s: answered by %v port %d, want the address that reset the connection", spec.name, res.Addr, res.Port)
		}
	}
	// Each offer was one connection and one record, allowed, as when the server resets
	// after the hello: the answer does not change what was asked or logged.
	if len(dialed) != len(specs) {
		t.Errorf("%d connections for %d offers", len(dialed), len(specs))
	}
	recs := e.records()
	if len(recs) != len(specs) {
		t.Fatalf("%d records for %d offers", len(recs), len(specs))
	}
	for _, r := range recs {
		if r.Entry.Outcome != authz.OutcomeAllowed || r.Entry.Action != actionOffer {
			t.Errorf("record %+v, want an allowed tls-offer", r.Entry)
		}
	}
}

func TestAnAddressTheWarrantDoesNotPermitIsNeverReadAsAServerThatReset(t *testing.T) {
	// A refusal that comes up in the dial, beside a reset from another address, is
	// still a refusal, and no answer is made of the reset.
	e := newEnv(t, []string{"*.example.com", "127.0.0.1"}, authz.TierActiveSafe, pageDNS())
	const port = 4443
	e.layer.ports[port] = struct{}{}
	e.layer.dial = func(_ context.Context, _ *net.Dialer, address string) (net.Conn, error) {
		return nil, errors.Join(refusal(errors.New("the address is not permitted")), resetDial(address))
	}
	p := e.prober(authz.TierActiveSafe)
	res, err := p.Offer(t.Context(), "app.example.com", port, settings.TLSOffer12)
	if res != nil || !errors.Is(err, ErrRefused) || errors.Is(err, ErrNoConnection) {
		t.Fatalf("res %+v err %v, want a refusal and no answer", res, err)
	}
}

func TestAnOfferIsNotAnsweredByAServerThatIsNotTLSOrDoesNotFinish(t *testing.T) {
	e := newEnv(t, loopbackScope, authz.TierActiveSafe,
		withSettings(func(s *settings.Settings) { s.Timeouts.TLSHandshake = settings.Duration(150 * time.Millisecond) }))
	p := e.prober(authz.TierActiveSafe)

	for name, handler := range map[string]func(net.Conn, *rawServer){
		"a mail server":              speaks("220 mail.example.com ESMTP\r\n"),
		"a web server in plain text": speaks("HTTP/1.1 400 Bad Request\r\n\r\n"),
		"a record that is not TLS":   speaks("\x16\x03\x03\xff\xff garbage"),
		"a server that says nothing": silent,
	} {
		t.Run(name, func(t *testing.T) {
			srv := e.listenRaw(handler)
			start := time.Now()
			res, err := p.Offer(t.Context(), "127.0.0.1", srv.port, settings.TLSOffer10)
			if res != nil || err == nil || errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "did not complete a TLS handshake") {
				t.Fatalf("res %v err %v, want an error: nothing was learned", res, err)
			}
			if time.Since(start) > 5*time.Second {
				t.Fatal("the offer outlived the handshake timeout")
			}
			srv.settle(t)
		})
	}
}

func TestAnOfferToAClosedPortOrAMissingNameIsAFactAboutThemAndNotAnUnansweredOffer(t *testing.T) {
	// A caller that is told "nothing accepted a connection" may stop asking a
	// port. One that is told only "the server did not answer" cannot tell a closed
	// port from a server that does not like this offer, and must go on asking.
	e := newEnv(t, []string{"*.example.com", "127.0.0.1"}, authz.TierActiveSafe, pageDNS())
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	e.layer.ports[closedPort] = struct{}{}
	p := e.prober(authz.TierActiveSafe)

	res, err := p.Offer(t.Context(), "app.example.com", closedPort, settings.TLSOffer12)
	if res != nil || !errors.Is(err, ErrNoConnection) || errors.Is(err, ErrRefused) || errors.Is(err, ErrNoSuchHost) {
		t.Errorf("a closed port: res %v err %v", res, err)
	}
	res, err = p.Offer(t.Context(), "gone.example.com", closedPort, settings.TLSOffer12)
	if res != nil || !errors.Is(err, ErrNoSuchHost) || errors.Is(err, ErrRefused) || errors.Is(err, ErrNoConnection) {
		t.Errorf("a name with no address: res %v err %v", res, err)
	}
	// Both were decided and recorded as allowed: nothing was refused.
	recs := e.records()
	if len(recs) != 2 || recs[0].Entry.Outcome != authz.OutcomeAllowed || recs[1].Entry.Outcome != authz.OutcomeAllowed {
		t.Fatalf("records: %+v", recs)
	}

	// A server that is there and does not answer the offer is still not a closed
	// port: the connection was made.
	e2 := newEnv(t, loopbackScope, authz.TierActiveSafe)
	srv := e2.listenRaw(speaks("HTTP/1.1 400 Bad Request\r\n\r\n"))
	_, err = e2.prober(authz.TierActiveSafe).Offer(t.Context(), "127.0.0.1", srv.port, settings.TLSOffer10)
	if err == nil || errors.Is(err, ErrNoConnection) || errors.Is(err, ErrNoSuchHost) || errors.Is(err, ErrRefused) {
		t.Errorf("a server that is not TLS: err = %v", err)
	}
	srv.settle(t)
}

func TestAnOfferThatIsCancelledReportsTheCancellationNotADecline(t *testing.T) {
	e := newEnv(t, loopbackScope, authz.TierActiveSafe)
	srv := e.listenRaw(silent)
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	res, err := e.prober(authz.TierActiveSafe).Offer(ctx, "127.0.0.1", srv.port, settings.TLSOffer12)
	if res != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("res %v err %v", res, err)
	}
	srv.settle(t)

	// A context that had ended before the offer was made sends nothing and
	// records nothing.
	e = newEnv(t, loopbackScope, authz.TierActiveSafe)
	tlsSrv := e.listenTLS(true, nil)
	ctx, cancel = context.WithCancel(t.Context())
	cancel()
	if _, err := e.prober(authz.TierActiveSafe).Offer(ctx, "127.0.0.1", tlsSrv.port, settings.TLSOffer12); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if tlsSrv.accepted.Load() != 0 || len(e.records()) != 0 {
		t.Fatal("an offer whose context had ended connected or was recorded as allowed")
	}
}

func TestOffersCanBeMadeAtTheSameTimeAndStayApart(t *testing.T) {
	e := newEnv(t, loopbackScope, authz.TierActiveSafe)
	srv := e.listenTLS(true, serverKinds[1].setup) // takes everything
	p := e.prober(authz.TierActiveSafe)
	specs := offerSpecs()
	var wg sync.WaitGroup
	results := make([]*OfferResult, len(specs)*3)
	errs := make([]error, len(results))
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i], errs[i] = p.Offer(t.Context(), "127.0.0.1", srv.port, specs[i%len(specs)].name)
		}()
	}
	wg.Wait()
	for i, res := range results {
		spec := specs[i%len(specs)]
		if errs[i] != nil || res.Offer != spec.name || !res.Accepted() || res.Version < spec.min || res.Version > spec.max {
			t.Fatalf("offer %d (%s): %+v %v", i, spec.name, res, errs[i])
		}
	}
	if got := len(e.records()); got != len(results) {
		t.Fatalf("%d records for %d offers", got, len(results))
	}
}

func TestARefusedOfferIsRecordedOnceAndNothingIsSent(t *testing.T) {
	e := newEnv(t, []string{"10.9.0.0/30"}, authz.TierActiveSafe)
	srv := e.listenTLS(true, nil)
	_, err := e.prober(authz.TierActiveSafe).Offer(t.Context(), "127.0.0.1", srv.port, settings.TLSOffer10)
	wantRefused(t, err, authz.ErrOutOfScope)
	if srv.accepted.Load() != 0 {
		t.Fatal("a host no warrant covers was contacted")
	}
	recs := e.records()
	if len(recs) != 1 || recs[0].Entry.Action != "tls-offer" || recs[0].Entry.Outcome != authz.OutcomeRefused ||
		recs[0].Entry.Detail != "TLS offer tls-1.0 on port "+itoa(srv.port)+": TLS 1.0 alone, with every cipher suite for it" {
		t.Fatalf("records: %+v", recs)
	}
}

func TestADeclineByAnAlertAndAnAcceptedHandshakeBothCloseTheConnection(t *testing.T) {
	// A server that has been answered, one way or the other, is left alone: the
	// connection is ended from our side, so the server's handler returns.
	e := newEnv(t, loopbackScope, authz.TierActiveSafe)
	srv := e.listenTLS(true, nil)
	p := e.prober(authz.TierActiveSafe)
	for _, name := range []string{settings.TLSOffer10, settings.TLSOffer13} {
		if _, err := p.Offer(t.Context(), "127.0.0.1", srv.port, name); err != nil {
			t.Fatal(err)
		}
	}
	srv.settle(t)
	if srv.finished.Load() != 2 {
		t.Fatalf("%d of 2 connections ended", srv.finished.Load())
	}
}

// FuzzAnOfferNameIsKnownExactlyOrRefusedInPlainWords holds the one thing a
// caller gives an offer, its name: only an exact name from the list is an offer,
// and any other string is refused with a short message that holds no raw control
// character, whatever it was.
func FuzzAnOfferNameIsKnownExactlyOrRefusedInPlainWords(f *testing.F) {
	seeds := append(settings.KnownTLSOffers(), "", "TLS-1.0", "tls-1.0 ", "tls-1.0\n", "tls-1.0\x00", "suites-rc4,suites-3des",
		"tls-1."+string(rune(0x660)), "t"+string(rune(0x200b))+"ls-1.0", strings.Repeat("a", 3000), "\x1b[2J",
		string(rune(0xff54))+"ls-1.0")
	for _, n := range seeds {
		f.Add(n)
	}
	l := &Layer{offers: offerNames(settings.Default().TCP)}
	known := settings.KnownTLSOffers()
	f.Fuzz(func(t *testing.T, name string) {
		spec, err := l.offerNamed(name)
		if slices.Contains(known, name) {
			if err != nil || spec.name != name {
				t.Fatalf("%q: spec %q err %v", name, spec.name, err)
			}
			return
		}
		if err == nil || !errors.Is(err, ErrInvalidRequest) || spec.name != "" || len(spec.suites) != 0 {
			t.Fatalf("%q was taken for an offer: %+v %v", name, spec, err)
		}
		msg := err.Error()
		if len(msg) > 400 {
			t.Fatalf("the message is %d bytes", len(msg))
		}
		for _, r := range msg {
			if r < 0x20 || r == 0x7f {
				t.Fatalf("the message holds the control character %q: %q", r, msg)
			}
		}
	})
}

func TestAResultThatWasNeverFilledInClaimsNothing(t *testing.T) {
	// The zero value of an answer is no answer, so a result built by mistake
	// cannot be read as a server accepting a weak protocol.
	var r OfferResult
	if r.Accepted() || r.Answer != AnswerNone || r.VersionName() != "" || r.CipherSuiteName() != "" {
		t.Fatalf("an empty result says %+v", r)
	}
	r = OfferResult{Version: tls.VersionTLS10, CipherSuite: tls.TLS_RSA_WITH_RC4_128_SHA}
	if r.Accepted() || r.VersionName() != "" || r.CipherSuiteName() != "" {
		t.Fatalf("a result with numbers and no answer names them: %q %q", r.VersionName(), r.CipherSuiteName())
	}
	for _, a := range []Answer{AnswerDeclinedByAlert, AnswerDeclinedByClose, AnswerDeclinedByVersion} {
		r := OfferResult{Answer: a, Version: tls.VersionTLS12, CipherSuite: tls.TLS_RSA_WITH_RC4_128_SHA}
		if r.Accepted() || r.VersionName() != "" || r.CipherSuiteName() != "" {
			t.Fatalf("%v names what was negotiated", a)
		}
	}
	r = OfferResult{Answer: AnswerAccepted, Version: tls.VersionTLS10, CipherSuite: tls.TLS_RSA_WITH_RC4_128_SHA}
	if !r.Accepted() || r.VersionName() != "TLS 1.0" || r.CipherSuiteName() != "TLS_RSA_WITH_RC4_128_SHA" {
		t.Fatalf("an accepted result says %q %q", r.VersionName(), r.CipherSuiteName())
	}
}

func TestEachAnswerHasItsOwnWordsAndNoneIsAnAcceptance(t *testing.T) {
	seen := map[string]Answer{}
	for _, a := range []Answer{AnswerNone, AnswerAccepted, AnswerDeclinedByAlert, AnswerDeclinedByClose, AnswerDeclinedByVersion, Answer(99)} {
		w := a.String()
		if w == "" || strings.ContainsAny(w, "\r\n") {
			t.Errorf("answer %d is %q", a, w)
		}
		if other, dup := seen[w]; dup {
			t.Errorf("answers %d and %d are both %q", a, other, w)
		}
		seen[w] = a
	}
	if AnswerNone != 0 {
		t.Fatal("the zero answer is not no answer")
	}
	if Answer(99).String() != "unknown" || AnswerNone.String() != "no answer" || !strings.Contains(AnswerAccepted.String(), "accepted") {
		t.Fatalf("words: %q %q %q", Answer(99), AnswerNone, AnswerAccepted)
	}
}

func TestTheWordsOfEveryOfferInTheAuditRecordAreFixed(t *testing.T) {
	// What the log says was offered is written out here, not read back from the
	// table it describes, so a wrong description cannot go unnoticed.
	want := map[string]string{
		settings.TLSOffer10:     "TLS 1.0 alone, with every cipher suite for it",
		settings.TLSOffer11:     "TLS 1.1 alone, with every cipher suite for it",
		settings.TLSOffer12:     "TLS 1.2 alone, with every cipher suite for it",
		settings.TLSOffer13:     "TLS 1.3 alone",
		settings.TLSOfferRC4:    "TLS 1.0 to 1.2 with only the cipher suites that use RC4",
		settings.TLSOffer3DES:   "TLS 1.0 to 1.2 with only the cipher suites that use Triple DES",
		settings.TLSOfferRSAKex: "TLS 1.0 to 1.2 with only the cipher suites that use RSA key exchange",

		settings.TLSOfferX25519MLKEM768: "TLS 1.3 alone, with X25519MLKEM768 as its only key exchange group",
	}
	for _, o := range offerSpecs() {
		if o.what != want[o.name] {
			t.Errorf("%s is described as %q, want %q", o.name, o.what, want[o.name])
		}
		delete(want, o.name)
	}
	if len(want) != 0 {
		t.Errorf("no offer for %v", want)
	}
}

// fakeAlert has the shape of the tls package's alert (a one-byte number) so the
// reading of an error can be tried with errors the tls package would not make.
type fakeAlert uint8

func (a fakeAlert) Error() string { return "an alert" }

func TestAnAlertIsOnlyReadFromARemoteErrorWhoseValueIsAByte(t *testing.T) {
	remote := func(err error) error { return &net.OpError{Op: "remote error", Err: err} }
	for name, tc := range map[string]struct {
		err  error
		want Answer
		ok   bool
	}{
		"a refusal to agree":               {remote(fakeAlert(40)), AnswerDeclinedByAlert, true},
		"the same, wrapped by the caller":  {fmt.Errorf("wrapped: %w", remote(fakeAlert(70))), AnswerDeclinedByAlert, true},
		"an alert that is not a refusal":   {remote(fakeAlert(80)), AnswerNone, false},
		"the same number from a dial":      {&net.OpError{Op: "dial", Err: fakeAlert(40)}, AnswerNone, false},
		"the same number from a read":      {&net.OpError{Op: "read", Err: fakeAlert(40)}, AnswerNone, false},
		"a remote error that is no byte":   {remote(errors.New("handshake failure")), AnswerNone, false},
		"a remote error with a wider code": {remote(wideAlert(40)), AnswerNone, false},
		"a remote error with nothing":      {remote(nil), AnswerNone, false},
		"no error value of that shape":     {errors.New("remote error: tls: handshake failure"), AnswerNone, false},
		"the end of the stream":            {io.EOF, AnswerDeclinedByClose, true},
		"the end inside a record":          {io.ErrUnexpectedEOF, AnswerDeclinedByClose, true},
		"a reset":                          {&net.OpError{Op: "read", Err: &os.SyscallError{Syscall: "read", Err: syscall.ECONNRESET}}, AnswerDeclinedByClose, true},
		"a broken pipe":                    {&net.OpError{Op: "write", Err: &os.SyscallError{Syscall: "write", Err: syscall.EPIPE}}, AnswerDeclinedByClose, true},
		"a refused connection":             {&net.OpError{Op: "dial", Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}}, AnswerNone, false},
		"a timeout":                        {context.DeadlineExceeded, AnswerNone, false},
		"a cancellation":                   {context.Canceled, AnswerNone, false},
		"a closed connection of our own":   {net.ErrClosed, AnswerNone, false},
		"nothing":                          {nil, AnswerNone, false},
	} {
		t.Run(name, func(t *testing.T) {
			got, ok := declineOf(tc.err)
			if got != tc.want || ok != tc.ok {
				t.Fatalf("declineOf = %v, %v; want %v, %v", got, ok, tc.want, tc.ok)
			}
		})
	}
}

// wideAlert is a number that is not one byte wide, which no alert is.
type wideAlert uint16

func (a wideAlert) Error() string { return "a wide alert" }

func TestAServerThatCutsItsAnswerShortHasEndedTheConnection(t *testing.T) {
	// The start of a record that says it is longer than what follows, then the end
	// of the connection: the TLS package reports the end inside a record.
	e := newEnv(t, loopbackScope, authz.TierActiveSafe)
	srv := e.listenRaw(func(c net.Conn, s *rawServer) {
		readHello(c)
		_, _ = c.Write([]byte{0x16, 0x03, 0x03, 0x00, 0x40, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10})
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		s.drain(c)
	})
	res, err := e.prober(authz.TierActiveSafe).Offer(t.Context(), "127.0.0.1", srv.port, settings.TLSOffer12)
	if err != nil || res.Answer != AnswerDeclinedByClose || res.Accepted() {
		t.Fatalf("res %+v err %v, want a decline by closing", res, err)
	}
	srv.settle(t)
}

// FuzzWhatAServerSendsAfterTheHelloLeavesAnErrorOrAConsistentAnswer lets a server
// say anything at all after it has read the hello, and ends the connection in
// each of three ways. The door must return an error, or an answer that agrees
// with itself: a server that sent noise is never taken to have accepted, and
// nothing is negotiated unless it did.
func FuzzWhatAServerSendsAfterTheHelloLeavesAnErrorOrAConsistentAnswer(f *testing.F) {
	e := newEnv(f, loopbackScope, authz.TierActiveSafe,
		withSettings(func(s *settings.Settings) { s.Timeouts.TLSHandshake = settings.Duration(300 * time.Millisecond) }))
	var payload atomic.Pointer[[]byte]
	var mode atomic.Int32
	srv := e.listenRaw(func(c net.Conn, s *rawServer) {
		readHello(c)
		if p := payload.Load(); p != nil {
			_, _ = c.Write(*p)
		}
		switch mode.Load() {
		case 0: // close
		case 1: // close the write side and wait for the client to go
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			s.drain(c)
		case 2: // reset
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
		}
	})
	p := e.prober(authz.TierActiveSafe)
	names := settings.KnownTLSOffers()

	for _, seed := range [][]byte{
		nil,
		{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40},
		{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 80},
		{0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00},
		serverHelloAt(0x0300),
		serverHelloAt(0x0301),
		serverHelloAt(0x0303),
		{0x16, 0x03, 0x03, 0x00, 0x40, 1, 2, 3},
		[]byte("HTTP/1.1 400 Bad Request\r\n\r\n"),
		{0x17, 0x03, 0x03, 0x00, 0x00},
	} {
		f.Add(seed, uint8(0), uint8(0))
	}
	f.Fuzz(func(t *testing.T, data []byte, m uint8, which uint8) {
		if len(data) > 4096 {
			return
		}
		payload.Store(&data)
		mode.Store(int32(m % 3))
		name := names[int(which)%len(names)]
		res, err := p.Offer(t.Context(), "127.0.0.1", srv.port, name)
		if err != nil {
			if res != nil {
				t.Fatalf("an error came with an answer: %+v %v", res, err)
			}
			return
		}
		if res.Offer != name {
			t.Fatalf("asked %s, the answer is for %s", name, res.Offer)
		}
		switch res.Answer {
		case AnswerDeclinedByAlert, AnswerDeclinedByClose:
			if res.Version != 0 || res.CipherSuite != 0 || res.Named != 0 || res.Accepted() {
				t.Fatalf("a decline that negotiated or named something: %+v", res)
			}
		case AnswerDeclinedByVersion:
			// What a server named is below the lowest version offered, and is a version
			// SSL 3.0 or a TLS one. Nothing was negotiated.
			var lowest uint16
			for _, s := range offerSpecs() {
				if s.name == name {
					lowest = s.min
				}
			}
			if res.Version != 0 || res.CipherSuite != 0 || res.Accepted() || res.Named < 0x0300 || res.Named >= lowest || res.NamedVersionName() == "" {
				t.Fatalf("a decline by version that is not one: %+v", res)
			}
		case AnswerAccepted:
			// Noise cannot complete a handshake. If a fuzzed input ever does, it
			// must still be within what was offered.
			var spec offerSpec
			for _, s := range offerSpecs() {
				if s.name == name {
					spec = s
				}
			}
			if res.Version < spec.min || res.Version > spec.max {
				t.Fatalf("accepted at %#x, outside the offer: %+v", res.Version, res)
			}
		default:
			t.Fatalf("an answer that is not an answer: %+v", res)
		}
	})
}
