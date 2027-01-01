package transport

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"slices"
	"sync"
	"testing"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
)

// The offer for a key exchange group asks a TLS server one thing: "if the only
// group I offer is the hybrid of X25519 and ML-KEM-768, do you complete a
// handshake?" These tests hold it to what it says, on the wire and in what it
// concludes from the answer.

// groupHybrid is the number the hybrid group goes by in a hello (RFC 8446 lists
// groups as two bytes; X25519MLKEM768 is 0x11ec, 4588).
const groupHybrid = 0x11ec

// keyShareSeen is one entry of a hello's key_share extension: the group it is for
// and the length of the public value it carries.
type keyShareSeen struct {
	group uint16
	size  int
}

// helloParts are the parts of a client hello that say how the client wants to agree
// a key: the versions, the groups it lists, the key shares it sends, and the suites.
type helloParts struct {
	versions []uint16
	groups   []uint16
	shares   []keyShareSeen
	suites   []uint16
	size     int
}

// word reads two bytes as a number.
func (r *helloReader) word() uint16 {
	if b := r.take(2); b != nil {
		return binary.BigEndian.Uint16(b)
	}
	return 0
}

// partsOfHello reads the record a client sent as its first flight.
func partsOfHello(t *testing.T, record []byte) helloParts {
	t.Helper()
	p := helloParts{size: len(record)}
	r := &helloReader{b: record}
	r.take(5) // the record header
	if r.u8() != 1 {
		t.Fatal("the first record is not a client hello")
	}
	r.take(3)  // the length of the message
	r.take(2)  // the version of the first field
	r.take(32) // the random
	r.take(r.u8())
	suites := &helloReader{b: r.take(r.u16())}
	for len(suites.b) > 0 && !suites.bad {
		p.suites = append(p.suites, suites.word())
	}
	r.take(r.u8()) // the compression methods
	exts := &helloReader{b: r.take(r.u16())}
	for len(exts.b) > 0 && !exts.bad {
		kind, data := exts.u16(), &helloReader{b: nil}
		data.b = exts.take(exts.u16())
		switch kind {
		case 43: // supported_versions, one byte of length in a hello
			list := &helloReader{b: data.take(data.u8())}
			for len(list.b) > 0 && !list.bad {
				p.versions = append(p.versions, list.word())
			}
		case 10: // supported_groups
			list := &helloReader{b: data.take(data.u16())}
			for len(list.b) > 0 && !list.bad {
				p.groups = append(p.groups, list.word())
			}
		case 51: // key_share
			list := &helloReader{b: data.take(data.u16())}
			for len(list.b) > 0 && !list.bad {
				g := list.word()
				p.shares = append(p.shares, keyShareSeen{g, len(list.take(list.u16()))})
			}
		}
	}
	if r.bad || exts.bad {
		t.Fatal("the hello cannot be read to its end")
	}
	return p
}

// helloCatcher is a server that keeps the first record of every connection and
// closes it. Every offer to it ends as a decline by closing, which is beside the
// point: what matters is what the client put on the wire.
type helloCatcher struct {
	mu      sync.Mutex
	records [][]byte
}

func (h *helloCatcher) handle(c net.Conn, _ *rawServer) {
	rec, err := readRecordFrom(c)
	if err != nil {
		return
	}
	h.mu.Lock()
	h.records = append(h.records, rec)
	h.mu.Unlock()
}

func (h *helloCatcher) all() [][]byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.records)
}

func TestTheGroupOfferPutsTheHybridGroupAloneOnTheWire(t *testing.T) {
	e := newEnv(t, loopbackScope, authz.TierActiveSafe)
	var catch helloCatcher
	srv := e.listenRaw(catch.handle)
	p := e.prober(authz.TierActiveSafe)
	specs := offerSpecs()
	for _, spec := range specs {
		if _, err := p.Offer(t.Context(), "127.0.0.1", srv.port, spec.name); err != nil {
			t.Fatalf("%s: %v", spec.name, err)
		}
	}
	srv.settle(t)
	hellos := catch.all()
	if len(hellos) != len(specs) {
		t.Fatalf("%d hellos for %d offers", len(hellos), len(specs))
	}
	for i, spec := range specs {
		got := partsOfHello(t, hellos[i])
		if spec.name != settings.TLSOfferX25519MLKEM768 {
			// Every other offer leaves the groups as the client has them, and a hello that
			// does not reach TLS 1.3 has no hybrid group, which is a TLS 1.3 one.
			if spec.max < tls.VersionTLS13 && slices.Contains(got.groups, groupHybrid) {
				t.Errorf("%s lists the groups %#x: the hybrid group belongs to TLS 1.3 alone", spec.name, got.groups)
			}
			if slices.Equal(got.groups, []uint16{groupHybrid}) {
				t.Errorf("%s offers the hybrid group alone", spec.name)
			}
			continue
		}
		// The group offer: TLS 1.3, one group in the list, one key share for it and no
		// other. A key share for a group the hello does not list would be a hello no
		// server is obliged to answer, and one for another group would let a server
		// complete the handshake without the hybrid.
		if !slices.Equal(got.versions, []uint16{tls.VersionTLS13}) {
			t.Errorf("versions offered %#x, want TLS 1.3 alone", got.versions)
		}
		if !slices.Equal(got.groups, []uint16{groupHybrid}) {
			t.Errorf("groups listed %#x, want the hybrid group alone", got.groups)
		}
		// The share is an ML-KEM-768 encapsulation key (1184 bytes) and an X25519 public
		// value (32 bytes), so the hello is larger than an ordinary one.
		if want := []keyShareSeen{{groupHybrid, 1184 + 32}}; !slices.Equal(got.shares, want) {
			t.Errorf("key shares sent %+v, want %+v", got.shares, want)
		}
		for _, s := range got.suites {
			if s < 0x1301 || s > 0x1305 {
				t.Errorf("the hello holds the suite %#04x, which is not one of TLS 1.3's", s)
			}
		}
		if got.size < 1200+32 {
			t.Errorf("the hello is %d bytes, less than the key share alone", got.size)
		}
	}
}

func TestTheGroupOfferIsAcceptedAtTLS13WithASuiteOfTLS13(t *testing.T) {
	e := newEnv(t, loopbackScope, authz.TierActiveSafe)
	srv := e.listenTLS(true, nil)
	res, err := e.prober(authz.TierActiveSafe).Offer(t.Context(), "127.0.0.1", srv.port, settings.TLSOfferX25519MLKEM768)
	if err != nil || !res.Accepted() {
		t.Fatalf("res %+v err %v", res, err)
	}
	if res.Version != tls.VersionTLS13 || res.VersionName() != "TLS 1.3" {
		t.Errorf("negotiated %s", res.VersionName())
	}
	switch res.CipherSuite {
	case tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384, tls.TLS_CHACHA20_POLY1305_SHA256:
	default:
		t.Errorf("negotiated %s, want a suite of TLS 1.3", res.CipherSuiteName())
	}
	if res.Named != 0 || res.NamedVersionName() != "" {
		t.Errorf("an accepted offer names a version: %#04x", res.Named)
	}
	srv.settle(t)
	if got := srv.received.Load(); got != 0 {
		t.Fatalf("%d bytes of application data were sent: an offer sends none", got)
	}
}

func TestAServerThatTakesTLS13ButNotTheHybridGroupDeclinesTheGroupOfferByAnAlert(t *testing.T) {
	// The server completes a TLS 1.3 handshake for the offer of TLS 1.3 (which lists
	// the groups an ordinary client does), so the decline is about the group and
	// nothing else. Its groups are the ones a server has today besides the hybrid.
	for name, groups := range map[string][]tls.CurveID{
		"X25519 alone":        {tls.X25519},
		"P-256 alone":         {tls.CurveP256},
		"P-384 and P-521":     {tls.CurveP384, tls.CurveP521},
		"every classical one": {tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, loopbackScope, authz.TierActiveSafe)
			srv := e.listenTLS(true, func(c *tls.Config) {
				c.MinVersion = tls.VersionTLS13
				c.CurvePreferences = groups
			})
			p := e.prober(authz.TierActiveSafe)
			plain, err := p.Offer(t.Context(), "127.0.0.1", srv.port, settings.TLSOffer13)
			if err != nil || !plain.Accepted() {
				t.Fatalf("the offer of TLS 1.3 was not accepted: %+v %v", plain, err)
			}
			res, err := p.Offer(t.Context(), "127.0.0.1", srv.port, settings.TLSOfferX25519MLKEM768)
			if err != nil {
				t.Fatal(err)
			}
			if res.Answer != AnswerDeclinedByAlert || res.Accepted() || res.Version != 0 || res.CipherSuite != 0 || res.Named != 0 {
				t.Fatalf("res %+v, want a decline by an alert and nothing negotiated", res)
			}
		})
	}
}

func TestAServerThatOnlyTakesTheHybridGroupIsStillOfferedTheOthersAndAnswersEachOnItsOwn(t *testing.T) {
	e := newEnv(t, loopbackScope, authz.TierActiveSafe)
	srv := e.listenTLS(true, func(c *tls.Config) {
		c.MinVersion = tls.VersionTLS13
		c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	})
	p := e.prober(authz.TierActiveSafe)
	res, err := p.Offer(t.Context(), "127.0.0.1", srv.port, settings.TLSOfferX25519MLKEM768)
	if err != nil || !res.Accepted() || res.Version != tls.VersionTLS13 {
		t.Fatalf("res %+v err %v", res, err)
	}
}

func TestAServerThatNamesTLS12ToTheGroupOfferHasDeclinedItByNamingAnOlderVersion(t *testing.T) {
	// A server that has no TLS 1.3 names the version it has. The group needs TLS 1.3,
	// so the version it named is the reason, and it is kept as what the server said.
	for _, named := range []uint16{0x0300, 0x0301, 0x0302, 0x0303} {
		e := newEnv(t, loopbackScope, authz.TierActiveSafe, quickHandshake())
		srv := e.listenRaw(namesVersion(named))
		res, err := e.prober(authz.TierActiveSafe).Offer(t.Context(), "127.0.0.1", srv.port, settings.TLSOfferX25519MLKEM768)
		if err != nil || res.Answer != AnswerDeclinedByVersion || res.Named != named || res.Accepted() || res.Version != 0 {
			t.Fatalf("named %#04x: res %+v err %v", named, res, err)
		}
	}
	// A server that names TLS 1.3 or anything above is not declining by version.
	for _, named := range []uint16{0x0304, 0x0305, 0x0000, 0xffff} {
		e := newEnv(t, loopbackScope, authz.TierActiveSafe, quickHandshake())
		srv := e.listenRaw(namesVersion(named))
		res, err := e.prober(authz.TierActiveSafe).Offer(t.Context(), "127.0.0.1", srv.port, settings.TLSOfferX25519MLKEM768)
		if err == nil || res != nil {
			t.Fatalf("named %#04x: res %+v err %v, want an error", named, res, err)
		}
	}
}

func TestAServerThatClosesOnlyWhenTheHybridGroupIsOfferedAnswersTheOtherOffersAndDeclinesThisOneByClosing(t *testing.T) {
	// Some servers and devices on the path cannot cope with the larger hello a hybrid
	// key share makes and drop the connection. The offer says that as what it saw, a
	// close, and the offer for TLS 1.3 to the same port still completes.
	e := newEnv(t, loopbackScope, authz.TierActiveSafe)
	srv := e.listenTLS(true, func(c *tls.Config) {
		prev := c.GetConfigForClient
		c.GetConfigForClient = func(ch *tls.ClientHelloInfo) (*tls.Config, error) {
			if len(ch.SupportedCurves) == 1 && ch.SupportedCurves[0] == tls.X25519MLKEM768 {
				_ = ch.Conn.Close()
				return nil, errors.New("this device drops a hello with a hybrid key share")
			}
			return prev(ch)
		}
	})
	p := e.prober(authz.TierActiveSafe)
	plain, err := p.Offer(t.Context(), "127.0.0.1", srv.port, settings.TLSOffer13)
	if err != nil || !plain.Accepted() {
		t.Fatalf("TLS 1.3: %+v %v", plain, err)
	}
	res, err := p.Offer(t.Context(), "127.0.0.1", srv.port, settings.TLSOfferX25519MLKEM768)
	if err != nil || res.Answer != AnswerDeclinedByClose || res.Accepted() || res.Version != 0 {
		t.Fatalf("res %+v err %v, want a decline by closing", res, err)
	}
}

func TestTheGroupOfferReachesTheServerAsTheOnlyGroupItListsAndTheOnlyVersion(t *testing.T) {
	// What a server sees of the hello through the tls package's own view of it: the
	// same fact as the bytes, from the receiving side.
	e := newEnv(t, loopbackScope, authz.TierActiveSafe)
	var log sync.Map
	srv := e.listenTLS(true, func(c *tls.Config) {
		prev := c.GetConfigForClient
		c.GetConfigForClient = func(ch *tls.ClientHelloInfo) (*tls.Config, error) {
			log.Store("curves", slices.Clone(ch.SupportedCurves))
			log.Store("versions", slices.Clone(ch.SupportedVersions))
			return prev(ch)
		}
	})
	if _, err := e.prober(authz.TierActiveSafe).Offer(t.Context(), "127.0.0.1", srv.port, settings.TLSOfferX25519MLKEM768); err != nil {
		t.Fatal(err)
	}
	curves, _ := log.Load("curves")
	versions, _ := log.Load("versions")
	if !slices.Equal(curves.([]tls.CurveID), []tls.CurveID{tls.X25519MLKEM768}) {
		t.Errorf("the server saw the groups %v", curves)
	}
	if !slices.Equal(versions.([]uint16), []uint16{tls.VersionTLS13}) {
		t.Errorf("the server saw the versions %#x", versions)
	}
}

func TestAGroupOfferNeedsTheOperatorToHaveListedItAndIsRefusedBeforeAnythingIfNot(t *testing.T) {
	// The default lists it; narrowing the list to other offers takes it off, and the
	// door then refuses the name without a record or a connection.
	e := newEnv(t, loopbackScope, authz.TierActiveSafe, withSettings(func(s *settings.Settings) {
		s.TCP.TLSOffers = []string{settings.TLSOffer13}
	}))
	srv := e.listenTLS(true, nil)
	res, err := e.prober(authz.TierActiveSafe).Offer(t.Context(), "127.0.0.1", srv.port, settings.TLSOfferX25519MLKEM768)
	if res != nil || !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("res %+v err %v, want an invalid request", res, err)
	}
	if n := len(e.records()); n != 0 || srv.accepted.Load() != 0 {
		t.Fatalf("%d records and %d connections for an offer that was not listed", n, srv.accepted.Load())
	}
}
