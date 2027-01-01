package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
)

// A server that speaks an older protocol than the one offered does not always say
// no with an alert. A server written to RFC 5246 appendix E answers a hello with
// the highest version it has that is not above the client's, in its ServerHello:
// a TLS 1.0 server that is asked for TLS 1.2 says "I will speak TLS 1.0". The tls
// package, as a client, then ends the handshake itself with a local error and no
// alert from the server. These tests use a raw server that sends such a
// ServerHello, which no server from the tls package does.

// serverHelloAt is the first flight of a server that picks a version: a ServerHello
// that names version, with a cipher suite and nothing after it.
func serverHelloAt(version uint16) []byte {
	const bodyLen = 2 + 32 + 1 + 2 + 1
	body := binary.BigEndian.AppendUint16(nil, version)
	body = append(body, make([]byte, 32)...) // the random
	body = append(body, 0)                   // no session id
	body = append(body, 0x00, 0x2f)          // TLS_RSA_WITH_AES_128_CBC_SHA
	body = append(body, 0)                   // no compression
	if len(body) != bodyLen {
		panic("the hello is not the length it is written for")
	}
	hs := append([]byte{2, 0, 0, bodyLen}, body...) // a ServerHello, with a three byte length
	return append([]byte{0x16, 0x03, 0x01, 0, 4 + bodyLen}, hs...)
}

// namesVersion reads the hello and answers with a ServerHello at version, then
// waits for the client to go.
func namesVersion(version uint16) func(net.Conn, *rawServer) {
	return func(c net.Conn, s *rawServer) {
		readHello(c)
		_, _ = c.Write(serverHelloAt(version))
		s.drain(c)
	}
}

// quickHandshake keeps a test that makes a handshake wait for a server that
// never goes on short.
func quickHandshake() envOption {
	return withSettings(func(s *settings.Settings) { s.Timeouts.TLSHandshake = settings.Duration(300 * time.Millisecond) })
}

// lowestOffered is the lowest protocol version each offer holds, written out here
// as numbers and not read from the table the door uses.
var lowestOffered = map[string]uint16{
	settings.TLSOffer10:     0x0301,
	settings.TLSOffer11:     0x0302,
	settings.TLSOffer12:     0x0303,
	settings.TLSOffer13:     0x0304,
	settings.TLSOfferRC4:    0x0301,
	settings.TLSOffer3DES:   0x0301,
	settings.TLSOfferRSAKex: 0x0301,

	settings.TLSOfferX25519MLKEM768: 0x0304,
}

func TestAServerThatNamesAVersionBelowTheOfferHasDeclinedIt(t *testing.T) {
	// Every offer against a server that names each version from SSL 3.0 to TLS 1.2.
	// It is a decline exactly when the version is below the lowest the offer held.
	// One at or above it is not: the handshake goes on from there, and this server
	// says no more, so it ends as an offer that was not answered.
	for _, named := range []uint16{0x0300, 0x0301, 0x0302, 0x0303} {
		e := newEnv(t, loopbackScope, authz.TierActiveSafe, quickHandshake())
		srv := e.listenRaw(namesVersion(named))
		p := e.prober(authz.TierActiveSafe)
		for _, offer := range settings.KnownTLSOffers() {
			t.Run(fmt.Sprintf("%#04x/%s", named, offer), func(t *testing.T) {
				res, err := p.Offer(t.Context(), "127.0.0.1", srv.port, offer)
				if named < lowestOffered[offer] {
					if err != nil || res == nil {
						t.Fatalf("res %v err %v, want a decline by version", res, err)
					}
					want := OfferResult{Offer: offer, Addr: netip.MustParseAddr("127.0.0.1"), Port: netip.MustParseAddrPort(srv.ln.Addr().String()).Port(), Answer: AnswerDeclinedByVersion, Named: named}
					if *res != want {
						t.Fatalf("res %+v, want %+v", *res, want)
					}
					if res.Accepted() {
						t.Fatal("a decline that is read as an acceptance")
					}
					return
				}
				if res != nil || err == nil || errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "did not complete a TLS handshake") {
					t.Fatalf("res %v err %v, want an error: the offer was not answered", res, err)
				}
			})
		}
		srv.settle(t)
	}
}

func TestAVersionThatIsNotOneTheServersOfTheOldDaysSpokeIsNotADecline(t *testing.T) {
	// The server names a number that is not SSL 3.0 or a TLS version, or one above
	// what was offered. Neither is a server saying it will speak something older, so
	// neither is read as one, whatever the offer.
	for _, named := range []uint16{0x0000, 0x0001, 0x0002, 0x0200, 0x02ff, 0x0304, 0x0305, 0x0400, 0x7a7a, 0xffff} {
		e := newEnv(t, loopbackScope, authz.TierActiveSafe, quickHandshake())
		srv := e.listenRaw(namesVersion(named))
		p := e.prober(authz.TierActiveSafe)
		for _, offer := range settings.KnownTLSOffers() {
			res, err := p.Offer(t.Context(), "127.0.0.1", srv.port, offer)
			if res != nil || err == nil || errors.Is(err, ErrRefused) {
				t.Errorf("%#04x, offer %s: res %+v err %v, want an error", named, offer, res, err)
			}
		}
		srv.settle(t)
	}
}

func TestAnOfferAboveWhatTheServerNamedIsAskedNothingMoreThanTheHelloAndTheAlertThatEndsIt(t *testing.T) {
	// The client ends a handshake it will not go on with in the one way TLS has: an
	// alert, protocol_version. It sends no request and no data, and it does not
	// answer the server's hello with anything else.
	e := newEnv(t, loopbackScope, authz.TierActiveSafe)
	got := make(chan []byte, 1)
	srv := e.listenRaw(func(c net.Conn, s *rawServer) {
		readHello(c)
		_, _ = c.Write(serverHelloAt(0x0301))
		var after bytes.Buffer
		buf := make([]byte, 512)
		for {
			n, err := c.Read(buf)
			after.Write(buf[:n])
			if err != nil {
				break
			}
		}
		got <- after.Bytes()
	})
	res, err := e.prober(authz.TierActiveSafe).Offer(t.Context(), "127.0.0.1", srv.port, settings.TLSOffer12)
	if err != nil || res.Answer != AnswerDeclinedByVersion || res.Named != 0x0301 {
		t.Fatalf("res %+v err %v", res, err)
	}
	srv.settle(t)
	after := <-got
	// A fatal (2) protocol_version (70) alert in a handshake-version record (0x15).
	if len(after) != 7 || after[0] != 0x15 || after[3] != 0 || after[4] != 2 || after[5] != 2 || after[6] != 70 {
		t.Fatalf("the client sent %x after the hello, want one alert record", after)
	}
	if recs := e.records(); len(recs) != 1 || recs[0].Entry.Outcome != authz.OutcomeAllowed {
		t.Fatalf("records: %+v", recs)
	}
}

func TestEveryVersionOfferToAServerThatNamesAnOlderOneIsOneConnectionAndOneRecord(t *testing.T) {
	e := newEnv(t, loopbackScope, authz.TierActiveSafe)
	srv := e.listenRaw(namesVersion(0x0300))
	p := e.prober(authz.TierActiveSafe)
	for i, offer := range settings.KnownTLSOffers() {
		res, err := p.Offer(t.Context(), "127.0.0.1", srv.port, offer)
		if err != nil || res.Answer != AnswerDeclinedByVersion || res.Named != 0x0300 || res.Offer != offer {
			t.Fatalf("offer %s: res %+v err %v", offer, res, err)
		}
		srv.settle(t)
		if got := int(srv.accepted.Load()); got != i+1 {
			t.Fatalf("%d connections after %d offers", got, i+1)
		}
	}
	recs := e.records()
	if len(recs) != len(settings.KnownTLSOffers()) {
		t.Fatalf("%d records for %d offers", len(recs), len(settings.KnownTLSOffers()))
	}
	for _, r := range recs {
		if r.Entry.Action != actionOffer || r.Entry.Outcome != authz.OutcomeAllowed {
			t.Fatalf("record %+v", r.Entry)
		}
	}
}

// localVersionError is the tls package's own error for a server that names a
// version the client did not offer. The client makes it itself, and it holds the
// number as hex digits.
func localVersionError(hex string) error {
	return errors.New("tls: server selected unsupported protocol version " + hex)
}

func TestTheVersionAServerNamedIsReadFromTheErrorOfTheTLSPackageOnlyWhenItSaysExactlyThat(t *testing.T) {
	const prefix = "tls: server selected unsupported protocol version "
	wrapped := func(err error) error { return fmt.Errorf("the server did not complete a TLS handshake: %w", err) }
	for name, tc := range map[string]struct {
		err    error
		lowest uint16
		want   uint16
		ok     bool
	}{
		"SSL 3.0 below TLS 1.0":             {localVersionError("300"), tls.VersionTLS10, 0x0300, true},
		"TLS 1.0 below TLS 1.2":             {localVersionError("301"), tls.VersionTLS12, 0x0301, true},
		"TLS 1.1 below TLS 1.3":             {localVersionError("302"), tls.VersionTLS13, 0x0302, true},
		"TLS 1.2 below TLS 1.3":             {localVersionError("303"), tls.VersionTLS13, 0x0303, true},
		"as the door wraps it":              {wrapped(localVersionError("301")), tls.VersionTLS12, 0x0301, true},
		"wrapped twice":                     {fmt.Errorf("again: %w", wrapped(localVersionError("302"))), tls.VersionTLS13, 0x0302, true},
		"the version the offer started at":  {localVersionError("301"), tls.VersionTLS10, 0, false},
		"a version above the offer":         {localVersionError("303"), tls.VersionTLS10, 0, false},
		"TLS 1.3 named to a lower offer":    {localVersionError("304"), tls.VersionTLS12, 0, false},
		"below SSL 3.0":                     {localVersionError("2ff"), tls.VersionTLS12, 0, false},
		"zero":                              {localVersionError("0"), tls.VersionTLS12, 0, false},
		"SSL 2.0":                           {localVersionError("200"), tls.VersionTLS12, 0, false},
		"an upper case digit":               {localVersionError("30A"), tls.VersionTLS13, 0, false},
		"a leading zero":                    {localVersionError("0301"), tls.VersionTLS12, 0, false},
		"a sign":                            {localVersionError("+301"), tls.VersionTLS12, 0, false},
		"a base prefix":                     {localVersionError("0x301"), tls.VersionTLS12, 0, false},
		"five digits":                       {localVersionError("10301"), tls.VersionTLS12, 0, false},
		"nothing":                           {localVersionError(""), tls.VersionTLS12, 0, false},
		"text after the number":             {localVersionError("301 and more"), tls.VersionTLS12, 0, false},
		"a space before the message":        {errors.New(" " + prefix + "301"), tls.VersionTLS12, 0, false},
		"a line end after the number":       {errors.New(prefix + "301\n"), tls.VersionTLS12, 0, false},
		"text before it":                    {errors.New("x " + prefix + "301"), tls.VersionTLS12, 0, false},
		"a different wording":               {errors.New("tls: server selected unsupported curve"), tls.VersionTLS12, 0, false},
		"the legacy version wording":        {errors.New("tls: server selected TLS 1.3 using the legacy version field"), tls.VersionTLS13, 0, false},
		"the same words in a network error": {&net.OpError{Op: "remote error", Err: localVersionError("301")}, tls.VersionTLS12, 0, false},
		"the same words in a read error":    {wrapped(&net.OpError{Op: "read", Err: localVersionError("301")}), tls.VersionTLS12, 0, false},
		"an alert":                          {&net.OpError{Op: "remote error", Err: fakeAlert(70)}, tls.VersionTLS12, 0, false},
		"the end of the stream":             {wrapped(errors.New("EOF")), tls.VersionTLS12, 0, false},
		"a timeout":                         {context.DeadlineExceeded, tls.VersionTLS12, 0, false},
		"nil":                               {nil, tls.VersionTLS12, 0, false},
		"under a wrapper that adds words":   {wrapped(fmt.Errorf("%w: and more", localVersionError("301"))), tls.VersionTLS12, 0x0301, true},
		"an offer that starts at SSL 3.0":   {localVersionError("301"), 0x0300, 0, false},
	} {
		t.Run(name, func(t *testing.T) {
			got, ok := lowerVersionOf(tc.err, tc.lowest)
			if got != tc.want || ok != tc.ok {
				t.Fatalf("lowerVersionOf = %#04x, %v; want %#04x, %v", got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestTheWordsForAVersionAServerNamed(t *testing.T) {
	for named, want := range map[uint16]string{0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2"} {
		r := OfferResult{Answer: AnswerDeclinedByVersion, Named: named}
		if got := r.NamedVersionName(); got != want {
			t.Errorf("%#04x is called %q, want %q", named, got, want)
		}
	}
	// Only a decline by version names one, and only a version a server of that kind
	// can have named. A number that is anything else has no words.
	for _, named := range []uint16{0, 0x02ff, 0x0304, 0x0305, 0x7a7a} {
		if got := (&OfferResult{Answer: AnswerDeclinedByVersion, Named: named}).NamedVersionName(); got != "" {
			t.Errorf("%#04x is called %q", named, got)
		}
	}
	for _, a := range []Answer{AnswerNone, AnswerAccepted, AnswerDeclinedByAlert, AnswerDeclinedByClose} {
		if got := (&OfferResult{Answer: a, Named: 0x0301}).NamedVersionName(); got != "" {
			t.Errorf("answer %v names a version: %q", a, got)
		}
	}
	// A version that was named is not a version that was negotiated.
	r := OfferResult{Answer: AnswerDeclinedByVersion, Named: 0x0301, Version: tls.VersionTLS10}
	if r.Accepted() || r.VersionName() != "" || r.CipherSuiteName() != "" {
		t.Fatalf("a decline by version says it negotiated: %q %q", r.VersionName(), r.CipherSuiteName())
	}
}

// helloOf is the first record a client sends when it makes the offer: a real hello
// from the tls package, taken off the wire.
func helloOf(t *testing.T, spec offerSpec) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer func() { _ = server.Close() }()
	go func() {
		defer func() { _ = client.Close() }()
		cfg := &tls.Config{MinVersion: spec.min, MaxVersion: spec.max, CipherSuites: spec.suites, CurvePreferences: spec.curves, InsecureSkipVerify: true} //nolint:gosec // a hello is all that is read from this
		_ = tls.Client(client, cfg).HandshakeContext(t.Context())
	}()
	_ = server.SetDeadline(time.Now().Add(5 * time.Second))
	record, err := readRecordFrom(server)
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func TestTheStandInForAnOldServerReadsTheLowestVersionOfEveryRealOffer(t *testing.T) {
	for _, spec := range offerSpecs() {
		if got, want := lowestVersionInHello(helloOf(t, spec)), lowestOffered[spec.name]; got != want {
			t.Errorf("%s: the lowest version in the hello is %#04x, want %#04x", spec.name, got, want)
		}
	}
	// A hello that cannot be read offers nothing, and no server names a version for it.
	hello := helloOf(t, offerSpecs()[0])
	for name, record := range map[string][]byte{
		"empty": nil, "a header": hello[:5], "cut short": hello[:40], "cut inside the extensions": hello[:len(hello)-3],
		"not a hello": append([]byte{0x16, 3, 1, 0, 6, 2, 0, 0, 2, 3, 3}, 0), "an alert": {0x15, 3, 3, 0, 2, 2, 40},
	} {
		if got := lowestVersionInHello(record); got != 0 {
			t.Errorf("%s: read as %#04x", name, got)
		}
	}
}
