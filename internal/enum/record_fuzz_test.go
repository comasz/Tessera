package enum

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

// A run must always be keepable. These tests feed the four steps what a hostile
// server and a hostile resolver can say, in every way a call can end, and hold
// the result to the one rule that matters here: whatever came in, the record that
// comes out is written, read back identical and is the same bytes when written
// again. If a run could not be kept, the evidence of what was found (and of what
// the log disagreed with) would be lost exactly when it is most wanted.

func FuzzWhatAServerAndAResolverSayLeavesARunThatCanBeKept(f *testing.F) {
	f.Add([]byte("220 smtp.example.com ESMTP\r\n"), "Apache/2.4", "https://a.example.com/x?y=1#z", "a.example.com", "boom", uint8(0), uint8(3))
	f.Add([]byte{0, 1, 2, 0xff, 0xfe, '\n', '\r', 0x1b, '[', '3', '1', 'm'}, "a\x00b\nc", "ht\x00tp://\u202e/", "\u202e\u2028", "e\r\nrror", uint8(1), uint8(0))
	f.Add([]byte{}, "", "", "", "", uint8(2), uint8(5))
	f.Add(bytes.Repeat([]byte("A"), 5000), string(bytes.Repeat([]byte("h"), 9000)), string(bytes.Repeat([]byte("/p"), 5000)), string(bytes.Repeat([]byte("n."), 400)), string(bytes.Repeat([]byte("e"), 2000)), uint8(3), uint8(7))
	f.Fuzz(func(t *testing.T, banner []byte, header, location, certName, message string, mode, shape uint8) {
		failure := errors.New(message)
		// outcome turns a mode into how a call ends: it works, it fails the way a
		// closed port does, or the transport refuses it for a reason of its own.
		outcome := func(call uint8) error {
			switch (mode + call) % 4 {
			case 1:
				return failure
			case 2:
				return refusalFor(shape, failure)
			case 3:
				return errors.Join(transport.ErrNoConnection, failure)
			}
			return nil
		}
		addrs := []netip.Addr{docAddr}
		if shape&1 != 0 {
			addrs = append(addrs, netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("fe80::1%eth0"), netip.MustParseAddr("::ffff:192.0.2.3"))
		}
		e := newRunEnv(t)
		e.p.resolve = func(_ context.Context, host string) (*transport.Resolution, error) {
			if err := outcome(0); err != nil {
				return nil, err
			}
			return &transport.Resolution{Host: host, Addrs: addrs, Truncated: shape&2 != 0}, nil
		}
		e.p.banner = func(_ context.Context, _ string, port int) (*transport.Banner, error) {
			if err := outcome(1); err != nil {
				return nil, err
			}
			data := banner
			if shape&4 != 0 {
				data = nil // a silent server, which is asked for a handshake
			}
			return &transport.Banner{Addr: addrs[len(addrs)-1], Port: uint16(port), Data: data, Truncated: shape&8 != 0}, nil //nolint:gosec // test ports are small
		}
		e.p.handshake = func(_ context.Context, host string, port int) (*transport.Handshake, error) {
			if err := outcome(2); err != nil {
				return nil, err
			}
			cert := &x509.Certificate{
				Subject: pkix.Name{CommonName: certName}, Issuer: pkix.Name{Organization: []string{certName}},
				NotBefore: time.Date(1, 1, 1, 0, 0, 0, 0, time.FixedZone("z", int(shape)*3600-12*3600)),
				NotAfter:  time.Date(9999, 12, 31, 23, 59, 59, 0, time.FixedZone("z", int(shape)*3600-12*3600)),
				DNSNames:  []string{certName, header, location, certName},
			}
			var verdict error
			if shape&16 != 0 {
				verdict = failure
			}
			chain := []*x509.Certificate{cert, cert}
			if shape&32 != 0 {
				chain = nil
			}
			return &transport.Handshake{
				Addr: addrs[0], Port: uint16(port), //nolint:gosec // test ports are small
				Version: tls.VersionTLS12, CipherSuite: tls.TLS_AES_128_GCM_SHA256, ServerName: certName,
				PeerCertificates: chain, VerifyError: verdict,
			}, nil
		}
		e.p.page = func(_ context.Context, _ string, port int, secure bool) (*transport.Page, error) {
			if err := outcome(3); err != nil {
				return nil, err
			}
			pg := &transport.Page{
				Port: port, Secure: secure, Status: 200 + int(shape%4), Proto: header,
				Header: map[string][]string{"Server": {header, certName}, "Strict-Transport-Security": {message}, "x-frame-options": {location, ""}, "Set-Cookie": {message}},
			}
			if shape&64 != 0 {
				pg.Status = 301 + int(shape%2)
				pg.Redirect = &transport.Redirect{
					Status: pg.Status, Readable: shape&128 == 0, Scheme: header, Host: location, Port: int(shape) * 300, Path: location + "?" + message,
				}
				if pg.Redirect.Readable == false {
					pg.Redirect.Scheme, pg.Redirect.Host, pg.Redirect.Port, pg.Redirect.Path = "", "", 0, ""
				}
			}
			return pg, nil
		}

		e.p.offer = func(_ context.Context, _ string, port int, offer string) (*transport.OfferResult, error) {
			if err := outcome(4); err != nil {
				return nil, err
			}
			// What the server answers, picked by a byte. An acceptance carries what a
			// server could have chosen under the offer, or numbers that are not, which
			// the step must not read as an acceptance; an answer can also be for
			// another offer than the one asked.
			answers := []transport.Answer{transport.AnswerAccepted, transport.AnswerDeclinedByAlert, transport.AnswerDeclinedByClose, transport.AnswerDeclinedByVersion, 0}
			r := &transport.OfferResult{Offer: offer, Addr: addrs[len(addrs)-1], Port: uint16(port), Answer: answers[(int(shape)+int(mode)+len(offer))%len(answers)]} //nolint:gosec // test ports are small
			if r.Answer == transport.AnswerAccepted {
				r.Version, r.CipherSuite = chosenFor[offer][0], chosenFor[offer][1]
				if shape&2 != 0 {
					r.Version, r.CipherSuite = uint16(shape)<<8|uint16(mode), uint16(len(banner)&0xffff) //nolint:gosec // masked to 16 bits
				}
			}
			if r.Answer == transport.AnswerDeclinedByVersion {
				// A version below the offer, or a number a server cannot have named.
				r.Named = namedBelow[offer]
				if shape&4 != 0 {
					r.Named = uint16(shape)<<8 | uint16(mode) //nolint:gosec // masked to 16 bits
				}
			}
			if shape&1 != 0 && mode&1 != 0 {
				r.Offer = settings.TLSOffer13
			}
			return r, nil
		}

		cfg := runCfg()
		cfg.Services = serviceCfg(443, 22)
		cfg.TLS = offerCfg(settings.KnownTLSOffers()...)
		w := int(shape%3) + 1
		cfg.Liveness.Concurrency, cfg.Services.Concurrency, cfg.Web.Concurrency, cfg.TLS.Concurrency = w, w, w, w
		run, err := e.enumerate(t.Context(), planOf("a.example.com", "b.example.com", "192.0.2.9"), cfg)
		if errors.Is(err, ErrAuditMismatch) {
			t.Fatalf("the log and the run disagree: %v", err)
		}
		b, encErr := EncodeRun(run)
		if encErr != nil {
			t.Fatalf("a run that Enumerate returned cannot be kept: %v\nrun: %+v", encErr, run)
		}
		back, decErr := DecodeRun(b)
		if decErr != nil {
			t.Fatalf("a record that was written cannot be read: %v", decErr)
		}
		if !reflect.DeepEqual(run, back) {
			t.Fatalf("the record read back is not the run kept:\n kept %+v\n back %+v", run, back)
		}
		if again, err := EncodeRun(back); err != nil || !bytes.Equal(again, b) {
			t.Fatalf("writing the record again gave other bytes or an error: %v", err)
		}
	})
}

// refusalFor is a refusal of one of the kinds the transport gives, picked by a byte.
func refusalFor(shape uint8, text error) error {
	switch shape % 4 {
	case 0:
		return refusal(authz.ErrOutOfScope)
	case 1:
		return refusal(authz.ErrAddressNotPermitted)
	case 2:
		return refusal(authz.ErrNotActive)
	}
	return errors.Join(transport.ErrRefused, text)
}

func FuzzReadingARecordNeverCrashesAndKeepsNothingItWouldNotWrite(f *testing.F) {
	rich := encoded(f, richRun(f))
	f.Add(rich)
	f.Add(append(bytes.Clone(rich), '\n'))
	f.Add([]byte(`{}`))
	f.Add([]byte(``))
	f.Add([]byte(`null`))
	f.Add([]byte(`{"liveness":{"result":{"hosts":[{},{},{}]}}}`))
	f.Add(bytes.ReplaceAll(rich, []byte(`"state"`), []byte(`"STATE"`)))
	f.Add(bytes.ReplaceAll(rich, []byte(`"live"`), []byte(`"dead"`)))
	for _, cut := range []int{1, 100, len(rich) / 2, len(rich) - 1} {
		f.Add(rich[:cut])
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		run, err := DecodeRun(data)
		if err != nil {
			if !errors.Is(err, ErrBadRecord) {
				t.Fatalf("a refusal that is not ErrBadRecord: %v", err)
			}
			if len(err.Error()) > 500 {
				t.Fatalf("a refusal that quotes its input (%d bytes): %.200s", len(err.Error()), err)
			}
			return
		}
		// What is accepted is valid, and is what would be written for it.
		if err := run.Validate(); err != nil {
			t.Fatalf("an accepted record does not validate: %v", err)
		}
		again, err := EncodeRun(run)
		if err != nil {
			t.Fatalf("an accepted record cannot be written: %v", err)
		}
		var compact bytes.Buffer
		if err := jsonCompact(&compact, bytes.TrimSuffix(data, []byte("\n"))); err != nil || !bytes.Equal(compact.Bytes(), again) {
			t.Fatalf("an accepted record is not the bytes that would be written for it")
		}
	})
}

// FuzzTheShapeChecksAgreeWithTheCleaners holds the checks that a stored record's
// text is judged by to the cleaners that make it: what a cleaner produces always
// passes, and what passes is something the cleaner would leave alone.
func FuzzTheShapeChecksAgreeWithTheCleaners(f *testing.F) {
	for _, s := range []string{"", "plain", "two  spaces", " lead", "trail ", "a\nb", "café \u202e x", "\xff\xfe", "\u2028x", "a\u00a0b", "x…", "…"} {
		f.Add(s, uint8(5))
	}
	f.Fuzz(func(t *testing.T, s string, limit uint8) {
		n := int(limit)
		if got := plainN(s, n); !isPlain(got, n, true) {
			t.Fatalf("plainN(%q, %d) = %q, which is not plain by the check", s, n, got)
		}
		if isPlain(s, n, true) {
			// Text the check accepts is text the cleaner would have left alone, up to
			// the one thing it adds: an ellipsis at a cut, which it would cut again.
			if got := plainN(s, n); got != s && len([]rune(s)) != n+1 {
				t.Fatalf("isPlain(%q, %d) holds but plainN gives %q", s, n, got)
			}
		}
		if got, _ := bannerText([]byte(s), n); !isBannerText(got, n) {
			t.Fatalf("bannerText(%q, %d) = %q, which is not banner text by the check", s, n, got)
		}
		if isBannerText(s, n) {
			if got, cut := bannerText([]byte(s), n); got != s || cut {
				t.Fatalf("isBannerText(%q, %d) holds but bannerText gives %q (cut %v)", s, n, got, cut)
			}
		}
	})
}

// jsonCompact is json.Compact, named for the test that uses it.
func jsonCompact(dst *bytes.Buffer, src []byte) error { return json.Compact(dst, src) }
