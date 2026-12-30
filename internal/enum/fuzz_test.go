package enum

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/discovery"
	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

// FuzzSpellingAndText throws arbitrary strings at the two functions that keep
// stray bytes out of a result: the one that settles how a name is written, and
// the one that cleans text before it is shown.
func FuzzSpellingAndText(f *testing.F) {
	for _, s := range []string{
		"", "www.example.com", "WWW.Example.COM.", "example.com..", "192.0.2.7", "::ffff:192.0.2.7", "2001:DB8::1",
		"fe80::1%eth0", "a b", "a/b", ".", "..", "x\x00y", "\u202e", "bad\xffbytes", strings.Repeat("a", 300),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if got, ok := canonical(s); ok {
			if !plainName(got) || len(got) > 253 || strings.HasSuffix(got, ".") || strings.HasPrefix(got, ".") {
				t.Fatalf("canonical(%q) = %q is not a plain name", s, got)
			}
			if again, ok := canonical(got); !ok || again != got {
				t.Fatalf("canonical is not stable: %q -> %q -> %q", s, got, again)
			}
			if got != strings.ToLower(got) {
				t.Fatalf("canonical(%q) = %q has capitals", s, got)
			}
		}
		p := plain(s)
		for _, r := range p {
			if !unicode.IsPrint(r) {
				t.Fatalf("plain(%q) = %q holds %U", s, p, r)
			}
		}
		if n := len([]rune(p)); n > maxWhy+1 {
			t.Fatalf("plain(%q) is %d characters", s, n)
		}
		if plain(p) != p {
			t.Fatalf("plain is not stable: %q -> %q -> %q", s, p, plain(p))
		}
	})
}

// FuzzAPlanOnlyHoldsWhatTheScopeContains puts an arbitrary candidate name in
// front of a fixed scope. Whatever comes out is a name the scope contains, in
// its one spelling, and a run over it asks the prober about nothing else.
func FuzzAPlanOnlyHoldsWhatTheScopeContains(f *testing.F) {
	scope := mustScope(f, "example.com", "*.apps.example.com", "192.0.2.7", "2001:db8::7")
	for _, s := range []string{
		"", "example.com", "www.example.com", "a.apps.example.com", "x.a.apps.example.com", "A.APPS.EXAMPLE.COM.",
		"a.apps.example.com..", "192.0.2.7", "[2001:db8::7]", "a.apps.example.com\n", "a.apps.example.com\x00.evil.net",
		"a.apps.example.com@evil.net", "a.apps.example.com:80", "a.apps.example.com/x", "evilexample.com",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		plan := NewPlan(scope, []discovery.Candidate{candidate(name, discovery.SourceCT)})
		for _, tg := range plan.Targets {
			if !scope.Contains(tg.Name) {
				t.Fatalf("%q put %q in the plan, and the scope does not contain it", name, tg.Name)
			}
			if got, ok := canonical(tg.Name); !ok || got != tg.Name {
				t.Fatalf("%q put %q in the plan, which is not written the one way", name, tg.Name)
			}
		}
		p := &fakeProber{banner: accepts(443)}
		if _, err := CheckLiveness(t.Context(), p, plan, config()); err != nil {
			t.Fatal(err)
		}
		for _, c := range p.all() {
			if !scope.Contains(c.host) {
				t.Fatalf("%q led to a %s call about %q, which the scope does not contain", name, c.kind, c.host)
			}
		}
	})
}

// FuzzBannerText throws arbitrary bytes at the cleaner for what a server says
// first. Whatever it sends, what is kept is printable ASCII with single blanks,
// within the limit, and cleaning it again changes nothing.
func FuzzBannerText(f *testing.F) {
	for _, s := range []string{
		"", "SSH-2.0-OpenSSH_9.6\r\n", "220 mail.example.com ESMTP\r\n", "\x00", "\x1b[2J", "J\x00\x00\x00\n5.7.30-log\x00",
		"a\xe2\x80\xaeb", "\xff\xfe", strings.Repeat("a", 400), "  a  b  ", "a \x00 b",
	} {
		f.Add([]byte(s), uint8(16))
		f.Add([]byte(s), uint8(200))
	}
	f.Fuzz(func(t *testing.T, data []byte, limit uint8) {
		n := int(limit) + 1
		got, cut := bannerText(data, n)
		if len(got) > n || !utf8.ValidString(got) {
			t.Fatalf("bannerText(%q, %d) = %q", data, n, got)
		}
		for i := range len(got) {
			if c := got[i]; c != ' ' && (c < 0x21 || c > 0x7e) {
				t.Fatalf("bannerText(%q, %d) = %q holds %#x", data, n, got, c)
			}
		}
		if strings.HasPrefix(got, " ") || strings.HasSuffix(got, " ") || strings.Contains(got, "  ") {
			t.Fatalf("bannerText(%q, %d) = %q has stray blanks", data, n, got)
		}
		if again, cutAgain := bannerText([]byte(got), n); again != got || cutAgain {
			t.Fatalf("cleaning is not stable: %q -> %q -> %q (cut %v)", data, got, again, cutAgain)
		}
		if !cut && len(data) == 0 && got != "" {
			t.Fatalf("no bytes gave text %q", got)
		}
	})
}

// FuzzWhatACertificateSaysIsCleanAndBounded builds a certificate from arbitrary
// text and checks the summary of it: every text is plain and within its limit,
// and no more names are kept than the limit allows.
func FuzzWhatACertificateSaysIsCleanAndBounded(f *testing.F) {
	for _, s := range []string{"", "www.example.com", "\u202e", "a\x00b", "\x1b[2J\r\n", strings.Repeat("a", 600), "bad\xffbytes"} {
		f.Add(s, s, s, s)
	}
	f.Fuzz(func(t *testing.T, cn, org, san, problem string) {
		cert := &x509.Certificate{
			Subject:  pkix.Name{CommonName: cn, Organization: []string{org}},
			Issuer:   pkix.Name{CommonName: org, Organization: []string{cn}},
			DNSNames: []string{san, cn, org, san + "." + cn},
		}
		hs := &transport.Handshake{ServerName: san, PeerCertificates: []*x509.Certificate{cert}}
		if problem != "" {
			hs.VerifyError = errors.New(problem)
		}
		d := &detector{cfg: ServiceConfig{MaxCertNames: 2}}
		info := d.tlsInfo(hs)
		texts := []string{info.ServerName, info.Problem, info.Certificate.Subject, info.Certificate.Issuer}
		texts = append(texts, info.Certificate.Names...)
		for _, text := range texts {
			if plainN(text, 1<<20) != text {
				t.Fatalf("a text in the summary is not plain: %q", text)
			}
			if n := len([]rune(text)); n > maxWhy+1 {
				t.Fatalf("a text of %d characters", n)
			}
		}
		if len(info.Certificate.Names) != 2 || info.Certificate.NamesTotal != 4 {
			t.Fatalf("names %d of %d", len(info.Certificate.Names), info.Certificate.NamesTotal)
		}
	})
}

// FuzzAServiceRunAsksOnlyAboutPlainNamesAndTheConfiguredPorts puts an arbitrary
// name in a liveness result. Whatever it is, the prober is asked about at most
// that name in its one spelling, on the configured ports, and never for a lookup.
func FuzzAServiceRunAsksOnlyAboutPlainNamesAndTheConfiguredPorts(f *testing.F) {
	for _, s := range []string{
		"", "www.example.com", "WWW.Example.COM.", "example.com..", "192.0.2.7", "::ffff:192.0.2.7", "fe80::1%eth0",
		"a b", "a/b", "x\x00y", "\u202e", "bad\xffbytes", "a.example.com:443", "http://a.example.com", strings.Repeat("a", 300),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		live := Result{Hosts: []Host{{Name: name, State: StateLive}}}
		p := &fakeProber{banner: listening(map[int]string{22: "x", 443: ""})}
		res, err := DetectServices(t.Context(), p, live, serviceCfg(22, 443))
		if err != nil {
			t.Fatal(err)
		}
		want, ok := canonical(name)
		for _, c := range p.all() {
			if !ok || c.host != want || c.kind == "resolve" || (c.port != 22 && c.port != 443) {
				t.Fatalf("%q led to a %s call about %q on port %d", name, c.kind, c.host, c.port)
			}
		}
		if ok != (len(res.Hosts) == 1) || (!ok && res.Invalid != 1) {
			t.Fatalf("%q: ok %v, hosts %d, invalid %d", name, ok, len(res.Hosts), res.Invalid)
		}
	})
}

// FuzzWhatAServerSaysInAPageIsCleanAndBounded gives a page arbitrary header
// names and values, an arbitrary protocol and an arbitrary redirect. Whatever it
// is, only the headers on the list are kept, each once and in the order of the
// list, every text is printable ASCII within its limit, and no count is wrong.
func FuzzWhatAServerSaysInAPageIsCleanAndBounded(f *testing.F) {
	for _, s := range []string{
		"", "nginx/1.25", "\x00\x1b[2J", "a\r\nb", "\u202e", "bad\xffbytes", strings.Repeat("a", 600), " a ,  b ", ",,,", "x, y",
	} {
		f.Add("Server", s, s, s, s, s, uint8(20), uint16(301))
		f.Add("x-frame-options", s, s, s, s, s, uint8(200), uint16(200))
		f.Add("Set-Cookie", s, s, s, s, s, uint8(5), uint16(0))
	}
	f.Fuzz(func(t *testing.T, key, v1, v2, proto, host, path string, limit uint8, status uint16) {
		n := int(limit) + 1
		pg := &transport.Page{
			Status: int(status), Proto: proto,
			Header: map[string][]string{key: {v1, v2}, "Server": {v2}, "Set-Cookie": {v1}, "X-Secret": {v2}},
		}
		if status%3 == 0 {
			pg.Redirect = &transport.Redirect{Status: 301, Readable: v1 != "", Scheme: proto, Host: host, Port: int(status) * 3, Path: path}
		}
		w := &webReader{cfg: WebConfig{MaxHeaderChars: n}}
		facts, ok := w.pageFacts("a.example.com", pg)
		if ok != (status >= 100 && status <= 999) {
			t.Fatalf("status %d: ok %v", status, ok)
		}
		if !ok {
			return
		}
		clean := func(what, s string, limit int) {
			if len(s) > limit || !printableASCII(s) || strings.HasPrefix(s, " ") || strings.HasSuffix(s, " ") {
				t.Fatalf("%s = %q (limit %d)", what, s, limit)
			}
		}
		clean("proto", facts.Proto, maxProtoText)
		last := -1
		for _, h := range facts.Headers {
			at := slices.Index(webHeaders, h.Name)
			if at < 0 || at <= last {
				t.Fatalf("header %q is not on the list, or is out of order or repeated: %+v", h.Name, facts.Headers)
			}
			last = at
			clean("header "+h.Name, h.Value, n)
			if h.Count < 1 || h.Count > 4 {
				t.Fatalf("header %s counted %d times", h.Name, h.Count)
			}
		}
		if r := facts.Redirect; r != nil {
			clean("scheme", r.Scheme, maxSchemeText)
			clean("host", r.Host, maxNameText)
			clean("path", r.Path, n)
			if strings.ContainsAny(r.Path, "?#") || r.Port < 0 || r.Port > 65535 || (!r.Readable && (r.Scheme != "" || r.Host != "" || r.Path != "" || r.Port != 0 || r.SameName)) {
				t.Fatalf("redirect = %+v", *r)
			}
		}
	})
}

// FuzzHeaderTextIsBoundedAndStable joins arbitrary values and checks the text is
// within the limit, clean, and says it was cut when something was lost.
func FuzzHeaderTextIsBoundedAndStable(f *testing.F) {
	for _, s := range []string{"", "a", "a, b", strings.Repeat("a", 300), "\x00", "a\x00b"} {
		f.Add(s, s, s, uint8(10))
	}
	f.Fuzz(func(t *testing.T, a, b, c string, limit uint8) {
		n := int(limit) + 1
		text, cut := headerText([]string{a, b, c}, n)
		if len(text) > n || !printableASCII(text) || strings.HasSuffix(text, " ") || strings.HasPrefix(text, " ") {
			t.Fatalf("headerText(%q, %q, %q, %d) = %q", a, b, c, n, text)
		}
		var whole strings.Builder
		for _, v := range []string{a, b, c} {
			if t, _ := bannerText([]byte(v), 1<<20); t != "" {
				if whole.Len() > 0 {
					whole.WriteString(", ")
				}
				whole.WriteString(t)
			}
		}
		if lost := whole.Len() > len(text); lost && !cut {
			t.Fatalf("text %q is shorter than %q and does not say it was cut", text, whole.String())
		}
		if !strings.HasPrefix(whole.String(), text) {
			t.Fatalf("text %q is not the start of %q", text, whole.String())
		}
	})
}

// FuzzARunThatKeepsTheRecordContractAlwaysAgreesWithTheLog gives every call a
// way to end, picked from the bytes it is given, over every door and with names
// running side by side, while the stand-in for the transport writes the records
// the transport writes for that ending. Whatever the mix, the run's accounting
// must find the log and the run in agreement, and the record must be in order:
// a step after one that ended the run did not run, and the log's count for the
// run is what the run says it is.
func FuzzARunThatKeepsTheRecordContractAlwaysAgreesWithTheLog(f *testing.F) {
	for _, seed := range [][]byte{
		{0}, {1}, {2, 3}, {0, 0, 0, 1, 2, 3, 4, 5}, {6}, {0, 0, 7}, {5, 5, 5, 5, 0, 0, 0}, {8, 0, 8, 0}, {0, 1, 2, 3, 4, 5, 6, 7, 8},
	} {
		f.Add(seed, uint8(3), uint8(1))
	}
	f.Fuzz(func(t *testing.T, outcomes []byte, names, workers uint8) {
		if len(outcomes) == 0 {
			outcomes = []byte{0}
		}
		var list []string
		for i := range int(names%6) + 1 {
			list = append(list, "h"+string(rune('a'+i))+".example.com")
		}
		e := newRunEnv(t)
		var n atomic.Int64
		next := func() byte { return outcomes[int(n.Add(1)-1)%len(outcomes)] % 9 }
		// pick turns a byte into how one call ends, for any door.
		pick := func(b byte, ok func() error) error {
			switch b {
			case 0:
				return ok()
			case 1:
				return errConnRefused
			case 2:
				return fmt.Errorf("slot: %w", transport.ErrRateLimited)
			case 3:
				return fmt.Errorf("%w: not built", transport.ErrInvalidRequest)
			case 4:
				return refusal(authz.ErrOutOfScope)
			case 5:
				return refusal(authz.ErrAddressNotPermitted)
			case 6:
				return refusal(authz.ErrNotActive)
			case 7:
				return refusal(authz.ErrAuditWrite)
			}
			return errNoConnection
		}
		e.p.resolve = func(_ context.Context, host string) (*transport.Resolution, error) {
			if err := pick(next(), func() error { return nil }); err != nil {
				return nil, err
			}
			return &transport.Resolution{Host: host, Addrs: []netip.Addr{docAddr}}, nil
		}
		e.p.banner = func(_ context.Context, _ string, port int) (*transport.Banner, error) {
			if err := pick(next(), func() error { return nil }); err != nil {
				return nil, err
			}
			return &transport.Banner{Addr: docAddr, Port: uint16(port)}, nil //nolint:gosec // test ports are small
		}
		e.p.handshake = func(_ context.Context, _ string, _ int) (*transport.Handshake, error) {
			if err := pick(next(), func() error { return errNotTLS }); err != nil {
				return nil, err
			}
			return nil, errNotTLS
		}
		e.p.page = func(_ context.Context, _ string, port int, secure bool) (*transport.Page, error) {
			if err := pick(next(), func() error { return nil }); err != nil {
				return nil, err
			}
			pg := ok(nil)
			pg.Port, pg.Secure = port, secure
			return pg, nil
		}

		e.p.offer = func(_ context.Context, _ string, port int, offer string) (*transport.OfferResult, error) {
			if err := pick(next(), func() error { return nil }); err != nil {
				return nil, err
			}
			return reply(offer, port, transport.AnswerDeclinedByAlert), nil
		}

		cfg := runCfg()
		cfg.TLS = offerCfg(settings.TLSOffer10, settings.TLSOffer12, settings.TLSOffer13)
		w := int(workers%3) + 1
		cfg.Liveness.Concurrency, cfg.Services.Concurrency, cfg.Web.Concurrency, cfg.TLS.Concurrency = w, w, w, w
		run, err := e.enumerate(t.Context(), planOf(list...), cfg)
		if errors.Is(err, ErrAuditMismatch) || !run.Consistent() {
			t.Fatalf("outcomes %v over %d names and %d workers: the log and the run disagree: %v (%v)", outcomes, len(list), w, err, run.AuditProblems())
		}
		if got := len(e.sink.Records()); run.Records != got || run.Unattributed != 0 {
			t.Fatalf("the run says %d records (%d unattributed), the log holds %d", run.Records, run.Unattributed, got)
		}
		steps := []StepInfo{run.Liveness.StepInfo, run.Services.StepInfo, run.Web.StepInfo, run.TLS.StepInfo}
		ended := false
		for _, s := range steps {
			switch {
			case ended && s.State != StepNotRun:
				t.Fatalf("step %s is %s after a step ended the run", s.Name, s.State)
			case s.State == StepStopped:
				ended = true
			case s.State == StepOff || s.State == StepNotRun && !ended:
				t.Fatalf("step %s is %s in a run with every step on and none ended", s.Name, s.State)
			}
		}
		if ended != (run.State != RunComplete) || (run.State != RunComplete) != (err != nil) {
			t.Fatalf("run state %s, error %v, and a step ending the run (%v) do not match", run.State, err, ended)
		}
		if err := authz.VerifyChain(e.sink.Records()); err != nil {
			t.Fatal(err)
		}
	})
}

// FuzzAnOffersRunAsksOnlyAboutPlainNamesAndTheOpenSilentPortsOfAServiceResult
// gives a service result an arbitrary name and arbitrary ports in arbitrary
// states, with a server that spoke or did not. Whatever it is, the prober is
// asked only for offers, only in the one spelling of a plain name, only on a port
// that was open with a silent server, never twice for the same offer, and never
// for a lookup, a banner, a handshake or a page.
func FuzzAnOffersRunAsksOnlyAboutPlainNamesAndTheOpenSilentPortsOfAServiceResult(f *testing.F) {
	for _, s := range []string{
		"", "www.example.com", "WWW.Example.COM.", "example.com..", "192.0.2.7", "::ffff:192.0.2.7", "fe80::1%eth0",
		"a b", "a/b", "x\x00y", "\u202e", "bad\xffbytes", "a.example.com:443", strings.Repeat("a", 300),
	} {
		f.Add(s, 443, 80, uint8(0), uint8(3))
		f.Add(s, 0, 65536, uint8(5), uint8(1))
		f.Add(s, 443, 443, uint8(2), uint8(7))
	}
	f.Fuzz(func(t *testing.T, name string, port1, port2 int, kinds, answers uint8) {
		mk := func(port int, kind uint8) PortResult {
			switch kind % 6 {
			case 0:
				return silentPort(port, true)
			case 1:
				return silentPort(port, false)
			case 2:
				return speakingPort(port, "SSH-2.0-x")
			case 3:
				return shutPort(port)
			case 4:
				return PortResult{Port: port, State: PortRefused, Why: "refused"}
			}
			return PortResult{Port: port, State: PortNotChecked, Why: whyNotReached}
		}
		svc := servicesOf(hostWith(name, mk(port1, kinds), mk(port2, kinds>>3)))
		p := &fakeProber{offer: func(_ context.Context, _ string, port int, offer string) (*transport.OfferResult, error) {
			switch answers % 6 {
			case 0:
				return reply(offer, port, transport.AnswerAccepted), nil
			case 1:
				return reply(offer, port, transport.AnswerDeclinedByAlert), nil
			case 2:
				return reply(offer, port, transport.AnswerDeclinedByClose), nil
			case 3:
				return nil, errNotTLS
			case 4:
				return reply(offer, port, transport.AnswerDeclinedByVersion), nil
			}
			return nil, errNoConnection
		}}
		cfg := offerCfg()
		res, err := PutOffers(t.Context(), p, svc, cfg)
		if err != nil {
			t.Fatal(err)
		}
		want, ok := canonical(name)
		asked := map[string]bool{}
		for _, c := range p.all() {
			key := fmt.Sprintf("%s:%d/%s", c.host, c.port, c.offer)
			if !ok || c.host != want || c.kind != "offer" || asked[key] || !slices.Contains(cfg.Offers, c.offer) {
				t.Fatalf("%q led to a %s call %s", name, c.kind, key)
			}
			asked[key] = true
			silent := false
			for i, port := range []int{port1, port2} {
				kind := kinds
				if i == 1 {
					kind >>= 3
				}
				if port == c.port && (kind%6 == 0 || kind%6 == 1) && port >= 1 && port <= 65535 {
					silent = true
				}
			}
			if !silent {
				t.Fatalf("an offer was put to port %d, which was not open with a silent server", c.port)
			}
		}
		if res.Offers != len(p.all()) {
			t.Fatalf("counted %d offers, the prober saw %d", res.Offers, len(p.all()))
		}
		for _, h := range res.Hosts {
			if h.Name != want {
				t.Fatalf("host %q for the name %q", h.Name, name)
			}
			for _, pr := range h.Ports {
				if len(pr.Offers) != len(cfg.Offers) {
					t.Fatalf("port %d holds %d offers, want %d", pr.Port, len(pr.Offers), len(cfg.Offers))
				}
				for i, o := range pr.Offers {
					if o.Offer != cfg.Offers[i] || o.Why != plain(o.Why) || (o.State != OfferAccepted && (o.Version != "" || o.CipherSuite != "")) {
						t.Fatalf("offer = %+v", o)
					}
				}
			}
		}
		if !ok && res.Invalid != 1 {
			t.Fatalf("%q: invalid %d", name, res.Invalid)
		}
	})
}

// FuzzWhatAServerAndATransportSayInAnOfferIsCleanAndBounded gives an offer an
// arbitrary error, an arbitrary answer and arbitrary numbers for a version and a
// suite. Whatever they are, the words kept are plain, bounded text; a version or
// a suite is kept only for an accepted offer; and nothing but a real answer is
// read as one.
func FuzzWhatAServerAndATransportSayInAnOfferIsCleanAndBounded(f *testing.F) {
	for _, s := range []string{"", "x", "line\r\nbreak", "\x00\x1b[2J", "\u202e", "bad\xffbytes", strings.Repeat("ab", 400)} {
		f.Add(s, uint8(0), uint16(0x0303), uint16(0xc02f), uint8(0))
		f.Add(s, uint8(2), uint16(0), uint16(0), uint8(3))
		f.Add(s, uint8(9), uint16(0xffff), uint16(0xffff), uint8(7))
	}
	f.Fuzz(func(t *testing.T, text string, answer uint8, version, suite uint16, how uint8) {
		var res *transport.OfferResult
		var err error
		switch how % 8 {
		case 0:
			res = &transport.OfferResult{Offer: "tls-1.2", Addr: docAddr, Port: 443, Answer: transport.Answer(answer), Version: version, CipherSuite: suite}
		case 1:
			err = errors.New(text)
		case 2:
			err = fmt.Errorf("%w: %s", transport.ErrNoConnection, text)
		case 3:
			err = refusal(errors.New(text))
		case 4:
			err = fmt.Errorf("%w: %s", transport.ErrRateLimited, text)
		case 5:
			err = fmt.Errorf("%w: %s", transport.ErrInvalidRequest, text)
		case 6:
			err = fmt.Errorf("%s: %w", text, transport.ErrNoSuchHost)
		default:
			res = &transport.OfferResult{Offer: text, Answer: transport.AnswerAccepted}
		}
		p := &fakeProber{offer: func(context.Context, string, int, string) (*transport.OfferResult, error) { return res, err }}
		out, _ := PutOffers(t.Context(), p, tlsHosts([]int{443, 8443}, "a.example.com"), offerCfg(settings.TLSOffer12, settings.TLSOffer13))
		for _, pr := range out.Hosts[0].Ports {
			for _, o := range pr.Offers {
				bad := o.Why != plain(o.Why) || len([]rune(o.Version)) > maxNameText+1 || len([]rune(o.CipherSuite)) > maxNameText+1 ||
					o.Version != plainN(o.Version, maxNameText) || o.CipherSuite != plainN(o.CipherSuite, maxNameText)
				switch o.State {
				case OfferAccepted:
					bad = bad || o.Version == "" || o.CipherSuite == "" || !o.Addr.IsValid() || o.Why != "" || o.Named != ""
				case OfferDeclinedByAlert, OfferDeclinedByClose:
					bad = bad || o.Version != "" || o.CipherSuite != "" || !o.Addr.IsValid() || o.Why != "" || o.Named != ""
				case OfferDeclinedByVersion:
					bad = bad || o.Version != "" || o.CipherSuite != "" || !o.Addr.IsValid() || o.Why != "" || !namedFits(o.Offer, o.Named)
				case OfferNoAnswer, OfferRefused, OfferFailed, OfferNotChecked:
					bad = bad || o.Version != "" || o.CipherSuite != "" || o.Addr.IsValid() || o.Why == "" || o.Named != ""
				default:
					bad = true
				}
				if bad {
					t.Fatalf("offer = %+v for %d/%q", o, how, text)
				}
			}
		}
		if res != nil && res.Answer != transport.AnswerAccepted && res.Answer != transport.AnswerDeclinedByAlert && res.Answer != transport.AnswerDeclinedByClose && res.Answer != transport.AnswerDeclinedByVersion && out.Count(OfferFailed) == 0 {
			t.Fatalf("answer %d was read as an answer", res.Answer)
		}
	})
}
