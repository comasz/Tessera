package enum

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/comasz/tessera/internal/discovery"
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
