package posture

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/settings"
)

// FuzzTheProtocolCheckNeverClaimsWhatTheOffersDoNotShow gives the check any mix of
// answers to the seven offers (any of them left out), any versions and suites
// (including text a server might make up), answers from up to three addresses, and
// a service run that did or did not complete a handshake and said anything about
// its version. Whatever comes back must be kept by the registry, and every claim in
// it must be backed by an answer in what the check was given: that is checked here
// from the offers themselves, not from the check's own rules.
func FuzzTheProtocolCheckNeverClaimsWhatTheOffersDoNotShow(f *testing.F) {
	f.Add([]byte{1, 1, 1, 1, 1, 1, 1}, []byte{0, 0, 0, 0, 0, 0, 0}, []byte{0, 0, 0, 0, 0, 0, 0}, "extra", uint8(0), uint8(0), uint8(0), uint8(0), uint8(7), uint8(0), uint8(255))
	f.Add([]byte{0, 1, 1, 2, 0, 6, 5}, []byte{0, 1, 2, 3, 0, 1, 2}, []byte{0, 1, 2, 3, 4, 0, 1}, "TLS_RSA_WITH_RC4_128_SHA", uint8(0), uint8(0), uint8(1), uint8(2), uint8(0), uint8(3), uint8(16))
	f.Add([]byte{0, 3, 3, 3, 3, 3, 3}, []byte{255, 255, 255, 255, 255, 255, 255}, []byte{255, 255, 255, 255, 255, 255, 255}, "\x00\xff\n", uint8(1), uint8(1), uint8(5), uint8(0), uint8(127), uint8(0), uint8(0))
	// Servers that name a version: SSL 3.0 to every offer; TLS 1.0 to the offers above
	// it with its own declined; TLS 1.1 the same; and each from two addresses.
	f.Add([]byte{3, 3, 3, 3, 3, 3, 3}, []byte{5, 5, 5, 5, 5, 5, 5}, []byte{0, 0, 0, 0, 0, 0, 0}, "", uint8(0), uint8(0), uint8(0), uint8(0), uint8(0), uint8(7), uint8(255))
	f.Add([]byte{1, 3, 3, 3, 1, 1, 1}, []byte{0, 0, 0, 0, 0, 0, 0}, []byte{0, 0, 0, 0, 0, 0, 0}, "", uint8(0), uint8(0), uint8(0), uint8(0), uint8(0), uint8(7), uint8(255))
	f.Add([]byte{1, 1, 3, 3, 1, 1, 1}, []byte{0, 0, 1, 1, 0, 0, 0}, []byte{0, 0, 0, 0, 0, 0, 0}, "", uint8(0), uint8(0), uint8(0), uint8(0), uint8(0), uint8(7), uint8(255))
	f.Add([]byte{3, 3, 3, 3, 3, 3, 3}, []byte{5, 0, 5, 1, 5, 0, 5}, []byte{0, 0, 0, 0, 0, 0, 0}, "", uint8(0b1010101), uint8(0), uint8(0), uint8(0), uint8(0), uint8(2), uint8(0))
	f.Fuzz(func(t *testing.T, states, versions, suites []byte, text string, addrMask, seenBits, usualKind, usualAddr, omit, evidence, chars uint8) {
		names := settings.KnownTLSOffers()
		kinds := []enum.OfferState{enum.OfferAccepted, enum.OfferDeclinedByAlert, enum.OfferDeclinedByClose, enum.OfferDeclinedByVersion, enum.OfferNoAnswer, enum.OfferRefused, enum.OfferFailed, enum.OfferNotChecked}
		words := []string{"TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3", "", "SSL 3.0", text}
		suiteList := []string{suiteGCM, suiteRSACBC, suiteRC4, suite3DES, suiteRC4RSA, suite13, suiteECDHECBC, text, "TLS_" + text + "_RC4_" + text}
		addrs := []netip.Addr{addr("192.0.2.10"), addr("192.0.2.11"), addr("2001:db8::1")}
		pick := func(b []byte, i int, n int) int {
			if i >= len(b) {
				return 0
			}
			return int(b[i]) % n
		}
		var offers []enum.OfferResult
		for i, name := range names {
			if omit&(1<<i) != 0 {
				continue
			}
			o := enum.OfferResult{Offer: name, State: kinds[pick(states, i, len(kinds))]}
			if answered(o) {
				o.Addr = addrs[(int(addrMask)>>i)%len(addrs)]
			}
			if o.State == enum.OfferAccepted {
				o.Version = words[pick(versions, i, len(words))]
				o.CipherSuite = suiteList[pick(suites, i, len(suiteList))]
			} else if o.State == enum.OfferDeclinedByVersion {
				o.Named = words[pick(versions, i, len(words))]
			} else if o.State != enum.OfferDeclinedByAlert && o.State != enum.OfferDeclinedByClose {
				o.Why = "not answered"
			}
			offers = append(offers, o)
		}
		var usual *enum.TLSInfo
		if seenBits%2 == 1 {
			usual = &enum.TLSInfo{Addr: addrs[int(usualAddr)%len(addrs)], Version: words[int(usualKind)%len(words)], CipherSuite: suiteGCM}
		}
		run := prRun(usual, offers)
		// A record whose port says a handshake completed while the services step holds none.
		if seenBits&2 != 0 {
			run.Services.Result.Hosts = nil
		}
		cfg := ProtocolConfig{MaxEvidence: 1 + int(evidence)%10, MaxFactChars: 16 + int(chars)}
		c, err := NewTLSProtocols(cfg)
		if err != nil {
			t.Fatal(err)
		}
		out, err := c.Examine(run)
		if err != nil {
			t.Fatal(err)
		}
		if out.Examined+out.Unreached != 1 {
			t.Fatalf("counts %d and %d for one port", out.Examined, out.Unreached)
		}
		lims := Limits{MaxObservations: 1000, MaxEvidence: cfg.MaxEvidence, MaxFactChars: cfg.MaxFactChars}
		if _, _, err := accept(c.Declare(), lims, run, out); err != nil {
			t.Fatalf("the registry refused the output: %v", err)
		}
		for _, n := range out.Notes {
			if n.Name != "a.example.com" || n.Port != 443 {
				t.Fatalf("a note about %s:%d", n.Name, n.Port)
			}
			for _, fact := range n.Evidence {
				if len(fact.Value) > cfg.MaxFactChars || !printable(fact.Value) {
					t.Fatalf("fact %q of %q", fact.Label, n.Title)
				}
			}
		}

		// What the offers show, worked out again from the offers alone.
		got := map[string]bool{}
		for _, n := range out.Notes {
			got[n.Title] = true
		}
		var accepted []enum.OfferResult
		byName := map[string]enum.OfferResult{}
		addrSet := map[netip.Addr]bool{}
		for _, o := range offers {
			byName[o.Offer] = o
			if answered(o) {
				addrSet[o.Addr] = true
			}
			if o.State == enum.OfferAccepted {
				accepted = append(accepted, o)
			}
		}
		took := func(match func(enum.OfferResult) bool) bool {
			for _, o := range accepted {
				if match(o) {
					return true
				}
			}
			return false
		}
		version := func(v string) bool { return took(func(o enum.OfferResult) bool { return o.Version == v }) }
		suiteHas := func(prefix, part string) func(enum.OfferResult) bool {
			return func(o enum.OfferResult) bool {
				return strings.HasPrefix(o.CipherSuite, prefix) && strings.Contains(o.CipherSuite, part)
			}
		}
		// The port says a handshake completed when the offers were put. Claims that set
		// answers against each other need to read what it negotiated, and where from.
		tlsSeen := usual != nil
		seen12, seen13 := version("TLS 1.2"), version("TLS 1.3")
		oneServer := len(addrSet) <= 1
		if tlsSeen {
			readable := seenBits&2 == 0 && (usual.Version == "TLS 1.2" || usual.Version == "TLS 1.3")
			if !readable {
				oneServer = false
			} else {
				seen12 = seen12 || usual.Version == "TLS 1.2"
				seen13 = seen13 || usual.Version == "TLS 1.3"
				addrSet[usual.Addr] = true
				oneServer = len(addrSet) <= 1
			}
		}

		// A version a server named counts only on an offer declined by version, and only
		// when it is exactly one of the words.
		named := func(word string) bool {
			return slices.ContainsFunc(offers, func(o enum.OfferResult) bool { return o.State == enum.OfferDeclinedByVersion && o.Named == word })
		}
		claims := []struct {
			title string
			ok    bool
		}{
			{titleNamedSSL30, named("SSL 3.0")},
			{titleNamedTLS10, named("TLS 1.0") && !version("TLS 1.0")},
			{titleNamedTLS11, named("TLS 1.1") && !version("TLS 1.1")},
			{titleTLS10, version("TLS 1.0")},
			{titleTLS11, version("TLS 1.1")},
			{titleRC4, took(suiteHas("TLS_", "_RC4_"))},
			{title3DES, took(suiteHas("TLS_", "_3DES_"))},
			{titleRSA, took(func(o enum.OfferResult) bool { return strings.HasPrefix(o.CipherSuite, "TLS_RSA_WITH_") })},
			{titleUsual, !tlsSeen && len(accepted) > 0},
		}
		for _, cl := range claims {
			if got[cl.title] && !cl.ok {
				t.Fatalf("%q was said with nothing in the offers to show it: %+v", cl.title, offers)
			}
			if !got[cl.title] && cl.ok {
				t.Fatalf("%q was not said though the offers show it: %+v", cl.title, offers)
			}
		}
		// What a note of a version named says, worked out from the offers alone: the
		// version first, then the offers the first answer's address named it to.
		for _, nv := range []struct{ title, word string }{{titleNamedSSL30, "SSL 3.0"}, {titleNamedTLS10, "TLS 1.0"}, {titleNamedTLS11, "TLS 1.1"}} {
			if !got[nv.title] {
				continue
			}
			var first netip.Addr
			var listed []string
			for _, o := range offers {
				if o.State != enum.OfferDeclinedByVersion || o.Named != nv.word {
					continue
				}
				if len(listed) == 0 {
					first = o.Addr
				}
				if o.Addr == first {
					listed = append(listed, o.Offer)
				}
			}
			n := noteTitled(t, out, nv.title)
			if n.Evidence[0] != (Fact{enum.StepTLS, "Version named", nv.word}) {
				t.Fatalf("%q: the first fact is %+v", nv.title, n.Evidence[0])
			}
			if cfg.MaxEvidence >= 2 && n.Evidence[1] != (Fact{enum.StepTLS, "Named to offers", clean(strings.Join(listed, ", "), cfg.MaxFactChars)}) {
				t.Fatalf("%q: the offers are %+v, want %q (offers %+v)", nv.title, n.Evidence[1], listed, offers)
			}
			if first.IsValid() && !slices.Contains(n.Evidence, Fact{enum.StepTLS, "Answered from", clean(first.String(), cfg.MaxFactChars)}) && len(n.Evidence) < cfg.MaxEvidence {
				t.Fatalf("%q does not say where the answer came from: %+v", nv.title, n.Evidence)
			}
		}
		d12, d13 := byName[settings.TLSOffer12], byName[settings.TLSOffer13]
		// A server that named TLS 1.2 or 1.3 in declining an offer said it would speak one.
		namedModern := false
		for _, o := range offers {
			namedModern = namedModern || (o.State == enum.OfferDeclinedByVersion && (o.Named == "TLS 1.2" || o.Named == "TLS 1.3"))
		}
		if got[titleOnlyOlder] {
			ok := oneServer && !tlsSeen && declined(d12) && declined(d13) && !seen12 && !seen13 && (version("TLS 1.0") || version("TLS 1.1")) && !namedModern
			if !ok {
				t.Fatalf("only-older was said with nothing to show it: %+v (usual %+v)", offers, usual)
			}
		}
		if got[titleNo13] {
			ok := oneServer && declined(d13) && seen12 && !seen13
			if !ok {
				t.Fatalf("TLS 1.3 not seen was said with nothing to show it: %+v (usual %+v)", offers, usual)
			}
		}
	})
}
