package posture

import (
	"net/netip"
	"testing"

	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/settings"
)

// FuzzThePQCheckNeverClaimsWhatTheGroupOfferDoesNotShow gives the check any mix of
// answers to the eight offers (any of them left out, some listed twice), any
// versions and suites (including text a server might make up), and answers from up
// to three addresses. Whatever comes back must be kept by the registry, and the one
// claim the check can make must be the one the group offer and the offer for TLS
// 1.3 show: that is worked out again here from the offers alone, not from the
// check's own rules.
func FuzzThePQCheckNeverClaimsWhatTheGroupOfferDoesNotShow(f *testing.F) {
	f.Add([]byte{1, 1, 1, 1, 1, 1, 1, 1}, []byte{0, 0, 0, 0, 0, 0, 0, 3}, []byte{0, 0, 0, 0, 0, 0, 0, 5}, "extra", uint8(0), uint8(0), uint8(0), uint8(7), uint8(255))
	f.Add([]byte{1, 1, 0, 0, 1, 1, 1, 1}, []byte{0, 0, 2, 3, 0, 0, 0, 3}, []byte{0, 0, 0, 5, 0, 0, 0, 5}, "", uint8(0), uint8(0), uint8(0), uint8(0), uint8(0))
	f.Add([]byte{1, 1, 0, 0, 1, 1, 1, 2}, []byte{0, 0, 2, 3, 0, 0, 0, 3}, []byte{0, 0, 0, 5, 0, 0, 0, 5}, "", uint8(0), uint8(0), uint8(0), uint8(0), uint8(0))
	f.Add([]byte{1, 1, 0, 0, 1, 1, 1, 3}, []byte{0, 0, 2, 3, 0, 0, 0, 3}, []byte{0, 0, 0, 5, 0, 0, 0, 5}, "", uint8(0), uint8(0), uint8(0), uint8(0), uint8(0))
	f.Add([]byte{3, 3, 3, 3, 3, 3, 3, 3}, []byte{5, 5, 5, 5, 5, 5, 5, 3}, []byte{0, 0, 0, 0, 0, 0, 0, 0}, "ZQ9", uint8(0), uint8(0), uint8(0), uint8(0), uint8(0))
	f.Add([]byte{0, 0, 0, 0, 0, 0, 0, 0}, []byte{0, 0, 0, 0, 0, 0, 0, 0}, []byte{0, 0, 0, 0, 0, 0, 0, 0}, "\x00\xff\n", uint8(0b10000000), uint8(0), uint8(0), uint8(0), uint8(0))
	f.Add([]byte{1, 3, 3, 3, 1, 1, 1, 1}, []byte{0, 3, 3, 3, 0, 0, 0, 3}, []byte{0, 5, 5, 5, 0, 0, 0, 5}, "", uint8(0b10001000), uint8(0), uint8(0), uint8(0), uint8(0))
	f.Fuzz(func(t *testing.T, states, versions, suites []byte, text string, addrMask, omit, again, evidence, chars uint8) {
		names := settings.KnownTLSOffers()
		kinds := []enum.OfferState{enum.OfferAccepted, enum.OfferDeclinedByAlert, enum.OfferDeclinedByClose, enum.OfferDeclinedByVersion, enum.OfferNoAnswer, enum.OfferRefused, enum.OfferFailed, enum.OfferNotChecked}
		words := []string{"TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3", "", "SSL 3.0", text}
		suiteList := []string{suiteGCM, suiteRSACBC, suiteRC4, suite3DES, suiteRC4RSA, suite13, suiteECDHECBC, text, suite13 + text}
		addrs := []netip.Addr{addr("192.0.2.10"), addr("192.0.2.11"), addr("2001:db8::1"), {}}
		pick := func(b []byte, i, n int) int {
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
				o.Addr = addrs[(int(addrMask)>>(i%4))%len(addrs)]
				if i == len(names)-1 {
					o.Addr = addrs[int(addrMask>>4)%len(addrs)]
				}
			}
			switch o.State {
			case enum.OfferAccepted:
				o.Version = words[pick(versions, i, len(words))]
				o.CipherSuite = suiteList[pick(suites, i, len(suiteList))]
			case enum.OfferDeclinedByVersion:
				o.Named = words[pick(versions, i, len(words))]
			case enum.OfferDeclinedByAlert, enum.OfferDeclinedByClose:
			default:
				o.Why = "not answered"
			}
			offers = append(offers, o)
		}
		// A record that lists an offer twice: the first answer is the one read.
		if again != 0 && len(offers) > 0 {
			dup := offers[int(again)%len(offers)]
			dup.State, dup.Addr, dup.Version, dup.CipherSuite = enum.OfferAccepted, addr("192.0.2.10"), "TLS 1.3", suite13
			offers = append(offers, dup)
		}
		run := prRun(nil, offers)
		cfg := KeyExchangeConfig{MaxEvidence: 1 + int(evidence)%10, MaxFactChars: 16 + int(chars)}
		c, err := NewPQKeyExchange(cfg)
		if err != nil {
			t.Fatal(err)
		}
		out, err := c.Examine(run)
		if err != nil {
			t.Fatal(err)
		}
		if out.Examined+out.Unreached != 1 || len(out.Notes) > 1 || len(out.Notes) != out.Examined {
			t.Fatalf("counts %d and %d and %d notes for one port", out.Examined, out.Unreached, len(out.Notes))
		}
		lims := Limits{MaxObservations: 1000, MaxEvidence: cfg.MaxEvidence, MaxFactChars: cfg.MaxFactChars}
		if _, _, err := accept(c.Declare(), lims, run, out); err != nil {
			t.Fatalf("the registry refused the output: %v", err)
		}

		// What the offers show, worked out again from the offers alone: the first offer of
		// each name is the one read.
		first := func(name string) (enum.OfferResult, bool) {
			for _, o := range offers {
				if o.Offer == name {
					return o, true
				}
			}
			return enum.OfferResult{}, false
		}
		g, haveG := first(group)
		var wantTitle, wantDetail string
		switch {
		case !haveG:
		case g.State == enum.OfferAccepted && g.Version == "TLS 1.3":
			wantTitle, wantDetail = titlePQAccepted, pqWording(pqAccepted).detail
		case g.State == enum.OfferAccepted:
		case g.State == enum.OfferDeclinedByClose:
			wantTitle, wantDetail = titlePQClosed, pqWording(pqClosed).detail
		case g.State == enum.OfferDeclinedByAlert || g.State == enum.OfferDeclinedByVersion:
			wantTitle, wantDetail = titlePQDeclined, pqWording(pqDeclined).detail
			if d, ok := first(settings.TLSOffer13); ok && g.Addr.IsValid() && d.Addr == g.Addr {
				switch d.State {
				case enum.OfferAccepted:
					if d.Version == "TLS 1.3" {
						wantDetail += pqSameServerTookTLS13
					}
				case enum.OfferDeclinedByAlert, enum.OfferDeclinedByVersion:
					wantDetail += pqServerDeclinedTLS13
				}
			}
		}
		if wantTitle == "" {
			if len(out.Notes) != 0 || out.Unreached != 1 {
				t.Fatalf("a claim %q from offers that do not show one: %+v", titlesOf(out), g)
			}
			return
		}
		if len(out.Notes) != 1 {
			t.Fatalf("no note, want %q", wantTitle)
		}
		n := out.Notes[0]
		if n.Title != wantTitle || n.Detail != wantDetail || n.Name != "a.example.com" || n.Port != 443 {
			t.Fatalf("note %q (%q), want %q (%q)", n.Title, n.Detail, wantTitle, wantDetail)
		}
		// Every fact is within its limit and plain. (That no text a server made up is in a
		// title or a detail is held by a test with a marker no wording can contain.)
		for _, fact := range n.Evidence {
			if len(fact.Value) > cfg.MaxFactChars || !printable(fact.Value) {
				t.Fatalf("fact %q of %q", fact.Label, n.Title)
			}
		}
	})
}
