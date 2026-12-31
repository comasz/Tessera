package posture

import (
	"slices"
	"strings"
	"testing"

	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/settings"
)

// A server that speaks only an older version often does not say no with an alert.
// It answers the hello with a ServerHello at the version it has, and the offers
// step keeps that as a decline by version, with the version the server named.

// prNamed is an offer a server declined by naming a version below the offer's.
func prNamed(offer, named string) enum.OfferResult {
	return enum.OfferResult{Offer: offer, State: enum.OfferDeclinedByVersion, Addr: addr("192.0.2.10"), Named: named}
}

// prOldServer is a server that speaks TLS 1.0 and nothing else, as one of the old
// ones does: it takes TLS 1.0, names TLS 1.0 to the offers above it, and has no
// weak suite to take in the offers for the families.
func prOldServer() []enum.OfferResult {
	return []enum.OfferResult{
		prAccept(settings.TLSOffer10, "TLS 1.0", suiteECDHECBC), prNamed(settings.TLSOffer11, "TLS 1.0"),
		prNamed(settings.TLSOffer12, "TLS 1.0"), prNamed(settings.TLSOffer13, "TLS 1.0"),
		prAlert(settings.TLSOfferRC4), prAlert(settings.TLSOffer3DES), prAlert(settings.TLSOfferRSAKex),
	}
}

func TestAServerThatNamesAnOlderVersionHasDeclinedAndSoIsOneThatTookOnlyOlderVersions(t *testing.T) {
	out := examineProtocols(t, prRun(nil, prOldServer()))
	wantTitles(t, out, titleTLS10, titleUsual, titleOnlyOlder)
	n := noteTitled(t, out, titleOnlyOlder)
	want := []Fact{
		{enum.StepTLS, "Offer tls-1.3", "declined by naming an older version (TLS 1.0)"},
		{enum.StepTLS, "Offer tls-1.2", "declined by naming an older version (TLS 1.0)"},
		{enum.StepTLS, "Accepted at", "TLS 1.0 (offer tls-1.0)"},
		{enum.StepTLS, "Answered from", "192.0.2.10"},
		{enum.StepTLS, "Checked at", "2026-12-24T10:00:00Z"},
	}
	if !slices.Equal(n.Evidence, want) {
		t.Errorf("evidence %+v", n.Evidence)
	}
	// A server that named a version answered with a ServerHello: it is as plain a no as
	// an alert, and the claim does not carry the caution kept for a close.
	if strings.Contains(n.Detail, "closes the connection") {
		t.Errorf("a claim resting on a version named carries the caution for closes: %q", n.Detail)
	}

	// Each of the two can be either kind of decline.
	for name, edit := range map[string][]enum.OfferResult{
		"1.2 by an alert": {prAlert(settings.TLSOffer12)},
		"1.3 by an alert": {prAlert(settings.TLSOffer13)},
		"1.3 by SSL 3.0":  {prNamed(settings.TLSOffer13, "SSL 3.0")},
		"1.2 by TLS 1.1":  {prNamed(settings.TLSOffer12, "TLS 1.1")},
	} {
		if got := titlesOf(examineProtocols(t, prRun(nil, prWith(prOldServer(), edit...)))); !slices.Contains(got, titleOnlyOlder) {
			t.Errorf("%s: only-older was not said: %q", name, got)
		}
	}
}

func TestAServerThatNamedTLS12ToAnOfferHasSaidItWillSpeakItSoItIsNotOneThatTookOnlyOlderVersions(t *testing.T) {
	// The server declined TLS 1.2 with an alert but named TLS 1.2 when it was offered
	// TLS 1.3: it said it would speak what current clients need, so "only older" would
	// be wrong, and nothing is claimed. This is what a server behind two kinds of
	// machine, or a broken one, does.
	contradicts := prWith(prOldServer(), prNamed(settings.TLSOffer13, "TLS 1.2"), prAlert(settings.TLSOffer12))
	if out := examineProtocols(t, prRun(nil, contradicts)); slices.Contains(titlesOf(out), titleOnlyOlder) {
		t.Errorf("only-older was said of a server that named TLS 1.2: %q", titlesOf(out))
	}
	// A validated record cannot hold TLS 1.3 as a version named, but a check that is
	// handed one reads it the same way.
	for _, modern := range []string{"TLS 1.2", "TLS 1.3"} {
		odd := prWith(prOldServer(), prNamed(settings.TLSOffer13, modern))
		if out := examineProtocols(t, prRun(nil, odd)); slices.Contains(titlesOf(out), titleOnlyOlder) {
			t.Errorf("%s named to TLS 1.3: only-older was said: %q", modern, titlesOf(out))
		}
	}
	// A modern version named under any offer counts, not only the two the claim is about.
	elsewhere := prWith(prOldServer(), prNamed(settings.TLSOfferRC4, "TLS 1.2"))
	if out := examineProtocols(t, prRun(nil, elsewhere)); slices.Contains(titlesOf(out), titleOnlyOlder) {
		t.Errorf("a modern version named to another offer was ignored: %q", titlesOf(out))
	}
	// An older version named is not that.
	for _, old := range []string{"SSL 3.0", "TLS 1.0", "TLS 1.1"} {
		fine := prWith(prOldServer(), prNamed(settings.TLSOffer13, old))
		if out := examineProtocols(t, prRun(nil, fine)); !slices.Contains(titlesOf(out), titleOnlyOlder) {
			t.Errorf("%s named to TLS 1.3: only-older was not said: %q", old, titlesOf(out))
		}
	}
}

func TestAServerThatNamesTLS12ToTheOfferForTLS13IsSeenToTakeTLS12AndNotTLS13(t *testing.T) {
	// How a server that speaks TLS 1.2 and no TLS 1.3 answers an offer that holds only
	// TLS 1.3: it answers at TLS 1.2, which the offers step keeps as a decline by
	// version. Until it did, this server could never be said not to take TLS 1.3.
	offers := prWith(prModern(), prNamed(settings.TLSOffer13, "TLS 1.2"))
	out := examineProtocols(t, prRun(prUsual("TLS 1.2"), offers))
	wantTitles(t, out, titleNo13)
	n := noteTitled(t, out, titleNo13)
	want := []Fact{
		{enum.StepTLS, "Offer tls-1.3", "declined by naming an older version (TLS 1.2)"},
		{enum.StepTLS, "Accepted at", "TLS 1.2 (offer tls-1.2)"},
		{enum.StepTLS, "Answered from", "192.0.2.10"},
		{enum.StepTLS, "Checked at", "2026-12-24T10:00:00Z"},
	}
	if !slices.Equal(n.Evidence, want) {
		t.Errorf("evidence %+v", n.Evidence)
	}
	if strings.Contains(n.Detail, "closes the connection") {
		t.Errorf("detail %q", n.Detail)
	}
}

func TestAVersionAServerNamedIsNeverAnAcceptanceAndNeverAWeakness(t *testing.T) {
	// A server that names TLS 1.0 or SSL 3.0 has said what it would speak, not
	// completed a handshake at it. Nothing is said of a version it was never seen to
	// accept, whichever offer it named it to.
	for _, named := range []string{"SSL 3.0", "TLS 1.0", "TLS 1.1"} {
		offers := []enum.OfferResult{
			prNamed(settings.TLSOffer10, "SSL 3.0"), prNamed(settings.TLSOffer11, named), prNamed(settings.TLSOffer12, named),
			prAccept(settings.TLSOffer13, "TLS 1.3", suite13),
			prNamed(settings.TLSOfferRC4, "SSL 3.0"), prNamed(settings.TLSOffer3DES, "SSL 3.0"), prNamed(settings.TLSOfferRSAKex, "SSL 3.0"),
		}
		out := examineProtocols(t, prRun(prUsual("TLS 1.3"), offers))
		for _, ti := range titlesOf(out) {
			if ti == titleTLS10 || ti == titleTLS11 || ti == titleRC4 || ti == title3DES || ti == titleRSA {
				t.Errorf("named %s: a version that was only named was reported as accepted: %q", named, titlesOf(out))
			}
		}
	}
	// The fields of an offer that was declined are not read, whatever they hold: all
	// that is said is what the server named.
	o := prNamed(settings.TLSOffer10, "SSL 3.0")
	o.Version, o.CipherSuite = "TLS 1.0", suiteRC4RSA
	out := examineProtocols(t, prRun(prUsual("TLS 1.3"), prWith(prModern(), o)))
	wantTitles(t, out, titleNamedSSL30)
	for _, f := range out.Notes[0].Evidence {
		if strings.Contains(f.Value, "TLS 1.0") || strings.Contains(f.Value, "RC4") {
			t.Errorf("fields of a decline were read: %+v", f)
		}
	}
}

func TestAPortWhereOnlySSL30WasNamedIsExaminedAndSaysOnlyWhatWasNamed(t *testing.T) {
	// A server that speaks only SSL 3.0 names it to every offer. Nothing was accepted
	// and no handshake is claimed, but the port was reached and the server's word is
	// reported (see protocols_named_test.go for how).
	var offers []enum.OfferResult
	for _, name := range settings.KnownTLSOffers() {
		offers = append(offers, prNamed(name, "SSL 3.0"))
	}
	out := examineProtocols(t, prRun(nil, offers))
	if len(out.Notes) != 1 || out.Notes[0].Title != titleNamedSSL30 || out.Examined != 1 || out.Unreached != 0 {
		t.Errorf("outcome %+v", out)
	}
}

func TestAVersionNamedFromAnotherAddressIsNotSetAgainstTheOtherAnswers(t *testing.T) {
	other := addr("192.0.2.11")
	moved := prNamed(settings.TLSOffer13, "TLS 1.0")
	moved.Addr = other
	out := examineProtocols(t, prRun(nil, prWith(prOldServer(), moved)))
	if slices.Contains(titlesOf(out), titleOnlyOlder) {
		t.Errorf("claimed about one server from two: %q", titlesOf(out))
	}
	moved12 := prNamed(settings.TLSOffer13, "TLS 1.2")
	moved12.Addr = other
	if out := examineProtocols(t, prRun(prUsual("TLS 1.2"), prWith(prModern(), moved12))); slices.Contains(titlesOf(out), titleNo13) {
		t.Errorf("claimed about one server from two: %q", titlesOf(out))
	}
}

func TestWhatIsSaidOfAVersionNamedIsOnlyAFixedWord(t *testing.T) {
	// The words of a version come from a short list written here. Anything else in
	// the field (a record the registry would have refused) is not repeated.
	for _, junk := range []string{"", "TLS 1.9", "a\nb", "<script>", strings.Repeat("x", 2000), "tls 1.0"} {
		offers := prWith(prOldServer(), prNamed(settings.TLSOffer13, junk), prNamed(settings.TLSOffer12, junk))
		out := examineProtocols(t, prRun(nil, offers))
		n := noteTitled(t, out, titleOnlyOlder)
		for _, f := range n.Evidence {
			if strings.Contains(f.Value, junk) && junk != "" {
				t.Errorf("a version the record held was repeated: %+v", f)
			}
		}
		if got := n.Evidence[0].Value; got != "declined by naming an older version" {
			t.Errorf("a version that is not a known word: %q", got)
		}
	}
}

func TestEachVersionAServerCanNameIsSaidInItsOwnWords(t *testing.T) {
	for _, named := range []string{"SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"} {
		offers := prWith(prOldServer(), prNamed(settings.TLSOffer13, named), prNamed(settings.TLSOffer12, "TLS 1.0"))
		// TLS 1.2 and TLS 1.3 named stop the only-older claim, so the words are read from
		// the other claim a decline of TLS 1.3 stands under.
		var n Note
		if named == "TLS 1.2" || named == "TLS 1.3" {
			n = noteTitled(t, examineProtocols(t, prRun(prUsual("TLS 1.2"), prWith(prModern(), prNamed(settings.TLSOffer13, named)))), titleNo13)
		} else {
			n = noteTitled(t, examineProtocols(t, prRun(nil, offers)), titleOnlyOlder)
		}
		want := "declined by naming an older version (" + named + ")"
		if !slices.ContainsFunc(n.Evidence, func(f Fact) bool { return f.Label == "Offer tls-1.3" && f.Value == want }) {
			t.Errorf("%s: evidence %+v, want %q", named, n.Evidence, want)
		}
	}
}

func TestAVersionOnAnOfferThatWasNotDeclinedByVersionIsNeverRead(t *testing.T) {
	// The field belongs to one state. On an offer in any other state it is not a
	// server naming TLS 1.2, whatever the record holds.
	for _, st := range []enum.OfferState{enum.OfferAccepted, enum.OfferDeclinedByAlert, enum.OfferDeclinedByClose, enum.OfferNoAnswer, enum.OfferFailed, enum.OfferNotChecked} {
		odd := prOldServer()
		o := prAlert(settings.TLSOfferRC4)
		o.State, o.Named = st, "TLS 1.2"
		if st == enum.OfferAccepted {
			o.Version, o.CipherSuite = "TLS 1.0", suiteECDHECBC
		}
		odd = prWith(odd, o)
		out := examineProtocols(t, prRun(nil, odd))
		if st == enum.OfferAccepted {
			continue // an accepted offer is a handshake, which the other tests cover
		}
		if !slices.Contains(titlesOf(out), titleOnlyOlder) {
			t.Errorf("state %q holding a version: only-older was not said: %q", st, titlesOf(out))
		}
	}
}
