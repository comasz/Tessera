package posture

import (
	"slices"
	"strings"
	"testing"

	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/settings"
)

// A server that speaks only an old version answers an offer above it by naming the
// version it speaks. The offers step keeps that as a decline by version, and the
// check says what the server named: SSL 3.0 always, since no handshake can be
// completed at it and the name is the only evidence there is; TLS 1.0 and TLS 1.1
// when no handshake was completed at that version on the port, since a handshake
// that was is reported by the observation for an accepted version and says more.

// prNamedAt is an offer declined by naming a version, answered from the address.
func prNamedAt(offer, named, address string) enum.OfferResult {
	o := prNamed(offer, named)
	o.Addr = addr(address)
	return o
}

// prEveryOfferNamed is a server that names one version to every offer.
func prEveryOfferNamed(named string) []enum.OfferResult {
	var offers []enum.OfferResult
	for _, name := range settings.KnownTLSOffers() {
		offers = append(offers, prNamed(name, named))
	}
	return offers
}

// allOfferNames is what the evidence lists for an answer given to every offer.
const allOfferNames = "tls-1.0, tls-1.1, tls-1.2, tls-1.3, suites-rc4, suites-3des, suites-rsa-kex, group-x25519mlkem768"

func hasTitle(out Outcome, title string) bool { return slices.Contains(titlesOf(out), title) }

func TestAServerThatNamedSSL30ToEveryOfferIsSaidToHaveNamedItAndNothingElse(t *testing.T) {
	out := examineProtocols(t, prRun(nil, prEveryOfferNamed("SSL 3.0")))
	wantTitles(t, out, titleNamedSSL30)
	if out.Examined != 1 || out.Unreached != 0 {
		t.Errorf("outcome %+v", out)
	}
	n := noteTitled(t, out, titleNamedSSL30)
	want := []Fact{
		{enum.StepTLS, "Version named", "SSL 3.0"},
		{enum.StepTLS, "Named to offers", allOfferNames},
		{enum.StepTLS, "Answered from", "192.0.2.10"},
		{enum.StepTLS, "Checked at", "2026-12-24T10:00:00Z"},
	}
	if !slices.Equal(n.Evidence, want) {
		t.Errorf("evidence %+v", n.Evidence)
	}
	if n.Name != "a.example.com" || n.Port != 443 {
		t.Errorf("the note is about %s:%d", n.Name, n.Port)
	}
}

func TestTheWordsOfWhatASSL30ServerNamedSayItIsWhatTheServerSaidAndNotAHandshake(t *testing.T) {
	n := noteTitled(t, examineProtocols(t, prRun(nil, prEveryOfferNamed("SSL 3.0"))), titleNamedSSL30)
	for _, want := range []string{"by naming SSL 3.0", "no handshake was completed at SSL 3.0", "no cipher suite or certificate was seen", "RFC 7568 requires that SSL 3.0 not be used"} {
		if !strings.Contains(n.Detail, want) {
			t.Errorf("the detail does not say %q: %q", want, n.Detail)
		}
	}
	// A claim about what a server said is not one about what it accepted or what
	// every address does: none of these words may appear in what is said.
	for _, bad := range []string{"accepted a", "does not support", "only supports", "cannot", "all addresses", "completed a handshake"} {
		if strings.Contains(n.Title+" "+n.Detail, bad) {
			t.Errorf("the wording says %q: %q %q", bad, n.Title, n.Detail)
		}
	}
}

func TestSSL30NamedToOneOfferIsSaidAndListsOnlyTheOffersItWasNamedTo(t *testing.T) {
	offers := prWith(prModern(), prNamed(settings.TLSOffer10, "SSL 3.0"), prNamed(settings.TLSOfferRC4, "SSL 3.0"))
	out := examineProtocols(t, prRun(prUsual("TLS 1.3"), offers))
	wantTitles(t, out, titleNamedSSL30)
	n := noteTitled(t, out, titleNamedSSL30)
	if got := n.Evidence[1]; got != (Fact{enum.StepTLS, "Named to offers", "tls-1.0, suites-rc4"}) {
		t.Errorf("evidence %+v", n.Evidence)
	}
}

func TestSSL30NamedByTwoAddressesIsAboutTheFirstAndListsOnlyItsOffers(t *testing.T) {
	// The observation is about one answer and says where it came from. An offer that
	// another address answered the same way is not listed under this address.
	offers := prWith(prEveryOfferNamed("SSL 3.0"),
		prNamedAt(settings.TLSOffer11, "SSL 3.0", "192.0.2.11"), prNamedAt(settings.TLSOffer13, "SSL 3.0", "192.0.2.11"))
	out := examineProtocols(t, prRun(nil, offers))
	wantTitles(t, out, titleNamedSSL30)
	n := noteTitled(t, out, titleNamedSSL30)
	want := []Fact{
		{enum.StepTLS, "Version named", "SSL 3.0"},
		{enum.StepTLS, "Named to offers", "tls-1.0, tls-1.2, suites-rc4, suites-3des, suites-rsa-kex, group-x25519mlkem768"},
		{enum.StepTLS, "Answered from", "192.0.2.10"},
		{enum.StepTLS, "Checked at", "2026-12-24T10:00:00Z"},
	}
	if !slices.Equal(n.Evidence, want) {
		t.Errorf("evidence %+v", n.Evidence)
	}
	// The first answer in the order the offers were put names the address.
	offers = prWith(prEveryOfferNamed("SSL 3.0"), prNamedAt(settings.TLSOffer10, "SSL 3.0", "192.0.2.11"))
	n = noteTitled(t, examineProtocols(t, prRun(nil, offers)), titleNamedSSL30)
	if n.Evidence[1].Value != "tls-1.0" || n.Evidence[2] != (Fact{enum.StepTLS, "Answered from", "192.0.2.11"}) {
		t.Errorf("evidence %+v", n.Evidence)
	}
}

func TestSSL30NamedIsSaidWhateverElseWasSeenOnThePort(t *testing.T) {
	// SSL 3.0 is never an accepted version, so a handshake at another version, a
	// usual handshake of the service run or another address does not make the
	// server's word redundant.
	offers := prWith(prModern(), prNamed(settings.TLSOffer10, "SSL 3.0"))
	for name, tc := range map[string]enum.Run{
		"with a usual handshake":     prRun(prUsual("TLS 1.3"), offers),
		"after TLS 1.0 was accepted": prRun(nil, prWith(prOldServer(), prNamed(settings.TLSOffer13, "SSL 3.0"))),
	} {
		if out := examineProtocols(t, tc); !hasTitle(out, titleNamedSSL30) {
			t.Errorf("%s: %q", name, titlesOf(out))
		}
	}
	// A server that named SSL 3.0 to one offer and took TLS 1.0 under another is
	// both: what it accepted and what it named are different facts.
	out := examineProtocols(t, prRun(nil, prWith(prOldServer(), prNamed(settings.TLSOffer13, "SSL 3.0"))))
	wantTitles(t, out, titleTLS10, titleUsual, titleOnlyOlder, titleNamedSSL30)
}

// namedOldServer is a server that names the version to every offer above the one
// that is its own, and has the answer given for the offer of that version: what the
// server did when it was offered the very version it named.
func namedOldServer(version, offer string, own enum.OfferResult) []enum.OfferResult {
	var offers []enum.OfferResult
	above := false
	for _, name := range settings.KnownTLSOffers() {
		switch {
		case name == offer:
			offers = append(offers, own)
			above = true
		case name == settings.TLSOffer10:
			offers = append(offers, prAlert(name))
		case above && !strings.HasPrefix(name, "suites-"):
			offers = append(offers, prNamed(name, version))
		default:
			offers = append(offers, prAlert(name))
		}
	}
	return offers
}

func TestATLSVersionNamedWithNoHandshakeAtItIsSaidAndSaysWhatBecameOfTheOfferForIt(t *testing.T) {
	for _, v := range []struct {
		word, offer, title string
		above              string // what it was named to
	}{
		{"TLS 1.0", settings.TLSOffer10, titleNamedTLS10, "tls-1.1, tls-1.2, tls-1.3, group-x25519mlkem768"},
		{"TLS 1.1", settings.TLSOffer11, titleNamedTLS11, "tls-1.2, tls-1.3, group-x25519mlkem768"},
	} {
		for name, tc := range map[string]struct {
			own  *enum.OfferResult // the answer to the offer for the version; nil when it was not put
			want string
		}{
			"declined with an alert":       {ptr(prAlert(v.offer)), "declined with a TLS alert"},
			"declined by closing":          {ptr(prShut(v.offer)), "declined by closing the connection"},
			"declined by naming SSL 3.0":   {ptr(prNamed(v.offer, "SSL 3.0")), "declined by naming an older version (SSL 3.0)"},
			"failed":                       {ptr(prFail(v.offer, enum.OfferFailed)), "not answered"},
			"refused":                      {ptr(prFail(v.offer, enum.OfferRefused)), "not answered"},
			"nothing listening":            {ptr(prFail(v.offer, enum.OfferNoAnswer)), "not answered"},
			"not checked":                  {ptr(prFail(v.offer, enum.OfferNotChecked)), "not answered"},
			"the offer was not put at all": {nil, "not put"},
		} {
			own := prAlert(v.offer)
			if tc.own != nil {
				own = *tc.own
			}
			offers := namedOldServer(v.word, v.offer, own)
			if tc.own == nil {
				offers = prWithout(offers, v.offer)
			}
			out := examineProtocols(t, prRun(nil, offers))
			wantNote := []string{v.title}
			if tc.own != nil && tc.own.Named == "SSL 3.0" {
				wantNote = append(wantNote, titleNamedSSL30)
			}
			wantTitles(t, out, wantNote...)
			n := noteTitled(t, out, v.title)
			want := []Fact{
				{enum.StepTLS, "Version named", v.word},
				{enum.StepTLS, "Named to offers", v.above},
				{enum.StepTLS, "Offer " + v.offer, tc.want},
				{enum.StepTLS, "Answered from", "192.0.2.10"},
				{enum.StepTLS, "Checked at", "2026-12-24T10:00:00Z"},
			}
			if !slices.Equal(n.Evidence, want) {
				t.Errorf("%s, %s: evidence %+v, want %+v", v.word, name, n.Evidence, want)
			}
		}
	}
}

func ptr[T any](v T) *T { return &v }

func TestATLSVersionNamedIsNotSaidWhenAHandshakeWasCompletedAtItBecauseThatSaysMore(t *testing.T) {
	for _, v := range []struct {
		word, offer, accepted, named string
	}{
		{"TLS 1.0", settings.TLSOffer10, titleTLS10, titleNamedTLS10},
		{"TLS 1.1", settings.TLSOffer11, titleTLS11, titleNamedTLS11},
	} {
		through := prAccept(v.offer, v.word, suiteECDHECBC)
		// Through the offer made for the version; through a family of suites that was
		// taken at it; and from another address than the one that named the version.
		family := prAccept(settings.TLSOfferRC4, v.word, suiteRC4RSA)
		elsewhere := through
		elsewhere.Addr = addr("192.0.2.11")
		for name, offers := range map[string][]enum.OfferResult{
			"the offer for the version": namedOldServer(v.word, v.offer, through),
			"a family of suites":        prWith(namedOldServer(v.word, v.offer, prAlert(v.offer)), family),
			"another address":           namedOldServer(v.word, v.offer, elsewhere),
		} {
			out := examineProtocols(t, prRun(nil, offers))
			if !hasTitle(out, v.accepted) || hasTitle(out, v.named) {
				t.Errorf("%s, %s: %q", v.word, name, titlesOf(out))
			}
		}
	}
}

func TestAHandshakeAtOneOldVersionDoesNotHideAnotherVersionTheServerNamed(t *testing.T) {
	// It took TLS 1.1 and named TLS 1.0 to the offers above it: each is its own fact.
	offers := namedOldServer("TLS 1.0", settings.TLSOffer11, prAccept(settings.TLSOffer11, "TLS 1.1", suiteECDHECBC))
	out := examineProtocols(t, prRun(nil, offers))
	wantTitles(t, out, titleTLS11, titleUsual, titleOnlyOlder, titleNamedTLS10)
	// And a handshake at TLS 1.0 does not hide a TLS 1.1 that was named.
	offers = prWith(namedOldServer("TLS 1.1", settings.TLSOffer11, prAlert(settings.TLSOffer11)), prAccept(settings.TLSOffer10, "TLS 1.0", suiteECDHECBC))
	out = examineProtocols(t, prRun(nil, offers))
	wantTitles(t, out, titleTLS10, titleUsual, titleOnlyOlder, titleNamedTLS11)
}

func TestOnlyAnOlderVersionNamedIsEverSaidAndNothingIsSaidOfTLS12OrTLS13OrOfAWordThatIsNoVersion(t *testing.T) {
	// A server that names TLS 1.2 is the one the check for TLS 1.3 reads, and a word
	// that is none of the three is nothing a server said: neither is a note here, and
	// the word is never repeated.
	notes := []string{titleNamedSSL30, titleNamedTLS10, titleNamedTLS11}
	for _, named := range []string{"TLS 1.2", "TLS 1.3", "", "TLS 1.9", "ssl 3.0", "SSL 3.0 ", "SSLv3", "tls 1.0", "a\nb", "<script>", strings.Repeat("x", 2000)} {
		// Nothing was accepted, so a version named at TLS 1.0 or 1.1 would be a note.
		offers := prWith(prEveryOfferNamed(named), prAlert(settings.TLSOffer10), prAlert(settings.TLSOffer11))
		out := examineProtocols(t, prRun(nil, offers))
		for _, title := range notes {
			if hasTitle(out, title) {
				t.Errorf("named %q: %q was said", named, title)
			}
		}
		for _, n := range out.Notes {
			for _, f := range n.Evidence {
				if strings.Contains(f.Value, "<script>") || len(f.Value) > 512 {
					t.Errorf("named %q: the word was repeated in %+v", named, f)
				}
			}
		}
	}
}

func TestAVersionIsOnlyReadFromAnOfferThatWasDeclinedByVersion(t *testing.T) {
	// The field belongs to one state. Held by an offer in any other state it is not a
	// server naming anything, whatever the record holds.
	for _, st := range []enum.OfferState{enum.OfferDeclinedByAlert, enum.OfferDeclinedByClose, enum.OfferNoAnswer, enum.OfferRefused, enum.OfferFailed, enum.OfferNotChecked} {
		for _, named := range []string{"SSL 3.0", "TLS 1.0", "TLS 1.1"} {
			o := prAlert(settings.TLSOffer12)
			o.State, o.Named = st, named
			offers := prWith(prModern(), o)
			if out := examineProtocols(t, prRun(prUsual("TLS 1.3"), offers)); hasTitle(out, titleNamedSSL30) || hasTitle(out, titleNamedTLS10) || hasTitle(out, titleNamedTLS11) {
				t.Errorf("state %q holding %q: %q", st, named, titlesOf(out))
			}
		}
	}
	// An accepted offer is a handshake at the version it reports, not at one it names.
	o := prAccept(settings.TLSOffer12, "TLS 1.2", suiteGCM)
	o.Named = "SSL 3.0"
	if out := examineProtocols(t, prRun(prUsual("TLS 1.3"), prWith(prModern(), o))); hasTitle(out, titleNamedSSL30) {
		t.Errorf("an accepted offer holding a version: %q", titlesOf(out))
	}
}

func TestTheNoteIsAboutThePortWhoseServerNamedTheVersionAndNotTheOtherPortsOfTheName(t *testing.T) {
	// Two ports: one whose server named SSL 3.0, one whose server is current. The
	// observation is about the first port and only it.
	run := prRun(prUsual("TLS 1.3"), prModern())
	second := run.TLS.Result.Hosts[0].Ports[0]
	second.Port, second.TLSSeen, second.Offers = 8443, false, prEveryOfferNamed("SSL 3.0")
	run.TLS.Result.Hosts[0].Ports = append(run.TLS.Result.Hosts[0].Ports, second)
	run.Services.Result.Hosts[0].Ports = append(run.Services.Result.Hosts[0].Ports, enum.PortResult{Port: 8443, State: enum.PortOpen, Service: &enum.Service{Addr: addr("192.0.2.10")}})
	out := examineProtocols(t, run)
	if out.Examined != 2 || len(out.Notes) != 1 || out.Notes[0].Port != 8443 || out.Notes[0].Title != titleNamedSSL30 {
		t.Errorf("outcome %+v", out)
	}
}

func TestWhatASSL30ServerNamedIsKeptWithinTheLimitsAndTheMostTellingFactIsFirst(t *testing.T) {
	check, err := NewTLSProtocols(ProtocolConfig{MaxEvidence: 1, MaxFactChars: 16})
	if err != nil {
		t.Fatal(err)
	}
	out, err := check.Examine(prRun(nil, prEveryOfferNamed("SSL 3.0")))
	if err != nil {
		t.Fatal(err)
	}
	n := noteTitled(t, out, titleNamedSSL30)
	if len(n.Evidence) != 1 || n.Evidence[0] != (Fact{enum.StepTLS, "Version named", "SSL 3.0"}) {
		t.Errorf("evidence %+v", n.Evidence)
	}
	// A list of offers longer than the limit is cut to it, the way every fact is.
	check, err = NewTLSProtocols(ProtocolConfig{MaxEvidence: 8, MaxFactChars: 16})
	if err != nil {
		t.Fatal(err)
	}
	out, err = check.Examine(prRun(nil, prEveryOfferNamed("SSL 3.0")))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range noteTitled(t, out, titleNamedSSL30).Evidence {
		if len(f.Value) > 16 || !printable(f.Value) {
			t.Errorf("fact %+v is over the limit", f)
		}
	}
	if got := noteTitled(t, out, titleNamedSSL30).Evidence[1].Value; got != "tls-1.0, tls-..." {
		t.Errorf("the list of offers was cut to %q", got)
	}
}

func TestAnOfferNameThatIsNotPlainIsCleanedBeforeItIsKept(t *testing.T) {
	// The registry refuses a record that holds an offer no one knows, so this is only
	// what the check does with one it is handed: the text is made plain and short.
	hostile := "x\ny<script>" + strings.Repeat("z", 2000)
	o := prNamed(hostile, "SSL 3.0")
	offers := append(prWithout(prEveryOfferNamed("SSL 3.0"), settings.KnownTLSOffers()...), o)
	n := noteTitled(t, examineProtocols(t, prRun(nil, offers)), titleNamedSSL30)
	for _, f := range n.Evidence {
		if !printable(f.Value) || len(f.Value) > 512 {
			t.Errorf("fact %+v", f)
		}
	}
	if strings.Contains(n.Title+n.Detail, "script") {
		t.Errorf("a name from the record is in the wording")
	}
}

func TestEveryNamedVersionNoteIsKeptByTheRegistryOverAValidRecord(t *testing.T) {
	// One port of a valid run whose server names SSL 3.0 to one offer and TLS 1.0 and
	// TLS 1.1 to others, and was never seen to take any: b.example.com:80 of the
	// sample, in place of the offers it had.
	run := sampleRunWithOffers(t)
	// Every port of a step is put the same offers: the three of the newer versions.
	a := &run.TLS.Result.Hosts[0].Ports[0]
	a.Offers = []enum.OfferResult{
		prAccept(settings.TLSOffer11, "TLS 1.1", suiteECDHECBC), prAccept(settings.TLSOffer12, "TLS 1.2", suiteGCM), prAlert(settings.TLSOffer13),
	}
	b := &run.TLS.Result.Hosts[1].Ports[0]
	b.Offers = []enum.OfferResult{
		{Offer: settings.TLSOffer11, State: enum.OfferDeclinedByVersion, Addr: addr("192.0.2.11"), Named: "SSL 3.0"},
		{Offer: settings.TLSOffer12, State: enum.OfferDeclinedByVersion, Addr: addr("192.0.2.11"), Named: "TLS 1.0"},
		{Offer: settings.TLSOffer13, State: enum.OfferDeclinedByVersion, Addr: addr("192.0.2.11"), Named: "TLS 1.1"},
	}
	run.TLS.Result.Offers = 6
	run.TLS.Audit.Lines[0].Asked, run.TLS.Audit.Lines[0].Recorded = 6, 6
	run.Records = 27
	if err := run.Validate(); err != nil {
		t.Fatalf("the fixture is not a valid run: %v", err)
	}
	rep, err := newRegistry(t, &fakeDecider{}, newProtocolCheck(t)).Run(t.Context(), run)
	if err != nil {
		t.Fatal(err)
	}
	res := rep.Results[0]
	if res.State != CheckRan || res.Examined != 2 || res.Cut != 0 {
		t.Fatalf("%+v", res)
	}
	var got []string
	for _, o := range res.Observations {
		if o.Name == "b.example.com" {
			got = append(got, o.Title)
		}
	}
	want := []string{titleNamedSSL30, titleNamedTLS10, titleNamedTLS11}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("b.example.com: %q, want %q", got, want)
	}
}

func TestTheOfferForAVersionIsSaidToHaveBeenAcceptedWhenTheRecordSaysSoAtAnotherVersion(t *testing.T) {
	// The registry refuses a record in which the offer for TLS 1.0 was accepted at any
	// other version, so this is only what the check does with one it is handed: the
	// offer was not declined and not unanswered, and it is not said to have been.
	offers := namedOldServer("TLS 1.0", settings.TLSOffer10, prAccept(settings.TLSOffer10, "TLS 1.2", suiteGCM))
	n := noteTitled(t, examineProtocols(t, prRun(nil, offers)), titleNamedTLS10)
	if !slices.Contains(n.Evidence, Fact{enum.StepTLS, "Offer tls-1.0", "accepted"}) {
		t.Errorf("evidence %+v", n.Evidence)
	}
}

func TestAnOfferThatWasNotAcceptedIsNeverAHandshakeAtTheVersionItHoldsWhateverItHolds(t *testing.T) {
	// The fields of a decline, a failure or a refusal are not read. An offer in one of
	// those states that holds the very version the server named does not make the
	// server's word redundant: only an accepted offer is a handshake.
	for _, v := range []struct{ word, offer, title, accepted string }{
		{"TLS 1.0", settings.TLSOffer10, titleNamedTLS10, titleTLS10},
		{"TLS 1.1", settings.TLSOffer11, titleNamedTLS11, titleTLS11},
	} {
		for _, st := range []enum.OfferState{enum.OfferDeclinedByAlert, enum.OfferDeclinedByClose, enum.OfferDeclinedByVersion, enum.OfferNoAnswer, enum.OfferRefused, enum.OfferFailed, enum.OfferNotChecked} {
			holding := prAlert(v.offer)
			holding.State, holding.Version, holding.CipherSuite = st, v.word, suiteECDHECBC
			if st == enum.OfferDeclinedByVersion {
				holding.Named = "SSL 3.0"
			}
			out := examineProtocols(t, prRun(nil, namedOldServer(v.word, v.offer, holding)))
			if !hasTitle(out, v.title) || hasTitle(out, v.accepted) {
				t.Errorf("%s, state %q holding a version: %q", v.word, st, titlesOf(out))
			}
		}
	}
}

func TestWhatIsSaidOfATLS10OrTLS11ServerNamedIsOnlyWhatItSaidAndNeverAHandshake(t *testing.T) {
	for _, v := range []struct{ word, offer, title string }{
		{"TLS 1.0", settings.TLSOffer10, titleNamedTLS10},
		{"TLS 1.1", settings.TLSOffer11, titleNamedTLS11},
	} {
		n := noteTitled(t, examineProtocols(t, prRun(nil, namedOldServer(v.word, v.offer, prAlert(v.offer)))), v.title)
		for _, want := range []string{"by naming " + v.word + " in its ServerHello", "No handshake at " + v.word + " was seen to complete on this port", "not a connection that was made", "RFC 8996"} {
			if !strings.Contains(n.Detail, want) {
				t.Errorf("%s: the detail does not say %q: %q", v.word, want, n.Detail)
			}
		}
		for _, bad := range []string{"accepted a", "does not support", "only supports", "cannot", "all addresses", "completed a handshake", "A handshake at"} {
			if strings.Contains(n.Title+" "+n.Detail, bad) {
				t.Errorf("%s: the wording says %q: %q %q", v.word, bad, n.Title, n.Detail)
			}
		}
		// The detail names the version it is about and no other.
		for _, other := range []string{"SSL 3.0", "TLS 1.0", "TLS 1.1"} {
			if other != v.word && strings.Contains(n.Title+n.Detail, other) {
				t.Errorf("%s: the wording names %s", v.word, other)
			}
		}
	}
}
