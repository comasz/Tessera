package posture

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/settings"
)

// The suites the fixtures negotiate, by what is wrong with them.
const (
	suiteGCM      = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" // nothing wrong
	suiteECDHECBC = "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"    // nothing the check reports
	suiteRSACBC   = "TLS_RSA_WITH_AES_128_CBC_SHA"          // plain RSA key exchange
	suiteRC4      = "TLS_ECDHE_RSA_WITH_RC4_128_SHA"        // RC4
	suite3DES     = "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"   // Triple DES
	suiteRC4RSA   = "TLS_RSA_WITH_RC4_128_SHA"              // RC4 and plain RSA key exchange
	suite13       = "TLS_AES_128_GCM_SHA256"
)

// The titles of every observation the check can make.
const (
	titleTLS10     = "The server accepted a TLS 1.0 handshake"
	titleTLS11     = "The server accepted a TLS 1.1 handshake"
	titleRC4       = "The server accepted an RC4 cipher suite"
	title3DES      = "The server accepted a Triple DES cipher suite"
	titleRSA       = "The server accepted a key exchange without forward secrecy"
	titleUsual     = "The usual TLS handshake did not complete, but another offer was accepted"
	titleOnlyOlder = "No TLS 1.2 or 1.3 handshake was accepted, only older versions"
	titleNo13      = "TLS 1.3 was not seen to be accepted"

	titleNamedSSL30 = "The server named SSL 3.0 as the version it would use"
	titleNamedTLS10 = "The server named TLS 1.0 as the version it would use"
	titleNamedTLS11 = "The server named TLS 1.1 as the version it would use"
)

func newProtocolCheck(t testing.TB) *TLSProtocols {
	t.Helper()
	c, err := NewTLSProtocols(ProtocolConfigFrom(settings.Default().Posture))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// prAccept, prAlert, prShut and prFail are the answers a server can give to an offer.
func prAccept(offer, version, suite string) enum.OfferResult {
	return enum.OfferResult{Offer: offer, State: enum.OfferAccepted, Addr: addr("192.0.2.10"), Version: version, CipherSuite: suite}
}

func prAlert(offer string) enum.OfferResult {
	return enum.OfferResult{Offer: offer, State: enum.OfferDeclinedByAlert, Addr: addr("192.0.2.10")}
}

func prShut(offer string) enum.OfferResult {
	return enum.OfferResult{Offer: offer, State: enum.OfferDeclinedByClose, Addr: addr("192.0.2.10")}
}

// prFail is an offer that was not answered, in one of the states that are not an answer.
func prFail(offer string, state enum.OfferState) enum.OfferResult {
	return enum.OfferResult{Offer: offer, State: state, Why: "the offer was not answered"}
}

// prModern is a server that takes TLS 1.2 and 1.3 with ordinary suites and
// declines everything older and every weak family, with an alert, in the order of
// the settings' list of offers.
func prModern() []enum.OfferResult {
	return []enum.OfferResult{
		prAlert(settings.TLSOffer10), prAlert(settings.TLSOffer11),
		prAccept(settings.TLSOffer12, "TLS 1.2", suiteGCM), prAccept(settings.TLSOffer13, "TLS 1.3", suite13),
		prAlert(settings.TLSOfferRC4), prAlert(settings.TLSOffer3DES), prAlert(settings.TLSOfferRSAKex),
	}
}

// prWith returns offers with the ones of the same names as repl replaced.
func prWith(offers []enum.OfferResult, repl ...enum.OfferResult) []enum.OfferResult {
	out := slices.Clone(offers)
	for _, r := range repl {
		i := slices.IndexFunc(out, func(o enum.OfferResult) bool { return o.Offer == r.Offer })
		if i < 0 {
			panic("the fixture has no offer " + r.Offer)
		}
		out[i] = r
	}
	return out
}

// prWithout returns offers without the ones called names.
func prWithout(offers []enum.OfferResult, names ...string) []enum.OfferResult {
	return slices.DeleteFunc(slices.Clone(offers), func(o enum.OfferResult) bool { return slices.Contains(names, o.Offer) })
}

// prUsual is the handshake of the usual offer the service run completed.
func prUsual(version string) *enum.TLSInfo {
	return &enum.TLSInfo{Addr: addr("192.0.2.10"), Version: version, CipherSuite: suiteGCM, ServerName: "a.example.com", Trusted: true, ChainLength: 2}
}

// prRun is a run holding one name, a.example.com, with one port, 443, to which the
// offers were put. A port with a usual handshake is one the service run completed
// a handshake on (TLSSeen); a port without is silent.
func prRun(usual *enum.TLSInfo, offers []enum.OfferResult) enum.Run {
	svc := enum.Service{Addr: addr("192.0.2.10"), TLS: usual}
	run := enum.Run{}
	run.Services.Result.Hosts = []enum.HostServices{{Name: "a.example.com", CheckedAt: checkedAt,
		Ports: []enum.PortResult{{Port: 443, State: enum.PortOpen, Service: &svc}}}}
	run.TLS.Result.Hosts = []enum.HostOffers{{Name: "a.example.com", CheckedAt: checkedAt,
		Ports: []enum.PortOffers{{Port: 443, TLSSeen: usual != nil, Offers: offers}}}}
	return run
}

func examineProtocols(t testing.TB, run enum.Run) Outcome {
	t.Helper()
	out, err := newProtocolCheck(t).Examine(run)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func titlesOf(out Outcome) []string {
	var ts []string
	for _, n := range out.Notes {
		ts = append(ts, n.Title)
	}
	slices.Sort(ts)
	return ts
}

func noteTitled(t testing.TB, out Outcome, title string) Note {
	t.Helper()
	for _, n := range out.Notes {
		if n.Title == title {
			return n
		}
	}
	t.Fatalf("no note titled %q among %q", title, titlesOf(out))
	return Note{}
}

func wantTitles(t testing.TB, out Outcome, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := titlesOf(out); !slices.Equal(got, want) {
		t.Errorf("notes %q, want %q", got, want)
	}
}

func TestTheProtocolCheckDeclaresActiveSafeAndReadsTheServicesAndOffersSteps(t *testing.T) {
	d := newProtocolCheck(t).Declare()
	if d.Name != "tls-protocols" || d.Tier != authz.TierActiveSafe || !reflect.DeepEqual(d.Needs, []enum.StepName{enum.StepServices, enum.StepTLS}) {
		t.Fatalf("declaration %+v", d)
	}
	newRegistry(t, &fakeDecider{}, newProtocolCheck(t))
}

func TestTheProtocolCheckIsBuiltFromSettingsAndRefusesMissingLimits(t *testing.T) {
	s := settings.Default()
	if got := ProtocolConfigFrom(s.Posture); got != (ProtocolConfig{MaxEvidence: 8, MaxFactChars: 512}) {
		t.Fatalf("config %+v", got)
	}
	s.Posture.MaxEvidence, s.Posture.MaxFactChars = 3, 40
	if got := ProtocolConfigFrom(s.Posture); got != (ProtocolConfig{MaxEvidence: 3, MaxFactChars: 40}) {
		t.Fatalf("config %+v", got)
	}
	for _, c := range []ProtocolConfig{{}, {MaxEvidence: 0, MaxFactChars: 512}, {MaxEvidence: 1, MaxFactChars: 15}, {MaxEvidence: -1, MaxFactChars: 512}} {
		if _, err := NewTLSProtocols(c); err == nil {
			t.Errorf("config %+v was accepted", c)
		}
	}
	// The floors are accepted.
	if _, err := NewTLSProtocols(ProtocolConfig{MaxEvidence: 1, MaxFactChars: 16}); err != nil {
		t.Error(err)
	}
}

func TestAServerThatTakesOnlyWhatIsCurrentIsExaminedAndSaysNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		usual  *enum.TLSInfo
		offers []enum.OfferResult
	}{
		"TLS 1.2 and 1.3":      {prUsual("TLS 1.3"), prModern()},
		"TLS 1.3 only":         {prUsual("TLS 1.3"), prWith(prModern(), prAlert(settings.TLSOffer12))},
		"every decline closes": {prUsual("TLS 1.3"), prWith(prModern(), prShut(settings.TLSOffer10), prShut(settings.TLSOffer11), prShut(settings.TLSOfferRC4))},
		// A server that takes TLS 1.2 and 1.3 and was put no more offers than those.
		"only the current offers": {prUsual("TLS 1.3"), prWithout(prModern(), settings.TLSOffer10, settings.TLSOffer11, settings.TLSOfferRC4, settings.TLSOffer3DES, settings.TLSOfferRSAKex)},
	} {
		out := examineProtocols(t, prRun(tc.usual, tc.offers))
		if len(out.Notes) != 0 || out.Examined != 1 || out.Unreached != 0 {
			t.Errorf("%s: %+v", name, out)
		}
	}
}

func TestEachWeaknessIsReportedOnceWithTheFactThatShowsIt(t *testing.T) {
	for _, tc := range []struct {
		name   string
		offers []enum.OfferResult
		title  string
		first  Fact
		offer  string
	}{
		{"TLS 1.0", prWith(prModern(), prAccept(settings.TLSOffer10, "TLS 1.0", suiteECDHECBC)), titleTLS10,
			Fact{enum.StepTLS, "Version negotiated", "TLS 1.0"}, settings.TLSOffer10},
		{"TLS 1.1", prWith(prModern(), prAccept(settings.TLSOffer11, "TLS 1.1", suiteECDHECBC)), titleTLS11,
			Fact{enum.StepTLS, "Version negotiated", "TLS 1.1"}, settings.TLSOffer11},
		{"RC4", prWith(prModern(), prAccept(settings.TLSOfferRC4, "TLS 1.2", suiteRC4)), titleRC4,
			Fact{enum.StepTLS, "Cipher suite", suiteRC4}, settings.TLSOfferRC4},
		{"Triple DES", prWith(prModern(), prAccept(settings.TLSOffer3DES, "TLS 1.2", suite3DES)), title3DES,
			Fact{enum.StepTLS, "Cipher suite", suite3DES}, settings.TLSOffer3DES},
		{"RSA key exchange", prWith(prModern(), prAccept(settings.TLSOfferRSAKex, "TLS 1.2", suiteRSACBC)), titleRSA,
			Fact{enum.StepTLS, "Cipher suite", suiteRSACBC}, settings.TLSOfferRSAKex},
	} {
		out := examineProtocols(t, prRun(prUsual("TLS 1.3"), tc.offers))
		wantTitles(t, out, tc.title)
		if out.Examined != 1 || out.Unreached != 0 {
			t.Errorf("%s: examined %d, unreached %d", tc.name, out.Examined, out.Unreached)
		}
		n := noteTitled(t, out, tc.title)
		if n.Name != "a.example.com" || n.Port != 443 {
			t.Errorf("%s: note about %s:%d", tc.name, n.Name, n.Port)
		}
		want := []Fact{
			tc.first,
			{enum.StepTLS, "Offer", tc.offer},
			{enum.StepTLS, "Answered from", "192.0.2.10"},
			{enum.StepTLS, "Checked at", "2026-12-24T10:00:00Z"},
		}
		// The two facts the title does not say come after the first, in the same order.
		if got := n.Evidence; len(got) != 5 || got[0] != want[0] || got[3] != want[2] || got[4] != want[3] || got[2] != want[1] {
			t.Errorf("%s: evidence %+v", tc.name, got)
		}
		if n.Detail == "" || strings.Contains(n.Detail, "  ") {
			t.Errorf("%s: detail %q", tc.name, n.Detail)
		}
	}
}

func TestAVersionIsReportedFromAnyOfferThatShowedItAndFromTheOfferMadeForItFirst(t *testing.T) {
	// A server that declined the offer for TLS 1.0 and then took TLS 1.0 under a
	// family of suites has completed a handshake at TLS 1.0: it is reported, and the
	// evidence is the offer that showed it.
	odd := prWith(prModern(), prAccept(settings.TLSOfferRC4, "TLS 1.0", suiteRC4))
	out := examineProtocols(t, prRun(prUsual("TLS 1.3"), odd))
	wantTitles(t, out, titleTLS10, titleRC4)
	if n := noteTitled(t, out, titleTLS10); !slices.Contains(n.Evidence, Fact{enum.StepTLS, "Offer", settings.TLSOfferRC4}) {
		t.Errorf("evidence %+v", n.Evidence)
	}

	// When the offer made for the version was accepted too, it is the evidence, even
	// if a family offer that showed the same version comes first.
	both := prWith(prModern(), prAccept(settings.TLSOffer10, "TLS 1.0", suiteECDHECBC), prAccept(settings.TLSOfferRC4, "TLS 1.0", suiteRC4))
	first := []enum.OfferResult{both[4], both[0]}
	rest := slices.DeleteFunc(slices.Clone(both), func(o enum.OfferResult) bool {
		return o.Offer == settings.TLSOfferRC4 || o.Offer == settings.TLSOffer10
	})
	out = examineProtocols(t, prRun(prUsual("TLS 1.3"), append(first, rest...)))
	n := noteTitled(t, out, titleTLS10)
	if !slices.Contains(n.Evidence, Fact{enum.StepTLS, "Offer", settings.TLSOffer10}) || slices.Contains(n.Evidence, Fact{enum.StepTLS, "Offer", settings.TLSOfferRC4}) {
		t.Errorf("evidence %+v", n.Evidence)
	}
}

func TestASuiteChosenUnderAnotherOfferShowsItsWeaknessToo(t *testing.T) {
	// The server picked a plain RSA key exchange suite for the offer of TLS 1.2, with
	// every suite on offer. It did not need the family offer to show it.
	out := examineProtocols(t, prRun(prUsual("TLS 1.3"), prWith(prModern(), prAccept(settings.TLSOffer12, "TLS 1.2", suiteRSACBC))))
	wantTitles(t, out, titleRSA)
	if n := noteTitled(t, out, titleRSA); !slices.Contains(n.Evidence, Fact{enum.StepTLS, "Offer", settings.TLSOffer12}) {
		t.Errorf("evidence %+v", n.Evidence)
	}

	// The family offer is the evidence when it was accepted as well.
	out = examineProtocols(t, prRun(prUsual("TLS 1.3"), prWith(prModern(),
		prAccept(settings.TLSOffer12, "TLS 1.2", suiteRSACBC), prAccept(settings.TLSOfferRSAKex, "TLS 1.2", suiteRSACBC))))
	if n := noteTitled(t, out, titleRSA); !slices.Contains(n.Evidence, Fact{enum.StepTLS, "Offer", settings.TLSOfferRSAKex}) {
		t.Errorf("evidence %+v", n.Evidence)
	}

	// One suite can carry two weaknesses, and each is reported.
	out = examineProtocols(t, prRun(prUsual("TLS 1.3"), prWith(prModern(), prAccept(settings.TLSOffer10, "TLS 1.0", suiteRC4RSA))))
	wantTitles(t, out, titleTLS10, titleRC4, titleRSA)

	// A suite with nothing wrong with it, under any offer, is not reported.
	for _, suite := range []string{suiteGCM, suiteECDHECBC, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", suite13} {
		out = examineProtocols(t, prRun(prUsual("TLS 1.3"), prWith(prModern(), prAccept(settings.TLSOffer12, "TLS 1.2", suite))))
		if len(out.Notes) != 0 {
			t.Errorf("%s: %q", suite, titlesOf(out))
		}
	}
}

func TestAnAnswerThatIsNotAnAcceptanceNeverMakesAWeaknessEvenIfItHoldsTheFields(t *testing.T) {
	// A record that is read for what it says gives a version and a suite only to an
	// accepted offer. A record that does otherwise is not one the check trusts, so
	// the fields of an offer that was not accepted are never read.
	for _, st := range []enum.OfferState{enum.OfferDeclinedByAlert, enum.OfferDeclinedByClose, enum.OfferDeclinedByVersion, enum.OfferNoAnswer, enum.OfferRefused, enum.OfferFailed, enum.OfferNotChecked, "", "accepted-ish"} {
		bad := func(offer string) enum.OfferResult {
			return enum.OfferResult{Offer: offer, State: st, Addr: addr("192.0.2.10"), Version: "TLS 1.0", CipherSuite: suiteRC4RSA, Why: "x"}
		}
		offers := []enum.OfferResult{bad(settings.TLSOffer10), bad(settings.TLSOffer11), bad(settings.TLSOfferRC4), bad(settings.TLSOffer3DES), bad(settings.TLSOfferRSAKex),
			prAccept(settings.TLSOffer12, "TLS 1.2", suiteGCM), prAccept(settings.TLSOffer13, "TLS 1.3", suite13)}
		out := examineProtocols(t, prRun(prUsual("TLS 1.3"), offers))
		if len(out.Notes) != 0 {
			t.Errorf("state %q: %q", st, titlesOf(out))
		}
	}
}

func TestAnOfferAcceptedOnAPortTheUsualHandshakeCouldNotCompleteIsSaidToBeOneTheCertificateCheckNeverSaw(t *testing.T) {
	// The service run's handshake did not complete here (the port is silent, so no
	// TLS was seen), but the server took an offer. The certificate check reads only
	// completed usual handshakes, so it has said nothing about this server.
	offers := prWith(prModern(), prAccept(settings.TLSOffer10, "TLS 1.0", suiteECDHECBC), prAlert(settings.TLSOffer12), prAlert(settings.TLSOffer13))
	out := examineProtocols(t, prRun(nil, offers))
	n := noteTitled(t, out, titleUsual)
	if n.Evidence[0] != (Fact{enum.StepTLS, "Usual handshake", "did not complete"}) {
		t.Errorf("first fact %+v", n.Evidence[0])
	}
	if !strings.Contains(n.Detail, "certificate check") || !strings.Contains(n.Detail, "has not been looked at") {
		t.Errorf("detail %q", n.Detail)
	}
	wantTitles(t, out, titleTLS10, titleUsual, titleOnlyOlder)

	// Whichever offer was accepted: TLS 1.2 under an uncommon suite is as good a reason.
	out = examineProtocols(t, prRun(nil, prWith(prModern(), prAlert(settings.TLSOffer13), prAccept(settings.TLSOffer12, "TLS 1.2", suiteRSACBC))))
	if n := noteTitled(t, out, titleUsual); !slices.Contains(n.Evidence, Fact{enum.StepTLS, "Offer", settings.TLSOffer12}) {
		t.Errorf("evidence %+v", n.Evidence)
	}

	// It is not said when the handshake did complete, nor when nothing was accepted.
	if out := examineProtocols(t, prRun(prUsual("TLS 1.3"), offers)); slices.Contains(titlesOf(out), titleUsual) {
		t.Error("said for a port whose usual handshake completed")
	}
	declinedAll := prWith(prModern(), prAlert(settings.TLSOffer12), prAlert(settings.TLSOffer13))
	if out := examineProtocols(t, prRun(nil, declinedAll)); len(out.Notes) != 0 || out.Examined != 1 {
		t.Errorf("a port that declined everything: %+v", out)
	}
}

func TestOnlyOlderVersionsAreReportedOnlyWhenBothCurrentOnesWereDeclined(t *testing.T) {
	legacyOnly := func(edit ...enum.OfferResult) []enum.OfferResult {
		return prWith(prWith(prModern(), prAccept(settings.TLSOffer10, "TLS 1.0", suiteECDHECBC), prAlert(settings.TLSOffer12), prAlert(settings.TLSOffer13)), edit...)
	}
	out := examineProtocols(t, prRun(nil, legacyOnly()))
	wantTitles(t, out, titleTLS10, titleUsual, titleOnlyOlder)
	n := noteTitled(t, out, titleOnlyOlder)
	want := []Fact{
		{enum.StepTLS, "Offer tls-1.3", "declined with a TLS alert"},
		{enum.StepTLS, "Offer tls-1.2", "declined with a TLS alert"},
		{enum.StepTLS, "Accepted at", "TLS 1.0 (offer tls-1.0)"},
		{enum.StepTLS, "Answered from", "192.0.2.10"},
		{enum.StepTLS, "Checked at", "2026-12-24T10:00:00Z"},
	}
	if !reflect.DeepEqual(n.Evidence, want) {
		t.Errorf("evidence %+v", n.Evidence)
	}
	if strings.Contains(n.Detail, "closes the connection") {
		t.Errorf("a claim resting on alerts carries the caution for closes: %q", n.Detail)
	}

	// A close is a decline, weaker than an alert, and the claim says so.
	for name, edit := range map[string][]enum.OfferResult{
		"1.2 closed": {prShut(settings.TLSOffer12)}, "1.3 closed": {prShut(settings.TLSOffer13)},
		"both closed": {prShut(settings.TLSOffer12), prShut(settings.TLSOffer13)},
	} {
		n := noteTitled(t, examineProtocols(t, prRun(nil, legacyOnly(edit...))), titleOnlyOlder)
		if !strings.Contains(n.Detail, "closes the connection without an alert gives weaker evidence") {
			t.Errorf("%s: detail %q", name, n.Detail)
		}
		if !slices.ContainsFunc(n.Evidence, func(f Fact) bool { return f.Value == "declined by closing the connection" }) {
			t.Errorf("%s: evidence %+v", name, n.Evidence)
		}
	}

	// Nothing is claimed unless both were put and both were declined.
	for name, tc := range map[string]struct {
		usual  *enum.TLSInfo
		offers []enum.OfferResult
	}{
		"1.2 failed":         {nil, legacyOnly(prFail(settings.TLSOffer12, enum.OfferFailed))},
		"1.3 failed":         {nil, legacyOnly(prFail(settings.TLSOffer13, enum.OfferFailed))},
		"1.2 not checked":    {nil, legacyOnly(prFail(settings.TLSOffer12, enum.OfferNotChecked))},
		"1.3 not checked":    {nil, legacyOnly(prFail(settings.TLSOffer13, enum.OfferNotChecked))},
		"1.3 refused":        {nil, legacyOnly(prFail(settings.TLSOffer13, enum.OfferRefused))},
		"1.2 no answer":      {nil, legacyOnly(prFail(settings.TLSOffer12, enum.OfferNoAnswer))},
		"1.2 not put":        {nil, prWithout(legacyOnly(), settings.TLSOffer12)},
		"1.3 not put":        {nil, prWithout(legacyOnly(), settings.TLSOffer13)},
		"neither put":        {nil, prWithout(legacyOnly(), settings.TLSOffer12, settings.TLSOffer13)},
		"1.2 accepted":       {nil, legacyOnly(prAccept(settings.TLSOffer12, "TLS 1.2", suiteGCM))},
		"1.3 accepted":       {nil, legacyOnly(prAccept(settings.TLSOffer13, "TLS 1.3", suite13))},
		"no older accepted":  {nil, prWith(prModern(), prAlert(settings.TLSOffer12), prAlert(settings.TLSOffer13))},
		"usual completed":    {prUsual("TLS 1.2"), legacyOnly()},
		"usual completed 13": {prUsual("TLS 1.3"), legacyOnly()},
	} {
		out := examineProtocols(t, prRun(tc.usual, tc.offers))
		if slices.Contains(titlesOf(out), titleOnlyOlder) {
			t.Errorf("%s: only-older was said: %q", name, titlesOf(out))
		}
	}

	// A modern version taken under a weak family counts as taken: the server took
	// TLS 1.2, so it is not one that took only older versions.
	rc4At12 := legacyOnly(prAccept(settings.TLSOfferRC4, "TLS 1.2", suiteRC4))
	if out := examineProtocols(t, prRun(nil, rc4At12)); slices.Contains(titlesOf(out), titleOnlyOlder) {
		t.Errorf("a TLS 1.2 handshake under RC4 was ignored: %q", titlesOf(out))
	}
}

func TestTheClaimsThatSetAnswersAgainstEachOtherNeedAnswersFromOneServer(t *testing.T) {
	other := addr("192.0.2.11")
	at := func(o enum.OfferResult) enum.OfferResult { o.Addr = other; return o }
	legacy := prWith(prModern(), prAccept(settings.TLSOffer10, "TLS 1.0", suiteECDHECBC), prAlert(settings.TLSOffer12), prAlert(settings.TLSOffer13))
	// The same answers, but the decline of TLS 1.3 came from another address.
	mixed := prWith(legacy, at(prAlert(settings.TLSOffer13)))
	out := examineProtocols(t, prRun(nil, mixed))
	if slices.Contains(titlesOf(out), titleOnlyOlder) {
		t.Errorf("claimed about one server from two: %q", titlesOf(out))
	}
	// What each server did is still reported, about the name and port.
	wantTitles(t, out, titleTLS10, titleUsual)
	for _, n := range out.Notes {
		if n.Title == titleTLS10 && !slices.Contains(n.Evidence, Fact{enum.StepTLS, "Answered from", "192.0.2.10"}) {
			t.Errorf("the evidence does not say which server accepted: %+v", n.Evidence)
		}
	}

	// TLS 1.2 taken at one address and TLS 1.3 declined at another says nothing of TLS 1.3.
	twoOf := prWith(prModern(), at(prAlert(settings.TLSOffer13)))
	if out := examineProtocols(t, prRun(prUsual("TLS 1.2"), twoOf)); slices.Contains(titlesOf(out), titleNo13) {
		t.Errorf("claimed about one server from two: %q", titlesOf(out))
	}
	// Nor does the service run's handshake, when it reached another address.
	u := prUsual("TLS 1.2")
	u.Addr = addr("192.0.2.99")
	if out := examineProtocols(t, prRun(u, prWith(prModern(), prAlert(settings.TLSOffer13)))); slices.Contains(titlesOf(out), titleNo13) {
		t.Errorf("the service run reached another address: %q", titlesOf(out))
	}
	// An offer that was not answered has no address and does not count as another server.
	one := prWith(legacy, prFail(settings.TLSOffer11, enum.OfferFailed))
	if out := examineProtocols(t, prRun(nil, one)); !slices.Contains(titlesOf(out), titleOnlyOlder) {
		t.Errorf("an unanswered offer was read as another server: %q", titlesOf(out))
	}
}

func TestTLS13NotSeenIsSaidOnlyOfAServerSeenToTakeTLS12AndToDeclineTLS13(t *testing.T) {
	// The offers took TLS 1.2 and declined 1.3.
	only12 := prWith(prModern(), prAlert(settings.TLSOffer13))
	out := examineProtocols(t, prRun(prUsual("TLS 1.2"), only12))
	wantTitles(t, out, titleNo13)
	want := []Fact{
		{enum.StepTLS, "Offer tls-1.3", "declined with a TLS alert"},
		{enum.StepTLS, "Accepted at", "TLS 1.2 (offer tls-1.2)"},
		{enum.StepTLS, "Answered from", "192.0.2.10"},
		{enum.StepTLS, "Checked at", "2026-12-24T10:00:00Z"},
	}
	if n := noteTitled(t, out, titleNo13); !reflect.DeepEqual(n.Evidence, want) {
		t.Errorf("evidence %+v", n.Evidence)
	}
	if n := noteTitled(t, out, titleNo13); strings.Contains(n.Detail, "closes the connection") {
		t.Errorf("detail %q", n.Detail)
	}

	// A close is a decline, weaker, and the claim says so.
	n := noteTitled(t, examineProtocols(t, prRun(prUsual("TLS 1.2"), prWith(only12, prShut(settings.TLSOffer13)))), titleNo13)
	if !strings.Contains(n.Detail, "closes the connection without an alert gives weaker evidence") || n.Evidence[0].Value != "declined by closing the connection" {
		t.Errorf("note %+v", n)
	}

	// TLS 1.2 seen only through the service run's handshake (the offer for it did
	// not answer) is enough, and the evidence says where it was seen.
	viaUsual := prWith(only12, prFail(settings.TLSOffer12, enum.OfferFailed))
	n = noteTitled(t, examineProtocols(t, prRun(prUsual("TLS 1.2"), viaUsual)), titleNo13)
	if n.Evidence[1] != (Fact{enum.StepTLS, "Accepted at", "TLS 1.2 (the handshake of the service run)"}) {
		t.Errorf("evidence %+v", n.Evidence)
	}
	// And through a weak family accepted at TLS 1.2, with the offer for TLS 1.2 declined.
	viaFamily := prWith(only12, prAlert(settings.TLSOffer12), prAccept(settings.TLSOfferRC4, "TLS 1.2", suiteRC4))
	n = noteTitled(t, examineProtocols(t, prRun(nil, viaFamily)), titleNo13)
	if n.Evidence[1] != (Fact{enum.StepTLS, "Accepted at", "TLS 1.2 (offer suites-rc4)"}) {
		t.Errorf("evidence %+v", n.Evidence)
	}

	for name, tc := range map[string]struct {
		usual  *enum.TLSInfo
		offers []enum.OfferResult
	}{
		"1.3 accepted":                  {prUsual("TLS 1.3"), prModern()},
		"1.3 seen by the service run":   {prUsual("TLS 1.3"), only12},
		"1.3 failed":                    {prUsual("TLS 1.2"), prWith(only12, prFail(settings.TLSOffer13, enum.OfferFailed))},
		"1.3 not checked":               {prUsual("TLS 1.2"), prWith(only12, prFail(settings.TLSOffer13, enum.OfferNotChecked))},
		"1.3 not put":                   {prUsual("TLS 1.2"), prWithout(only12, settings.TLSOffer13)},
		"1.2 not seen at all":           {nil, prWith(only12, prFail(settings.TLSOffer12, enum.OfferFailed))},
		"1.2 declined and none seen":    {nil, prWith(only12, prAlert(settings.TLSOffer12))},
		"the run does not say which":    {&enum.TLSInfo{Addr: addr("192.0.2.10")}, only12},
		"the run says something else":   {prUsual("SSL 3.0"), only12},
		"the run says TLS 1.0":          {prUsual("TLS 1.0"), only12},
		"the run's version in any case": {prUsual("tls 1.2"), only12},
	} {
		if out := examineProtocols(t, prRun(tc.usual, tc.offers)); slices.Contains(titlesOf(out), titleNo13) {
			t.Errorf("%s: said: %q", name, titlesOf(out))
		}
	}

	// A port the run says had a usual handshake, with no handshake in the services
	// step to read, is a record the check does not make claims from.
	run := prRun(prUsual("TLS 1.2"), only12)
	run.Services.Result.Hosts = nil
	if out := examineProtocols(t, run); len(out.Notes) != 0 || out.Examined != 1 {
		t.Errorf("a port with no handshake to read: %+v", out)
	}
}

func TestAPortNoOfferWasAnsweredOnIsUnreachedAndAPortAnyWasAnsweredOnIsExamined(t *testing.T) {
	all := func(state enum.OfferState) []enum.OfferResult {
		var offers []enum.OfferResult
		for _, o := range prModern() {
			offers = append(offers, prFail(o.Offer, state))
		}
		return offers
	}
	for _, st := range []enum.OfferState{enum.OfferNoAnswer, enum.OfferRefused, enum.OfferFailed, enum.OfferNotChecked} {
		out := examineProtocols(t, prRun(prUsual("TLS 1.3"), all(st)))
		if out.Examined != 0 || out.Unreached != 1 || len(out.Notes) != 0 {
			t.Errorf("%s: %+v", st, out)
		}
	}
	// One answer is enough to be examined, a decline included, and the rest of the
	// offers may be of any state: a run that stopped part way holds what it got.
	first := prWith(all(enum.OfferNotChecked), prShut(settings.TLSOffer10))
	if out := examineProtocols(t, prRun(nil, first)); out.Examined != 1 || out.Unreached != 0 || len(out.Notes) != 0 {
		t.Errorf("one decline: %+v", out)
	}
	none := prRun(nil, nil)
	if out := examineProtocols(t, none); out.Examined != 0 || out.Unreached != 1 {
		t.Errorf("a port with no offers: %+v", out)
	}
	// The counts add up over names and ports, and a run with no offers step has nothing.
	run := prRun(prUsual("TLS 1.3"), prModern())
	run.TLS.Result.Hosts[0].Ports = append(run.TLS.Result.Hosts[0].Ports, enum.PortOffers{Port: 8443, Offers: all(enum.OfferNoAnswer)})
	run.TLS.Result.Hosts = append(run.TLS.Result.Hosts, enum.HostOffers{Name: "b.example.com", Ports: []enum.PortOffers{{Port: 80, Offers: prWith(all(enum.OfferNotChecked), prAlert(settings.TLSOffer10))}}})
	if out := examineProtocols(t, run); out.Examined != 2 || out.Unreached != 1 {
		t.Errorf("counts %d and %d", out.Examined, out.Unreached)
	}
	if out := examineProtocols(t, enum.Run{}); out.Examined != 0 || out.Unreached != 0 || len(out.Notes) != 0 {
		t.Errorf("an empty run: %+v", out)
	}
}

func TestAnOfferListedTwiceIsReadOnceAtItsFirstAnswer(t *testing.T) {
	// A record is held to listing each offer once; if one did not, the first answer is
	// the one read, in the order they were put.
	offers := append(prModern(), prAccept(settings.TLSOffer10, "TLS 1.0", suiteECDHECBC))
	if out := examineProtocols(t, prRun(prUsual("TLS 1.3"), offers)); len(out.Notes) != 0 {
		t.Errorf("a second answer was read: %q", titlesOf(out))
	}
	offers = append([]enum.OfferResult{prAccept(settings.TLSOffer10, "TLS 1.0", suiteECDHECBC)}, prModern()...)
	wantTitles(t, examineProtocols(t, prRun(prUsual("TLS 1.3"), offers)), titleTLS10)
}

func TestNothingAServerSaidIsInATitleOrADetailAndFactsStayWithinTheLimit(t *testing.T) {
	const marker = "ZQ9MARKER"
	long := strings.Repeat("TLS_RSA_WITH_RC4_128_SHA", 3) // 72 characters, longer than the 64 a record allows, but cut all the same
	hostile := prWith(prModern(),
		prAccept(settings.TLSOffer10, "TLS 1.0", suiteRSACBC+marker+"\x1b[31m"),
		prAccept(settings.TLSOfferRC4, "TLS 1.0", long+marker),
		prAlert(settings.TLSOffer12), prAlert(settings.TLSOffer13))
	hostile[0].Offer = "tls-1.0"
	for _, chars := range []int{16, 40, 512} {
		cfg := ProtocolConfig{MaxEvidence: 8, MaxFactChars: chars}
		c, err := NewTLSProtocols(cfg)
		if err != nil {
			t.Fatal(err)
		}
		out, err := c.Examine(prRun(nil, hostile))
		if err != nil {
			t.Fatal(err)
		}
		if len(out.Notes) == 0 {
			t.Fatal("no notes")
		}
		for _, n := range out.Notes {
			if strings.Contains(n.Title, marker) || strings.Contains(n.Detail, marker) {
				t.Errorf("a server's words are in the note %q", n.Title)
			}
			for _, f := range n.Evidence {
				if len(f.Value) > chars || !printable(f.Value) || f.Value != strings.TrimSpace(f.Value) {
					t.Errorf("%d characters: fact %q = %q", chars, f.Label, f.Value)
				}
			}
		}
		lims := Limits{MaxObservations: 1000, MaxEvidence: cfg.MaxEvidence, MaxFactChars: chars}
		if _, _, err := accept(c.Declare(), lims, prRun(nil, hostile), out); err != nil {
			t.Errorf("the registry would refuse the output: %v", err)
		}
	}
}

func TestTheMostTellingFactSurvivesALimitOfOneAndNoNoteBreaksTheLimit(t *testing.T) {
	cases := map[string][]enum.OfferResult{
		titleTLS10: prWith(prModern(), prAccept(settings.TLSOffer10, "TLS 1.0", suiteECDHECBC)),
		titleRSA:   prWith(prModern(), prAccept(settings.TLSOfferRSAKex, "TLS 1.2", suiteRSACBC)),
		titleUsual: prWith(prModern(), prAccept(settings.TLSOffer10, "TLS 1.0", suiteECDHECBC), prAlert(settings.TLSOffer12), prAlert(settings.TLSOffer13)),
	}
	first := map[string]Fact{
		titleTLS10: {enum.StepTLS, "Version negotiated", "TLS 1.0"},
		titleRSA:   {enum.StepTLS, "Cipher suite", suiteRSACBC},
		titleUsual: {enum.StepTLS, "Usual handshake", "did not complete"},
	}
	for title, offers := range cases {
		for limit := 1; limit <= 8; limit++ {
			c, err := NewTLSProtocols(ProtocolConfig{MaxEvidence: limit, MaxFactChars: 512})
			if err != nil {
				t.Fatal(err)
			}
			usual := prUsual("TLS 1.3")
			if title == titleUsual {
				usual = nil
			}
			out, err := c.Examine(prRun(usual, offers))
			if err != nil {
				t.Fatal(err)
			}
			for _, n := range out.Notes {
				if len(n.Evidence) == 0 || len(n.Evidence) > limit {
					t.Errorf("limit %d: %d facts in %q", limit, len(n.Evidence), n.Title)
				}
			}
			if n := noteTitled(t, out, title); n.Evidence[0] != first[title] {
				t.Errorf("limit %d: first fact of %q is %+v", limit, title, n.Evidence[0])
			}
		}
	}
}

func TestTheWordsAreFixedAndMakeNoClaimTheEvidenceCannotBear(t *testing.T) {
	keys := map[string]bool{
		settings.TLSOffer10: true, settings.TLSOffer11: true, settings.TLSOffer12: false, settings.TLSOffer13: false,
		settings.TLSOfferRC4: true, settings.TLSOffer3DES: true, settings.TLSOfferRSAKex: true,
		noteUsual: true, noteOnlyOlder: true, noteNo13: true, "": false, "tls-1.4": false,
	}
	titles := map[string]bool{}
	for key, has := range keys {
		w := wording(key)
		if (w.title != "" || w.detail != "") != has {
			t.Errorf("wording(%q) = %+v, want it set: %v", key, w, has)
		}
		if !has {
			continue
		}
		if why := textProblem(w.title, maxTitle, false); why != "" {
			t.Errorf("title of %q %s", key, why)
		}
		if why := textProblem(w.detail+closeWeaker, maxDetail, false); why != "" {
			t.Errorf("detail of %q (with the caution) %s", key, why)
		}
		if titles[w.title] {
			t.Errorf("two observations are titled %q", w.title)
		}
		titles[w.title] = true
		// A check can only say what a server did when asked. It never says what the
		// server supports, or that it is vulnerable: a decline is not seen to accept.
		for _, banned := range []string{"support", "vulnerable", "does not accept", "never ", "cannot be", "will "} {
			if strings.Contains(strings.ToLower(w.title+" "+w.detail), banned) {
				t.Errorf("the words of %q say %q", key, banned)
			}
		}
	}
	// The titles written here are the ones the tests above read.
	for _, title := range []string{titleTLS10, titleTLS11, titleRC4, title3DES, titleRSA, titleUsual, titleOnlyOlder, titleNo13} {
		if !titles[title] {
			t.Errorf("no wording has the title %q", title)
		}
	}
	// The sentence that qualifies a close is the only text added to a detail.
	if why := textProblem(strings.TrimSpace(closeWeaker), maxDetail, false); why != "" || !strings.HasPrefix(closeWeaker, " ") {
		t.Errorf("the caution %s", why)
	}
}

func TestExaminingARunIsPureAndGivesTheSameAnswerTwice(t *testing.T) {
	run := prRun(nil, prWith(prModern(), prAccept(settings.TLSOffer10, "TLS 1.0", suiteRSACBC), prAlert(settings.TLSOffer12), prAlert(settings.TLSOffer13)))
	before := run.Clone()
	c := newProtocolCheck(t)
	a, err := c.Examine(run)
	if err != nil {
		t.Fatal(err)
	}
	b, err := c.Examine(run)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(run, before) {
		t.Error("the check changed the run it read")
	}
	if !reflect.DeepEqual(a, b) {
		t.Error("two readings of one run differ")
	}
	// A note holds its own list of facts: changing the first does not change the second.
	a.Notes[0].Evidence[0].Value = "changed"
	if b.Notes[0].Evidence[0].Value == "changed" {
		t.Error("two outcomes share a list of facts")
	}
}

func TestAServerThatIsNotAnAcceptanceDoesNotCountAsHavingTakenAVersion(t *testing.T) {
	// A declined offer that holds a version (a record does not, but a check does not
	// rely on that) has not taken it: a server that declined TLS 1.2 and 1.3 is still
	// one that took only older versions.
	odd := func(o enum.OfferResult, version string) enum.OfferResult { o.Version = version; return o }
	offers := prWith(prModern(), prAccept(settings.TLSOffer10, "TLS 1.0", suiteECDHECBC),
		odd(prAlert(settings.TLSOffer12), "TLS 1.2"), odd(prShut(settings.TLSOffer13), "TLS 1.3"), odd(prAlert(settings.TLSOfferRC4), "TLS 1.2"))
	wantTitles(t, examineProtocols(t, prRun(nil, offers)), titleTLS10, titleUsual, titleOnlyOlder)
	// And the other way: a declined offer that holds TLS 1.0 is no legacy server.
	declinedOnly := prWith(prModern(), odd(prAlert(settings.TLSOffer10), "TLS 1.0"), odd(prAlert(settings.TLSOffer12), "TLS 1.0"), prAlert(settings.TLSOffer13))
	if out := examineProtocols(t, prRun(nil, declinedOnly)); len(out.Notes) != 0 {
		t.Errorf("a declined offer made notes: %q", titlesOf(out))
	}
}

func TestANameOrPortListedTwiceIsJudgedOncePerPortAndTheOutputIsStillKept(t *testing.T) {
	// The registry refuses the whole output of a check that repeats a note, so a
	// record that lists a name twice (it should not) must not make the check repeat one.
	offers := prWith(prModern(), prAccept(settings.TLSOffer10, "TLS 1.0", suiteECDHECBC))
	run := prRun(prUsual("TLS 1.3"), offers)
	run.TLS.Result.Hosts = append(run.TLS.Result.Hosts, run.TLS.Result.Hosts[0])
	run.TLS.Result.Hosts[1].Ports = append(run.TLS.Result.Hosts[1].Ports, run.TLS.Result.Hosts[1].Ports[0])
	check := newProtocolCheck(t)
	out, err := check.Examine(run)
	if err != nil {
		t.Fatal(err)
	}
	wantTitles(t, out, titleTLS10)
	if _, _, err := accept(check.Declare(), testLimits(), run, out); err != nil {
		t.Errorf("the registry would refuse the output: %v", err)
	}
	// Every copy of the port was looked at, though: it is counted for each.
	if out.Examined != 3 {
		t.Errorf("examined %d", out.Examined)
	}
}

func TestTheTimeTheNameWasCheckedIsTheLastFactAndIsLeftOutWhenTheRunHasNone(t *testing.T) {
	offers := prWith(prModern(), prAccept(settings.TLSOffer10, "TLS 1.0", suiteECDHECBC))
	run := prRun(prUsual("TLS 1.3"), offers)
	n := noteTitled(t, examineProtocols(t, run), titleTLS10)
	if last := n.Evidence[len(n.Evidence)-1]; last != (Fact{enum.StepTLS, "Checked at", "2026-12-24T10:00:00Z"}) {
		t.Errorf("last fact %+v", last)
	}
	run.TLS.Result.Hosts[0].CheckedAt = time.Time{}
	n = noteTitled(t, examineProtocols(t, run), titleTLS10)
	for _, f := range n.Evidence {
		if f.Label == "Checked at" {
			t.Errorf("a time that the run does not hold was given: %+v", f)
		}
	}
	// The time is shown in UTC whatever zone the record's value carries.
	run.TLS.Result.Hosts[0].CheckedAt = checkedAt.In(time.FixedZone("x", 5*3600))
	n = noteTitled(t, examineProtocols(t, run), titleTLS10)
	if last := n.Evidence[len(n.Evidence)-1]; last.Value != "2026-12-24T10:00:00Z" {
		t.Errorf("last fact %+v", last)
	}
}

func TestALimitOnEvidenceKeepsTheFirstFactsInOrderAndNeverMoreThanTheLimit(t *testing.T) {
	// Every note, at every limit, is the first facts of the same note at the highest.
	offers := map[string][]enum.OfferResult{
		titleTLS10:     prWith(prModern(), prAccept(settings.TLSOffer10, "TLS 1.0", suiteECDHECBC)),
		titleRC4:       prWith(prModern(), prAccept(settings.TLSOfferRC4, "TLS 1.2", suiteRC4)),
		titleOnlyOlder: prWith(prModern(), prAccept(settings.TLSOffer10, "TLS 1.0", suiteECDHECBC), prAlert(settings.TLSOffer12), prAlert(settings.TLSOffer13)),
		titleNo13:      prWith(prModern(), prAlert(settings.TLSOffer13)),
	}
	for title, o := range offers {
		usual := prUsual("TLS 1.3")
		if title == titleOnlyOlder {
			usual = nil
		}
		if title == titleNo13 {
			usual = prUsual("TLS 1.2")
		}
		full := noteTitled(t, examineProtocols(t, prRun(usual, o)), title).Evidence
		for limit := 1; limit <= len(full)+2; limit++ {
			c, err := NewTLSProtocols(ProtocolConfig{MaxEvidence: limit, MaxFactChars: 512})
			if err != nil {
				t.Fatal(err)
			}
			out, err := c.Examine(prRun(usual, o))
			if err != nil {
				t.Fatal(err)
			}
			want := full[:min(limit, len(full))]
			if got := noteTitled(t, out, title).Evidence; !slices.Equal(got, want) {
				t.Errorf("%s at a limit of %d: %+v, want %+v", title, limit, got, want)
			}
		}
	}
}

func TestAnAnswerWithNoAddressIsKeptWithoutAFactAboutWhereItCameFrom(t *testing.T) {
	// A record gives every answer an address; if one did not, the fact is left out and
	// the answer is not counted as coming from a second server.
	noAddr := prAccept(settings.TLSOffer10, "TLS 1.0", suiteECDHECBC)
	noAddr.Addr = netip.Addr{}
	n := noteTitled(t, examineProtocols(t, prRun(prUsual("TLS 1.3"), prWith(prModern(), noAddr))), titleTLS10)
	for _, f := range n.Evidence {
		if f.Label == "Answered from" {
			t.Errorf("a fact about an address the record does not hold: %+v", f)
		}
	}
	if len(n.Evidence) != 4 || n.Evidence[0].Label != "Version negotiated" {
		t.Errorf("evidence %+v", n.Evidence)
	}
}

func TestOnlyAnAlertACloseOrANamedVersionIsADeclineAndOnlyAnAcceptanceOrADeclineIsAnAnswer(t *testing.T) {
	for _, tc := range []struct {
		state                      enum.OfferState
		answers, declines, isClose bool
	}{
		{enum.OfferAccepted, true, false, false},
		{enum.OfferDeclinedByAlert, true, true, false},
		{enum.OfferDeclinedByClose, true, true, true},
		{enum.OfferDeclinedByVersion, true, true, false},
		{enum.OfferNoAnswer, false, false, false},
		{enum.OfferRefused, false, false, false},
		{enum.OfferFailed, false, false, false},
		{enum.OfferNotChecked, false, false, false},
		{"", false, false, false},
		{"declined", false, false, false},
	} {
		o := enum.OfferResult{State: tc.state}
		if answered(o) != tc.answers || declined(o) != tc.declines || closed(o) != tc.isClose {
			t.Errorf("%q: answered %v, declined %v, closed %v", tc.state, answered(o), declined(o), closed(o))
		}
	}
}

func TestTheHandshakeOfTheServiceRunIsTakenOnlyFromAnOpenPortThatHoldsOne(t *testing.T) {
	first, second := prUsual("TLS 1.2"), prUsual("TLS 1.3")
	port := func(n int, state enum.PortState, svc *enum.Service) enum.PortResult {
		return enum.PortResult{Port: n, State: state, Service: svc}
	}
	res := enum.ServiceResult{Hosts: []enum.HostServices{
		{Name: "a.example.com", Ports: []enum.PortResult{
			port(443, enum.PortOpen, &enum.Service{TLS: first}),
			port(444, enum.PortNoAnswer, &enum.Service{TLS: first}), // not open: nothing to read
			port(445, enum.PortOpen, nil),
			port(446, enum.PortOpen, &enum.Service{}),
			// A port listed twice: the first handshake is the one read, even when an
			// earlier listing held none.
			port(447, enum.PortOpen, &enum.Service{}),
			port(447, enum.PortOpen, &enum.Service{TLS: first}),
			port(447, enum.PortOpen, &enum.Service{TLS: second}),
			port(443, enum.PortOpen, &enum.Service{TLS: second}),
		}},
		{Name: "b.example.com", Ports: []enum.PortResult{port(443, enum.PortOpen, &enum.Service{TLS: second})}},
	}}
	got := usualHandshakes(res)
	want := map[usualKey]*enum.TLSInfo{{"a.example.com", 443}: first, {"a.example.com", 447}: first, {"b.example.com", 443}: second}
	if len(got) != len(want) {
		t.Fatalf("got %d handshakes: %v", len(got), got)
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%v: got %+v, want %+v", k, got[k], w)
		}
	}
}

func TestTheOfferMadeForAVersionIsTheEvidenceOnlyIfItShowedTheVersion(t *testing.T) {
	// A record gives the offer of TLS 1.0 only a handshake at TLS 1.0, but the check
	// does not rely on that: when the offer made for a version holds another one, it
	// is not the evidence, and the one that did show the version is.
	wrong := prAccept(settings.TLSOffer10, "TLS 1.2", suiteECDHECBC)
	offers := prWith(prModern(), wrong, prAccept(settings.TLSOfferRC4, "TLS 1.0", suiteRC4))
	n := noteTitled(t, examineProtocols(t, prRun(prUsual("TLS 1.3"), offers)), titleTLS10)
	if !slices.Contains(n.Evidence, Fact{enum.StepTLS, "Offer", settings.TLSOfferRC4}) {
		t.Errorf("evidence %+v", n.Evidence)
	}
	// Likewise a family offer that was accepted at a suite outside the family.
	offers = prWith(prModern(), prAccept(settings.TLSOfferRC4, "TLS 1.2", suiteGCM), prAccept(settings.TLSOffer12, "TLS 1.2", suiteRC4))
	n = noteTitled(t, examineProtocols(t, prRun(prUsual("TLS 1.3"), offers)), titleRC4)
	if !slices.Contains(n.Evidence, Fact{enum.StepTLS, "Offer", settings.TLSOffer12}) {
		t.Errorf("evidence %+v", n.Evidence)
	}
}

func TestWhenSeveralOffersWereAcceptedTheFirstInTheOrderTheyWerePutIsTheEvidence(t *testing.T) {
	// Where no one offer is the one that matters, the evidence is the first accepted.
	legacy := prWith(prModern(),
		prAccept(settings.TLSOffer10, "TLS 1.0", suiteECDHECBC), prAccept(settings.TLSOffer11, "TLS 1.1", suiteECDHECBC),
		prAlert(settings.TLSOffer12), prAlert(settings.TLSOffer13),
		prAccept(settings.TLSOfferRC4, "TLS 1.1", suiteRC4))
	out := examineProtocols(t, prRun(nil, legacy))
	if n := noteTitled(t, out, titleUsual); !slices.Contains(n.Evidence, Fact{enum.StepTLS, "Offer", settings.TLSOffer10}) || slices.Contains(n.Evidence, Fact{enum.StepTLS, "Offer", settings.TLSOfferRC4}) {
		t.Errorf("usual: %+v", n.Evidence)
	}
	if n := noteTitled(t, out, titleOnlyOlder); !slices.Contains(n.Evidence, Fact{enum.StepTLS, "Accepted at", "TLS 1.0 (offer tls-1.0)"}) {
		t.Errorf("only older: %+v", n.Evidence)
	}
}

func TestAServerThatTookOnlyTLS11IsOneThatTookOnlyOlderVersions(t *testing.T) {
	only11 := prWith(prModern(), prAccept(settings.TLSOffer11, "TLS 1.1", suiteECDHECBC), prAlert(settings.TLSOffer12), prAlert(settings.TLSOffer13))
	out := examineProtocols(t, prRun(nil, only11))
	wantTitles(t, out, titleTLS11, titleUsual, titleOnlyOlder)
	if n := noteTitled(t, out, titleOnlyOlder); !slices.Contains(n.Evidence, Fact{enum.StepTLS, "Accepted at", "TLS 1.1 (offer tls-1.1)"}) {
		t.Errorf("evidence %+v", n.Evidence)
	}
}

func TestTLS12SeenThroughAnOldOfferIsNotCreditedToTheFirstOfferThatWasAccepted(t *testing.T) {
	// The first accepted offer is an old one. The version the claim names was seen
	// through the family offer, and the evidence must say that one.
	offers := prWith(prModern(), prAccept(settings.TLSOffer10, "TLS 1.0", suiteECDHECBC),
		prAlert(settings.TLSOffer12), prAlert(settings.TLSOffer13), prAccept(settings.TLSOfferRC4, "TLS 1.2", suiteRC4))
	n := noteTitled(t, examineProtocols(t, prRun(nil, offers)), titleNo13)
	if n.Evidence[1] != (Fact{enum.StepTLS, "Accepted at", "TLS 1.2 (offer suites-rc4)"}) {
		t.Errorf("evidence %+v", n.Evidence)
	}
}
