package posture

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/discovery"
	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

// The titles of every observation the post-quantum key exchange check can make.
const (
	titlePQAccepted = "The server accepted the post-quantum hybrid key exchange X25519MLKEM768"
	titlePQDeclined = "The server did not accept the post-quantum hybrid key exchange X25519MLKEM768"
	titlePQClosed   = "The server closed the connection when offered the post-quantum hybrid key exchange X25519MLKEM768"
)

// group is the name of the offer the check reads.
const group = settings.TLSOfferX25519MLKEM768

func newPQCheck(t testing.TB) *PQKeyExchange {
	t.Helper()
	c, err := NewPQKeyExchange(KeyExchangeConfigFrom(settings.Default().Posture))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func examinePQ(t testing.TB, run enum.Run) Outcome {
	t.Helper()
	out, err := newPQCheck(t).Examine(run)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// prGroupAccepted is a server that took the hybrid group, at TLS 1.3 with a suite of it.
func prGroupAccepted() enum.OfferResult { return prAccept(group, "TLS 1.3", suite13) }

// prPQ is the offers of a server that takes TLS 1.3 and has the answer given for the
// group: the offers a run puts to one port, in the order of the settings.
func prPQ(groupAnswer enum.OfferResult) []enum.OfferResult {
	return append(prModern(), groupAnswer)
}

func TestThePQCheckDeclaresActiveSafeAndReadsOnlyTheOffersStep(t *testing.T) {
	d := newPQCheck(t).Declare()
	if PQKeyExchangeName != "pq-key-exchange" {
		t.Fatalf("the name is %q", PQKeyExchangeName)
	}
	if d.Name != PQKeyExchangeName || d.Tier != authz.TierActiveSafe || !slices.Equal(d.Needs, []enum.StepName{enum.StepTLS}) {
		t.Fatalf("declaration %+v", d)
	}
	// A declaration is the registry's to keep: the needs are a copy each time.
	d.Needs[0] = enum.StepWeb
	if got := newPQCheck(t).Declare().Needs; !slices.Equal(got, []enum.StepName{enum.StepTLS}) {
		t.Errorf("a declaration was changed through its copy: %v", got)
	}
}

func TestThePQCheckIsBuiltFromSettingsAndRefusesMissingLimits(t *testing.T) {
	p := settings.Default().Posture
	if got := KeyExchangeConfigFrom(p); got.MaxEvidence != p.MaxEvidence || got.MaxFactChars != p.MaxFactChars {
		t.Errorf("config %+v from %+v", got, p)
	}
	for _, cfg := range []KeyExchangeConfig{{}, {MaxEvidence: 0, MaxFactChars: 512}, {MaxEvidence: 8, MaxFactChars: minFactChars - 1}, {MaxEvidence: -1, MaxFactChars: 512}} {
		if c, err := NewPQKeyExchange(cfg); err == nil || c != nil {
			t.Errorf("%+v was accepted", cfg)
		}
	}
	if _, err := NewPQKeyExchange(KeyExchangeConfig{MaxEvidence: 1, MaxFactChars: minFactChars}); err != nil {
		t.Errorf("the smallest limits were refused: %v", err)
	}
}

func TestAServerThatCompletedTheHandshakeWithOnlyTheHybridGroupOfferedIsSaidToHaveAcceptedIt(t *testing.T) {
	out := examinePQ(t, prRun(nil, prPQ(prGroupAccepted())))
	wantTitles(t, out, titlePQAccepted)
	if out.Examined != 1 || out.Unreached != 0 {
		t.Errorf("outcome %+v", out)
	}
	n := noteTitled(t, out, titlePQAccepted)
	want := []Fact{
		{enum.StepTLS, "Version negotiated", "TLS 1.3"},
		{enum.StepTLS, "Cipher suite", suite13},
		{enum.StepTLS, "Offer", group},
		{enum.StepTLS, "Answered from", "192.0.2.10"},
		{enum.StepTLS, "Checked at", "2026-12-24T10:00:00Z"},
	}
	if !slices.Equal(n.Evidence, want) {
		t.Errorf("evidence %+v", n.Evidence)
	}
	if n.Name != "a.example.com" || n.Port != 443 || n.Detail != pqWording(pqAccepted).detail {
		t.Errorf("note %+v", n)
	}
}

func TestAnAcceptanceIsReadWhateverElseTheRunHoldsAboutTheServer(t *testing.T) {
	// The check reads the one offer. Another offer taken or declined, a usual handshake
	// that did or did not complete, even a server that is otherwise very old, change
	// nothing about what it did with the group.
	for name, offers := range map[string][]enum.OfferResult{
		"only the group was put":   {prGroupAccepted()},
		"everything else declined": prWith(append(prModern(), prGroupAccepted()), prAlert(settings.TLSOffer12), prAlert(settings.TLSOffer13)),
		"everything else taken": {
			prAccept(settings.TLSOffer10, "TLS 1.0", suiteRSACBC), prAccept(settings.TLSOffer12, "TLS 1.2", suiteGCM),
			prAccept(settings.TLSOffer13, "TLS 1.3", suite13), prGroupAccepted(),
		},
	} {
		out := examinePQ(t, prRun(nil, offers))
		if got := titlesOf(out); !slices.Equal(got, []string{titlePQAccepted}) || out.Examined != 1 {
			t.Errorf("%s: %q, examined %d", name, got, out.Examined)
		}
	}
}

func TestAServerThatDeclinedTheHybridGroupWithAnAlertIsSaidNotToHaveAcceptedItAndNothingMore(t *testing.T) {
	out := examinePQ(t, prRun(nil, prPQ(prAlert(group))))
	wantTitles(t, out, titlePQDeclined)
	if out.Examined != 1 || out.Unreached != 0 {
		t.Errorf("outcome %+v", out)
	}
	n := noteTitled(t, out, titlePQDeclined)
	// The same server took TLS 1.3 when it was offered with the usual groups, and the
	// evidence and the detail say so: it is the group it did not take.
	want := []Fact{
		{enum.StepTLS, "Offer " + group, "declined with a TLS alert"},
		{enum.StepTLS, "Offer tls-1.3", "accepted"},
		{enum.StepTLS, "Answered from", "192.0.2.10"},
		{enum.StepTLS, "Checked at", "2026-12-24T10:00:00Z"},
	}
	if !slices.Equal(n.Evidence, want) {
		t.Errorf("evidence %+v", n.Evidence)
	}
	if n.Detail != pqWording(pqDeclined).detail+pqSameServerTookTLS13 {
		t.Errorf("detail %q", n.Detail)
	}
}

func TestWhatTheOfferForTLS13DidIsSetAgainstTheGroupOnlyWhenTheSameAddressAnsweredBoth(t *testing.T) {
	base := pqWording(pqDeclined).detail
	other := func(o enum.OfferResult) enum.OfferResult { o.Addr = addr("192.0.2.99"); return o }
	// from10 puts an offer that was not answered at the address the group offer was
	// answered from, so that only its state, and not its address, can keep it out.
	from10 := func(o enum.OfferResult) enum.OfferResult { o.Addr = addr("192.0.2.10"); return o }
	for name, tc := range map[string]struct {
		d13      enum.OfferResult
		fact     string // the fact about the offer for TLS 1.3, or empty for none
		sentence string
	}{
		"accepted":                    {prAccept(settings.TLSOffer13, "TLS 1.3", suite13), "accepted", pqSameServerTookTLS13},
		"declined with an alert":      {prAlert(settings.TLSOffer13), "declined with a TLS alert", pqServerDeclinedTLS13},
		"declined by naming TLS 1.2":  {prNamed(settings.TLSOffer13, "TLS 1.2"), "declined by naming an older version (TLS 1.2)", pqServerDeclinedTLS13},
		"closed: a fact, no sentence": {prShut(settings.TLSOffer13), "declined by closing the connection", ""},
		// Nothing is said of an answer that is not about this server, or is no answer.
		"from another address": {other(prAccept(settings.TLSOffer13, "TLS 1.3", suite13)), "", ""},
		"declined, elsewhere":  {other(prAlert(settings.TLSOffer13)), "", ""},
		"failed":               {from10(prFail(settings.TLSOffer13, enum.OfferFailed)), "", ""},
		"refused":              {from10(prFail(settings.TLSOffer13, enum.OfferRefused)), "", ""},
		"no answer":            {from10(prFail(settings.TLSOffer13, enum.OfferNoAnswer)), "", ""},
		"not checked":          {from10(prFail(settings.TLSOffer13, enum.OfferNotChecked)), "", ""},
		// And one that names no address at all is no answer about this server either.
		"failed, no address": {prFail(settings.TLSOffer13, enum.OfferFailed), "", ""},
		// An acceptance at another version cannot be the offer's, and is not read.
		"accepted at TLS 1.2": {prAccept(settings.TLSOffer13, "TLS 1.2", suiteGCM), "", ""},
		"accepted at nothing": {prAccept(settings.TLSOffer13, "", suite13), "", ""},
	} {
		offers := prWith(prPQ(prAlert(group)), tc.d13)
		n := noteTitled(t, examinePQ(t, prRun(nil, offers)), titlePQDeclined)
		if n.Detail != base+tc.sentence {
			t.Errorf("%s: detail %q", name, n.Detail)
		}
		var got []string
		for _, f := range n.Evidence {
			if f.Label == "Offer tls-1.3" {
				got = append(got, f.Value)
			}
		}
		if tc.fact == "" && len(got) != 0 || tc.fact != "" && !slices.Equal(got, []string{tc.fact}) {
			t.Errorf("%s: facts about TLS 1.3 %q, want %q", name, got, tc.fact)
		}
	}
	// A run that left TLS 1.3 out of its offers says nothing of it either.
	offers := prWithout(prPQ(prAlert(group)), settings.TLSOffer13)
	if n := noteTitled(t, examinePQ(t, prRun(nil, offers)), titlePQDeclined); n.Detail != base || len(n.Evidence) != 3 {
		t.Errorf("without the TLS 1.3 offer: %+v", n)
	}
}

func TestAServerThatNamedAnOlderVersionToTheGroupOfferDeclinedItAndTheWordsSayWhat(t *testing.T) {
	for _, named := range []string{"SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2"} {
		out := examinePQ(t, prRun(nil, prPQ(prNamed(group, named))))
		wantTitles(t, out, titlePQDeclined)
		n := noteTitled(t, out, titlePQDeclined)
		want := Fact{enum.StepTLS, "Offer " + group, "declined by naming an older version (" + named + ")"}
		if n.Evidence[0] != want {
			t.Errorf("%s: first fact %+v", named, n.Evidence[0])
		}
	}
	// A word that is not one of the versions is not repeated.
	out := examinePQ(t, prRun(nil, prPQ(prNamed(group, "ZQ9MARKER"))))
	n := noteTitled(t, out, titlePQDeclined)
	if got := n.Evidence[0].Value; got != "declined by naming an older version" || strings.Contains(n.Detail, "ZQ9MARKER") {
		t.Errorf("first fact %q", got)
	}
}

func TestAServerThatClosedTheConnectionOnTheGroupOfferIsSaidToHaveDoneThatAndNothingAboutTheGroup(t *testing.T) {
	out := examinePQ(t, prRun(nil, prPQ(prShut(group))))
	wantTitles(t, out, titlePQClosed)
	if out.Examined != 1 || out.Unreached != 0 {
		t.Errorf("outcome %+v", out)
	}
	n := noteTitled(t, out, titlePQClosed)
	if n.Evidence[0] != (Fact{enum.StepTLS, "Offer " + group, "declined by closing the connection"}) || n.Evidence[1] != (Fact{enum.StepTLS, "Offer tls-1.3", "accepted"}) {
		t.Errorf("evidence %+v", n.Evidence)
	}
	// What is said is that the hello is long and the answer weak, and it does not
	// claim the group was refused.
	for _, want := range []string{"without a TLS alert", "longer than an ordinary one", "weaker evidence than an alert", "does not show whether the group was taken"} {
		if !strings.Contains(n.Detail, want) {
			t.Errorf("the detail does not say %q: %q", want, n.Detail)
		}
	}
	// The close is said the same whether or not TLS 1.3 was taken, and the sentence that
	// sets the two against each other is never added to it.
	for _, d13 := range []enum.OfferResult{prAlert(settings.TLSOffer13), prShut(settings.TLSOffer13)} {
		n := noteTitled(t, examinePQ(t, prRun(nil, prWith(prPQ(prShut(group)), d13))), titlePQClosed)
		if n.Detail != pqWording(pqClosed).detail {
			t.Errorf("detail %q", n.Detail)
		}
	}
}

func TestAnOfferThatWasNotAnsweredIsNeverADeclineAndLeavesThePortUnreached(t *testing.T) {
	for _, state := range []enum.OfferState{enum.OfferFailed, enum.OfferRefused, enum.OfferNoAnswer, enum.OfferNotChecked} {
		out := examinePQ(t, prRun(nil, prPQ(prFail(group, state))))
		if len(out.Notes) != 0 || out.Examined != 0 || out.Unreached != 1 {
			t.Errorf("%s: %+v", state, out)
		}
	}
	// An offer the run did not put, because the settings leave it out, is no answer either.
	out := examinePQ(t, prRun(nil, prModern()))
	if len(out.Notes) != 0 || out.Examined != 0 || out.Unreached != 1 {
		t.Errorf("not put: %+v", out)
	}
	// And none was put to a port the offers step holds nothing for.
	out = examinePQ(t, prRun(nil, nil))
	if len(out.Notes) != 0 || out.Examined != 0 || out.Unreached != 1 {
		t.Errorf("no offers: %+v", out)
	}
	// A run with no offers step result at all has nothing to judge or to count.
	if out := examinePQ(t, enum.Run{}); len(out.Notes) != 0 || out.Examined != 0 || out.Unreached != 0 {
		t.Errorf("empty run: %+v", out)
	}
}

func TestAnAcceptanceAtAVersionTheGroupDoesNotExistInIsNotReadAsOne(t *testing.T) {
	// The group is TLS 1.3 only. A record that says it was accepted at anything else
	// is not an answer a server could give, and the check claims nothing from it.
	for _, version := range []string{"TLS 1.2", "TLS 1.0", "SSL 3.0", "", "tls 1.3", "TLS 1.3 ", "TLS 1.4"} {
		offers := prPQ(prAccept(group, version, suite13))
		out := examinePQ(t, prRun(nil, offers))
		if len(out.Notes) != 0 || out.Examined != 0 || out.Unreached != 1 {
			t.Errorf("accepted at %q: %+v", version, out)
		}
	}
}

func TestTheGroupOfferListedTwiceIsReadOnceAtItsFirstAnswer(t *testing.T) {
	offers := append(prPQ(prAlert(group)), prGroupAccepted())
	out := examinePQ(t, prRun(nil, offers))
	wantTitles(t, out, titlePQDeclined)
	offers = append(prPQ(prGroupAccepted()), prAlert(group))
	out = examinePQ(t, prRun(nil, offers))
	wantTitles(t, out, titlePQAccepted)
}

func TestEachPortIsJudgedOnItsOwnAndANameAndPortListedTwiceOnce(t *testing.T) {
	run := prRun(nil, prPQ(prGroupAccepted()))
	run.Services.Result.Hosts[0].Ports = append(run.Services.Result.Hosts[0].Ports, enum.PortResult{Port: 8443, State: enum.PortOpen, Service: &enum.Service{Addr: addr("192.0.2.10")}})
	run.TLS.Result.Hosts[0].Ports = append(run.TLS.Result.Hosts[0].Ports,
		enum.PortOffers{Port: 8443, Offers: prPQ(prAlert(group))},
		enum.PortOffers{Port: 8444, Offers: prPQ(prFail(group, enum.OfferFailed))})
	out := examinePQ(t, run)
	if out.Examined != 2 || out.Unreached != 1 || len(out.Notes) != 2 {
		t.Fatalf("outcome %+v", out)
	}
	for _, n := range out.Notes {
		want := map[int]string{443: titlePQAccepted, 8443: titlePQDeclined}[n.Port]
		if n.Title != want {
			t.Errorf("port %d: %q, want %q", n.Port, n.Title, want)
		}
	}
	if _, _, err := accept(newPQCheck(t).Declare(), testLimits(), run, out); err != nil {
		t.Fatalf("the registry refused it: %v", err)
	}

	// A port the record lists twice, with answers that disagree, is judged once, at the
	// first entry, and the output is still one the registry keeps.
	dup := prRun(nil, prPQ(prAlert(group)))
	dup.TLS.Result.Hosts[0].Ports = append(dup.TLS.Result.Hosts[0].Ports, enum.PortOffers{Port: 443, Offers: prPQ(prGroupAccepted())})
	dup.TLS.Result.Hosts = append(dup.TLS.Result.Hosts, dup.TLS.Result.Hosts[0])
	out = examinePQ(t, dup)
	wantTitles(t, out, titlePQDeclined)
	if out.Examined != 1 || out.Unreached != 0 {
		t.Errorf("outcome %+v", out)
	}
	if _, _, err := accept(newPQCheck(t).Declare(), testLimits(), dup, out); err != nil {
		t.Fatalf("the registry refused it: %v", err)
	}
}

func TestTheWordsOfThePQCheckAreFixedFitTheLimitsAndClaimOnlyWhatWasSeen(t *testing.T) {
	titles := map[string]bool{}
	for key, has := range map[string]bool{pqAccepted: true, pqDeclined: true, pqClosed: true, "": false, "pq": false, settings.TLSOffer13: false} {
		w := pqWording(key)
		if (w.title != "" || w.detail != "") != has {
			t.Errorf("pqWording(%q) = %+v, want it set: %v", key, w, has)
		}
		if !has {
			continue
		}
		if why := textProblem(w.title, maxTitle, false); why != "" {
			t.Errorf("title of %q %s", key, why)
		}
		// The longest a detail gets is with the longer of the two sentences a decline can add.
		tail := ""
		if key == pqDeclined {
			tail = max2(pqSameServerTookTLS13, pqServerDeclinedTLS13)
		}
		if why := textProblem(w.detail+tail, maxDetail, false); why != "" {
			t.Errorf("detail of %q (with a sentence added) %s", key, why)
		}
		if titles[w.title] {
			t.Errorf("two observations are titled %q", w.title)
		}
		titles[w.title] = true
		all := strings.ToLower(w.title + " " + w.detail + pqSameServerTookTLS13 + pqServerDeclinedTLS13)
		if !strings.Contains(all, "x25519mlkem768") {
			t.Errorf("the words of %q do not name the group", key)
		}
		// What a server did when asked, and never what it supports, or whether it is safe.
		for _, banned := range []string{"support", "vulnerable", "insecure", "broken", "does not accept", "never ", "cannot be", "will ", "unsafe", "quantum-safe", "quantum safe", "post-quantum ready"} {
			if strings.Contains(all, banned) {
				t.Errorf("the words of %q say %q", key, banned)
			}
		}
	}
	for _, title := range []string{titlePQAccepted, titlePQDeclined, titlePQClosed} {
		if !titles[title] {
			t.Errorf("no wording has the title %q", title)
		}
	}
	// A decline must say it is about this group and not about every post-quantum exchange.
	d := pqWording(pqDeclined).detail
	for _, want := range []string{"only key exchange group", "Another hybrid group would be declined too", "not that no post-quantum exchange is available"} {
		if !strings.Contains(d, want) {
			t.Errorf("the detail of a decline does not say %q", want)
		}
	}
	// And an acceptance that it is about this group, not about what the server prefers.
	if a := pqWording(pqAccepted).detail; !strings.Contains(a, "only key exchange group") || !strings.Contains(a, "does not mean it prefers it") || !strings.Contains(a, "Certificates and signatures are judged separately") {
		t.Errorf("the detail of an acceptance: %q", a)
	}
	// What the protection rests on is said with it: the hybrid keeps a recorded
	// connection safe only while ML-KEM holds, and the words do not promise more.
	if a := pqWording(pqAccepted).detail; !strings.Contains(a, "as long as ML-KEM-768 holds") {
		t.Errorf("the detail of an acceptance does not say what the protection rests on: %q", a)
	}
	// The two sentences that set the group against TLS 1.3 say how each was offered:
	// TLS 1.3 was taken with the usual groups, or was declined when offered alone, which the group needs.
	if !strings.Contains(pqSameServerTookTLS13, "with the usual groups") || !strings.Contains(pqServerDeclinedTLS13, "when that was offered alone, which a post-quantum key exchange needs") {
		t.Errorf("the sentences do not say how TLS 1.3 was offered: %q, %q", pqSameServerTookTLS13, pqServerDeclinedTLS13)
	}
	for _, s := range []string{pqSameServerTookTLS13, pqServerDeclinedTLS13} {
		if why := textProblem(strings.TrimSpace(s), maxDetail, false); why != "" || !strings.HasPrefix(s, " ") {
			t.Errorf("the sentence %q %s", s, why)
		}
	}
}

// max2 is the longer of two strings.
func max2(a, b string) string {
	if len(b) > len(a) {
		return b
	}
	return a
}

func TestNothingAServerSaidIsInATitleOrADetailOfThePQCheckAndFactsStayWithinTheLimit(t *testing.T) {
	const marker = "ZQ9MARKER"
	long := strings.Repeat("TLS_AES_128_GCM_SHA256", 4)
	for name, offers := range map[string][]enum.OfferResult{
		"accepted": prPQ(prAccept(group, "TLS 1.3", suite13+marker+"\x1b[31m"+long)),
		"named":    prPQ(prNamed(group, marker)),
		"alert":    prWith(prPQ(prAlert(group)), prAccept(settings.TLSOffer13, "TLS 1.3", long+marker)),
	} {
		for _, chars := range []int{16, 40, 512} {
			cfg := KeyExchangeConfig{MaxEvidence: 8, MaxFactChars: chars}
			c, err := NewPQKeyExchange(cfg)
			if err != nil {
				t.Fatal(err)
			}
			run := prRun(nil, offers)
			out, err := c.Examine(run)
			if err != nil {
				t.Fatal(err)
			}
			if len(out.Notes) != 1 {
				t.Fatalf("%s: %d notes", name, len(out.Notes))
			}
			n := out.Notes[0]
			if strings.Contains(n.Title, marker) || strings.Contains(n.Detail, marker) {
				t.Errorf("%s: a server's words are in the note", name)
			}
			for _, f := range n.Evidence {
				if len(f.Value) > chars || !printable(f.Value) || f.Value != strings.TrimSpace(f.Value) {
					t.Errorf("%s, %d characters: fact %q = %q", name, chars, f.Label, f.Value)
				}
			}
			lims := Limits{MaxObservations: 1000, MaxEvidence: cfg.MaxEvidence, MaxFactChars: chars}
			if _, _, err := accept(c.Declare(), lims, run, out); err != nil {
				t.Errorf("%s: the registry would refuse the output: %v", name, err)
			}
		}
	}
}

func TestTheMostTellingFactOfAPQNoteSurvivesALimitOfOne(t *testing.T) {
	for name, tc := range map[string]struct {
		offers []enum.OfferResult
		title  string
		first  Fact
	}{
		"accepted": {prPQ(prGroupAccepted()), titlePQAccepted, Fact{enum.StepTLS, "Version negotiated", "TLS 1.3"}},
		"declined": {prPQ(prAlert(group)), titlePQDeclined, Fact{enum.StepTLS, "Offer " + group, "declined with a TLS alert"}},
		"closed":   {prPQ(prShut(group)), titlePQClosed, Fact{enum.StepTLS, "Offer " + group, "declined by closing the connection"}},
	} {
		for limit := 1; limit <= 8; limit++ {
			c, err := NewPQKeyExchange(KeyExchangeConfig{MaxEvidence: limit, MaxFactChars: 512})
			if err != nil {
				t.Fatal(err)
			}
			out, err := c.Examine(prRun(nil, tc.offers))
			if err != nil {
				t.Fatal(err)
			}
			n := noteTitled(t, out, tc.title)
			if len(n.Evidence) == 0 || len(n.Evidence) > limit || n.Evidence[0] != tc.first {
				t.Errorf("%s, limit %d: %+v", name, limit, n.Evidence)
			}
		}
	}
}

func TestTheTimeAndTheAddressAreLeftOutWhenTheRunHasNone(t *testing.T) {
	run := prRun(nil, prPQ(prAlert(group)))
	run.TLS.Result.Hosts[0].CheckedAt = time.Time{}
	for i := range run.TLS.Result.Hosts[0].Ports[0].Offers {
		run.TLS.Result.Hosts[0].Ports[0].Offers[i].Addr = netip.Addr{}
	}
	n := noteTitled(t, examinePQ(t, run), titlePQDeclined)
	for _, f := range n.Evidence {
		if f.Label == "Checked at" || f.Label == "Answered from" || f.Label == "Offer tls-1.3" {
			t.Errorf("a fact the run cannot give: %+v", f)
		}
	}
	if len(n.Evidence) != 1 {
		t.Errorf("evidence %+v", n.Evidence)
	}
}

func TestExaminingARunForTheGroupIsPureAndGivesTheSameAnswerTwice(t *testing.T) {
	run := prRun(nil, prPQ(prAlert(group)))
	before := run.Clone()
	c := newPQCheck(t)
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
		t.Error("the same run gave two answers")
	}
}

func TestThePQCheckRunsThroughTheRegistryAndIsOneRecordInTheRealAuditLog(t *testing.T) {
	run := sampleRunWithGroupOffers(t)
	w := newWorld(t, authz.TierActiveSafe)
	rep, err := w.registry(t, newPQCheck(t)).Run(t.Context(), run)
	if err != nil || states(rep) != "pq-key-exchange=ran" {
		t.Fatalf("%v %s", err, states(rep))
	}
	res := rep.Results[0]
	if res.Examined != 2 || res.Unreached != 0 || res.Cut != 0 || len(res.Incomplete) != 0 || len(res.Observations) != 2 {
		t.Fatalf("%+v", res)
	}
	got := map[string]string{}
	for _, o := range res.Observations {
		if o.Check != "pq-key-exchange" || o.Tier != authz.TierActiveSafe || o.Port == 0 {
			t.Errorf("observation %+v", o)
		}
		got[o.Name] = o.Title
	}
	if want := map[string]string{"a.example.com": titlePQAccepted, "b.example.com": titlePQDeclined}; !reflect.DeepEqual(got, want) {
		t.Errorf("titles %v, want %v", got, want)
	}
	recs := w.records(t)
	want := authz.Entry{WarrantID: "w-1", RunID: "run-1", Action: "posture-check", Target: "pq-key-exchange", Tier: "active-safe",
		Outcome: authz.OutcomeAllowed, Detail: "reads tls of a run of 4 names"}
	if len(recs) != 1 || recs[0] != want {
		t.Fatalf("records %+v, want %+v", recs, want)
	}
	// A passive warrant cannot run it: the run was made by asking servers.
	w = newWorld(t, authz.TierPassive)
	rep, err = w.registry(t, newPQCheck(t)).Run(t.Context(), run)
	if err != nil || states(rep) != "pq-key-exchange=refused" {
		t.Fatalf("%v %s", err, states(rep))
	}
}

func TestThePQCheckIsSkippedWhenTheOffersStepDidNotRunAndNothingIsRecorded(t *testing.T) {
	w := newWorld(t, authz.TierActiveSafe)
	rep, err := w.registry(t, newPQCheck(t)).Run(t.Context(), sampleRun(t))
	if err != nil || states(rep) != "pq-key-exchange=skipped" || !strings.Contains(rep.Results[0].Why, "tls step") {
		t.Fatalf("%v %s %q", err, states(rep), rep.Results[0].Why)
	}
	if recs := w.records(t); len(recs) != 0 {
		t.Errorf("%d records for a check that was not run", len(recs))
	}
}

func TestThePQCheckGetsOnlyTheOffersStepItDeclared(t *testing.T) {
	ck := &fakeCheck{decl: newPQCheck(t).Declare()}
	ck.do = func(r enum.Run) (Outcome, error) { return newPQCheck(t).Examine(r) }
	if _, err := newRegistry(t, &fakeDecider{}, ck).Run(t.Context(), sampleRunWithGroupOffers(t)); err != nil {
		t.Fatal(err)
	}
	v := ck.views[0]
	if len(v.Liveness.Result.Hosts) != 0 || len(v.Web.Result.Hosts) != 0 || len(v.Services.Result.Hosts) != 0 || len(v.TLS.Result.Hosts) == 0 {
		t.Errorf("the view held liveness %d, services %d, web %d, offers %d names", len(v.Liveness.Result.Hosts), len(v.Services.Result.Hosts), len(v.Web.Result.Hosts), len(v.TLS.Result.Hosts))
	}
}

func TestBothTLSChecksRunOverOneRunAndEachSaysItsOwnThing(t *testing.T) {
	// The protocols check and this one read the same offers and never read each
	// other's notes: a server that took the group is a modern one and says nothing
	// to the first, and the group offer taken counts as a TLS 1.3 handshake there.
	run := sampleRunWithGroupOffers(t)
	w := newWorld(t, authz.TierActiveSafe)
	rep, err := w.registry(t, newProtocolCheck(t), newPQCheck(t)).Run(t.Context(), run)
	if err != nil || states(rep) != "tls-protocols=ran pq-key-exchange=ran" {
		t.Fatalf("%v %s", err, states(rep))
	}
	if n := len(w.records(t)); n != 2 {
		t.Errorf("%d records for two checks", n)
	}
	for _, o := range rep.Results[0].Observations {
		if strings.Contains(o.Title, "X25519MLKEM768") {
			t.Errorf("the protocols check made the observation %q", o.Title)
		}
	}
}

// sampleRunWithGroupOffers is sampleRun with the offers step on, holding two offers,
// TLS 1.3 and the group, on the two silent open ports of the services step:
//
//	a.example.com:443  TLS 1.3 accepted, the group accepted
//	b.example.com:80   TLS 1.3 accepted, the group declined with an alert
func sampleRunWithGroupOffers(t testing.TB) enum.Run {
	t.Helper()
	run := sampleRun(t)
	at := func(m int) time.Time { return base.Add(time.Duration(m) * time.Minute) }
	offers := func(a string, gr enum.OfferResult) []enum.OfferResult {
		return []enum.OfferResult{
			{Offer: settings.TLSOffer13, State: enum.OfferAccepted, Addr: addr(a), Version: "TLS 1.3", CipherSuite: suite13},
			gr,
		}
	}
	run.TLS = enum.Step[enum.OffersResult]{
		StepInfo: enum.StepInfo{Name: enum.StepTLS, State: enum.StepDone, StartedAt: at(6), EndedAt: at(7),
			Audit: enum.AuditCheck{Lines: []enum.AuditLine{{Action: transport.ActionOffer, Asked: 4, Recorded: 4}}}},
		Result: enum.OffersResult{
			Hosts: []enum.HostOffers{
				{Name: "a.example.com", Origin: enum.OriginWarrant, CheckedAt: at(7), Ports: []enum.PortOffers{{Port: 443, TLSSeen: true,
					Offers: offers("192.0.2.10", enum.OfferResult{Offer: group, State: enum.OfferAccepted, Addr: addr("192.0.2.10"), Version: "TLS 1.3", CipherSuite: suite13})}}},
				{Name: "b.example.com", Origin: enum.OriginDiscovered, Sources: []discovery.Source{discovery.SourceCT}, CheckedAt: at(7), Ports: []enum.PortOffers{{Port: 80,
					Offers: offers("192.0.2.11", enum.OfferResult{Offer: group, State: enum.OfferDeclinedByAlert, Addr: addr("192.0.2.11")})}}},
			},
			Offers: 4,
		},
	}
	run.Records, run.EndedAt = 25, at(7)
	if err := run.Validate(); err != nil {
		t.Fatalf("the fixture run with group offers is not valid: %v", err)
	}
	return run
}
