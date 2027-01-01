package enum

import (
	"context"
	"crypto/tls"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

// What a server that takes an offer says it chose, as the real door words it: a
// version that fits the offer and a cipher suite from the family the offer is for.
var chosenFor = map[string][2]uint16{
	settings.TLSOffer10:     {tls.VersionTLS10, tls.TLS_RSA_WITH_AES_128_CBC_SHA},
	settings.TLSOffer11:     {tls.VersionTLS11, tls.TLS_RSA_WITH_AES_128_CBC_SHA},
	settings.TLSOffer12:     {tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
	settings.TLSOffer13:     {tls.VersionTLS13, tls.TLS_AES_128_GCM_SHA256},
	settings.TLSOfferRC4:    {tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA},
	settings.TLSOffer3DES:   {tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA},
	settings.TLSOfferRSAKex: {tls.VersionTLS12, tls.TLS_RSA_WITH_AES_128_GCM_SHA256},

	settings.TLSOfferX25519MLKEM768: {tls.VersionTLS13, tls.TLS_AES_128_GCM_SHA256},
}

// What a server that names a version instead says, as the real door words it: a
// version below the lowest the offer held, one of SSL 3.0 to TLS 1.2.
var namedBelow = map[string]uint16{
	settings.TLSOffer10:     0x0300,
	settings.TLSOffer11:     0x0301,
	settings.TLSOffer12:     0x0302,
	settings.TLSOffer13:     0x0303,
	settings.TLSOfferRC4:    0x0300,
	settings.TLSOffer3DES:   0x0300,
	settings.TLSOfferRSAKex: 0x0300,

	settings.TLSOfferX25519MLKEM768: 0x0303,
}

// byHost gives each name the answer written for the offer it is put, and a decline
// by an alert for the rest.
func byHost(answers map[string]map[string]transport.Answer) func(context.Context, string, int, string) (*transport.OfferResult, error) {
	return func(_ context.Context, host string, port int, offer string) (*transport.OfferResult, error) {
		a, ok := answers[host][offer]
		if !ok {
			a = transport.AnswerDeclinedByAlert
		}
		return reply(offer, port, a), nil
	}
}

// tlsOffers is the three offers the tests of the run put.
func tlsOffers() []string {
	return []string{settings.TLSOffer10, settings.TLSOffer12, settings.TLSOfferRC4}
}

// aTLSSite is a site for the offers step:
//
//	a.example.com  443 silent, and the service run completes a handshake on it
//	b.example.com  443 speaks first (a mail greeting): no offer is ever put to it
//	c.example.com  443 silent, and the handshake does not complete
//	d.example.com  resolves and nothing listens
//
// The front page of a is served on both ports, so the web step has something to
// do before the offers.
func (e *runEnv) aTLSSite() *runEnv {
	e.aSite()
	e.p.banner = func(_ context.Context, host string, port int) (*transport.Banner, error) {
		p := uint16(port) //nolint:gosec // test ports are small
		switch {
		case (host == "a.example.com" || host == "c.example.com") && port == 443:
			return &transport.Banner{Addr: docAddr, Port: p}, nil
		case host == "b.example.com" && port == 443:
			return &transport.Banner{Addr: docAddr, Port: p, Data: []byte("220 b.example.com ESMTP\r\n")}, nil
		}
		return nil, errConnRefused
	}
	e.p.handshake = func(ctx context.Context, host string, port int) (*transport.Handshake, error) {
		if host == "a.example.com" {
			return tlsServer(testCert("a.example.com", "a.example.com"), nil)(ctx, host, port)
		}
		return nil, errNotTLS
	}
	e.p.offer = byHost(map[string]map[string]transport.Answer{
		"a.example.com": {settings.TLSOffer12: transport.AnswerAccepted},
		"c.example.com": {settings.TLSOffer10: transport.AnswerDeclinedByClose},
	})
	return e
}

func tlsRunCfg() RunConfig {
	cfg := runCfg()
	cfg.TLS = offerCfg(tlsOffers()...)
	return cfg
}

func TestARunPutsTheOffersLastAndOnlyToTheSilentPortsTheServicesStepFound(t *testing.T) {
	e := newRunEnv(t).aTLSSite()
	run, err := e.enumerate(t.Context(), planOf("a.example.com", "b.example.com", "c.example.com", "d.example.com"), tlsRunCfg())
	if err != nil {
		t.Fatal(err)
	}
	if run.State != RunComplete || run.TLS.Name != StepTLS || run.TLS.State != StepDone || run.TLS.Why != "" {
		t.Fatalf("run %s, tls step %+v", run.State, run.TLS.StepInfo)
	}
	if !run.TLS.StartedAt.Equal(fixedNow) || !run.TLS.EndedAt.Equal(fixedNow) {
		t.Errorf("the step is untimed: %v to %v", run.TLS.StartedAt, run.TLS.EndedAt)
	}

	// The offers come after the front pages, a name at a time, and only to a and c:
	// b spoke first and d has nothing listening. A is asked every offer, since the
	// service run completed a handshake on it. C is asked the first one only: its
	// server closed the connection, which does not show a TLS server.
	calls := e.p.all()
	var offers []call
	lastPage, firstOffer := -1, -1
	for i, c := range calls {
		switch c.kind {
		case "page":
			lastPage = i
		case "offer":
			offers = append(offers, c)
			if firstOffer < 0 {
				firstOffer = i
			}
		}
	}
	if lastPage < 0 || firstOffer <= lastPage {
		t.Errorf("the offers began at call %d, the last page was asked at %d: the offers step comes last", firstOffer, lastPage)
	}
	want := "offer a.example.com:443 tls-1.0; offer a.example.com:443 tls-1.2; offer a.example.com:443 suites-rc4; offer c.example.com:443 tls-1.0"
	if got := sequence(offers); got != want {
		t.Errorf("offers =\n  %s\nwant\n  %s", got, want)
	}

	res := run.TLS.Result
	if res.Offers != 4 || res.NoPorts != 1 || res.Cut != 0 || len(res.Hosts) != 2 || res.Hosts[0].Name != "a.example.com" || res.Hosts[1].Name != "c.example.com" {
		t.Fatalf("result = %+v", res)
	}
	a := res.Hosts[0].Ports[0]
	if !a.TLSSeen || a.Offers[0].State != OfferDeclinedByAlert || a.Offers[1].State != OfferAccepted ||
		a.Offers[1].Version != "TLS 1.2" || a.Offers[2].State != OfferDeclinedByAlert {
		t.Errorf("a:443 = %+v", a)
	}
	c := res.Hosts[1].Ports[0]
	if c.TLSSeen || c.Offers[0].State != OfferDeclinedByClose || c.Offers[1].State != OfferNotChecked || c.Offers[2].State != OfferNotChecked {
		t.Errorf("c:443 = %+v", c)
	}

	// One record for each offer the step put, set beside the asks at the door.
	if l := lineOf(t, run.TLS.Audit, transport.ActionOffer); l != (AuditLine{Action: "tls-offer", Asked: 4, Recorded: 4}) || run.TLS.Audit.Rechecks != 0 || len(run.TLS.Audit.Lines) != 1 {
		t.Errorf("audit = %+v", run.TLS.Audit)
	}
	// Nothing was turned away before a decision, so every call has exactly one record.
	if !run.Consistent() || run.Unattributed != 0 || run.Records != len(e.sink.Records()) || run.Records != len(calls) {
		t.Errorf("records %d (log %d) for %d calls, unattributed %d, problems %s", run.Records, len(e.sink.Records()), len(calls), run.Unattributed, problemsOf(run))
	}
	if err := authz.VerifyChain(e.sink.Records()); err != nil {
		t.Error(err)
	}
}

func TestTheOffersStepIsGivenTheServicesResultAsItIsAndAsksOnlyWhatItFound(t *testing.T) {
	// Putting the offers by hand over the services result a run found gives what the
	// run keeps: the run adds the record around the step and changes nothing in it.
	e := newRunEnv(t).aTLSSite()
	run, err := e.enumerate(t.Context(), planOf("a.example.com", "b.example.com", "c.example.com"), tlsRunCfg())
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeProber{offer: e.p.offer}
	again, err := PutOffers(t.Context(), p, run.Services.Result, tlsRunCfg().TLS)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := sequence(p.all()), sequence(e.p.kinds("offer")); got != want {
		t.Errorf("by hand\n  %s\nin the run\n  %s", got, want)
	}
	if again.Offers != run.TLS.Result.Offers || len(again.Hosts) != len(run.TLS.Result.Hosts) || again.NoPorts != run.TLS.Result.NoPorts {
		t.Errorf("by hand %+v, in the run %+v", again, run.TLS.Result)
	}
}

func TestTheOffersStepIsOffWhenNoOfferIsListedAndAsksNothing(t *testing.T) {
	e := newRunEnv(t).aTLSSite()
	cfg := tlsRunCfg()
	cfg.TLS.Offers = nil
	run, err := e.enumerate(t.Context(), planOf("a.example.com"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := run.TLS.StepInfo
	if s.State != StepOff || !strings.Contains(s.Why, "tcp.tls_offers") || !s.StartedAt.IsZero() || !s.EndedAt.IsZero() || len(s.Audit.Lines) != 0 || !s.Audit.Consistent() {
		t.Errorf("tls step = %+v, want off and empty", s)
	}
	if len(e.p.kinds("offer")) != 0 || run.TLS.Result.Hosts != nil || run.TLS.Result.Offers != 0 {
		t.Errorf("an off step asked %d times and found %+v", len(e.p.kinds("offer")), run.TLS.Result)
	}
	if run.State != RunComplete || run.Services.State != StepDone || !run.Consistent() {
		t.Errorf("the other steps were affected: %s, services %s, %s", run.State, run.Services.State, problemsOf(run))
	}
}

func TestTheOffersStepCannotBeOnWhileTheServicesStepIsOff(t *testing.T) {
	for name, edit := range map[string]func(*RunConfig){
		"services off":          func(c *RunConfig) { c.Services.Ports = nil },
		"services and web off":  func(c *RunConfig) { c.Services.Ports, c.Web.Endpoints = nil, nil },
		"everything off but it": func(c *RunConfig) { c.Liveness.Ports, c.Services.Ports, c.Web.Endpoints = nil, nil, nil },
	} {
		t.Run(name, func(t *testing.T) {
			e := newRunEnv(t).aTLSSite()
			cfg := tlsRunCfg()
			edit(&cfg)
			run, err := e.enumerate(t.Context(), planOf("a.example.com"), cfg)
			if err == nil || !strings.Contains(err.Error(), "enum.service_ports") || !strings.Contains(err.Error(), "tcp.tls_offers") {
				t.Fatalf("err = %v, want a refusal that names enum.service_ports and tcp.tls_offers", err)
			}
			if len(e.p.all()) != 0 || len(e.sink.Records()) != 0 || run.ID != "" {
				t.Errorf("something was asked or kept: %d calls, %d records, run %q", len(e.p.all()), len(e.sink.Records()), run.ID)
			}
		})
	}
}

func TestABadOfferLimitIsFoundBeforeTheFirstAsk(t *testing.T) {
	for name, edit := range map[string]func(*RunConfig){
		"an offer nobody knows":  func(c *RunConfig) { c.TLS.Offers = []string{settings.TLSOffer10, "tls-0.9"} },
		"an offer twice":         func(c *RunConfig) { c.TLS.Offers = []string{settings.TLSOffer10, settings.TLSOffer10} },
		"no limit on names":      func(c *RunConfig) { c.TLS.MaxHosts = 0 },
		"no limit on concurrent": func(c *RunConfig) { c.TLS.Concurrency = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			e := newRunEnv(t).aTLSSite()
			cfg := tlsRunCfg()
			edit(&cfg)
			run, err := e.enumerate(t.Context(), planOf("a.example.com"), cfg)
			if err == nil {
				t.Fatal("a bad limit was accepted")
			}
			if len(e.p.all()) != 0 || len(e.sink.Records()) != 0 || run.ID != "" {
				t.Errorf("the run began before its limits were checked: %s", sequence(e.p.all()))
			}
		})
	}
}

func TestAnEarlierStepThatEndsTheRunLeavesTheOffersStepNotRun(t *testing.T) {
	e := newRunEnv(t).aTLSSite()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.p.enter = func(c call) {
		if c.kind == "page" {
			cancel()
		}
	}
	run, err := e.enumerate(ctx, planOf("a.example.com", "c.example.com"), tlsRunCfg())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if run.Web.State != StepStopped || run.TLS.State != StepNotRun || !strings.Contains(run.TLS.Why, "earlier step") || !run.TLS.StartedAt.IsZero() {
		t.Errorf("web %s, tls %+v", run.Web.State, run.TLS.StepInfo)
	}
	if len(e.p.kinds("offer")) != 0 || run.TLS.Result.Hosts != nil || len(run.TLS.Audit.Lines) != 0 {
		t.Errorf("a step that did not run asked or found something: %s", sequence(e.p.kinds("offer")))
	}
	if !run.Consistent() {
		t.Errorf("problems: %s", problemsOf(run))
	}
}

func TestACancelDuringTheOffersKeepsWhatItFoundAndSaysWhatItDidNotReach(t *testing.T) {
	e := newRunEnv(t).aTLSSite()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.p.enter = func(c call) {
		if c.kind == "offer" && c.offer == settings.TLSOffer12 {
			cancel()
		}
	}
	run, err := e.enumerate(ctx, planOf("a.example.com", "c.example.com"), tlsRunCfg())
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrAuditMismatch) {
		t.Fatalf("err = %v, want the context's error and no mismatch", err)
	}
	if run.State != RunCancelled || run.Web.State != StepDone || run.TLS.State != StepStopped || run.TLS.Why == "" {
		t.Fatalf("run %s, web %s, tls %+v", run.State, run.Web.State, run.TLS.StepInfo)
	}
	h := run.TLS.Result.Hosts
	if len(h) != 2 || h[0].Ports[0].Offers[0].State != OfferDeclinedByAlert {
		t.Fatalf("hosts = %+v: what was found before the cancel stays", h)
	}
	if n := run.TLS.Result.Count(OfferNotChecked); n < 3 {
		t.Errorf("%d offers not checked, want at least the rest of a's and all of c's", n)
	}
	if !run.Consistent() {
		t.Errorf("problems: %s", problemsOf(run))
	}
}

func TestAnOfferTheEndOfTheRunCutIsAskedButHasNoAnswerAndTheStoppedRecordStillKeeps(t *testing.T) {
	e := newRunEnv(t).aTLSSite()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// The context ends while the second offer to a is on its way, and the ask comes
	// back with the context's error: the offer was put, and nothing answered it.
	inner := e.p.offer
	e.p.offer = func(c context.Context, host string, port int, offer string) (*transport.OfferResult, error) {
		if offer == settings.TLSOffer12 {
			cancel()
			return nil, c.Err()
		}
		return inner(c, host, port, offer)
	}
	run, err := e.enumerate(ctx, planOf("a.example.com", "c.example.com"), tlsRunCfg())
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrAuditMismatch) {
		t.Fatalf("err = %v, want the context's error and no mismatch", err)
	}
	if run.State != RunCancelled || run.TLS.State != StepStopped {
		t.Fatalf("run %s, tls %+v", run.State, run.TLS.StepInfo)
	}
	// Two offers were asked of a and one of them has an answer: the count is of asks.
	res, answered := run.TLS.Result, 0
	for _, h := range res.Hosts {
		for _, p := range h.Ports {
			for _, o := range p.Offers {
				if o.State != OfferNotChecked {
					answered++
				}
			}
		}
	}
	if answered != 1 || res.Offers != 2 {
		t.Fatalf("%d offers have an answer and %d were asked, want 1 and 2", answered, res.Offers)
	}
	if !run.Consistent() {
		t.Errorf("problems: %s", problemsOf(run))
	}
	// A stopped step may have asked more than it has answers for, and a record of it
	// is still one that a store keeps and gives back whole.
	if err := run.Validate(); err != nil {
		t.Errorf("a run stopped with an ask in flight is refused: %v", err)
	}
	b, err := EncodeRun(run)
	if err != nil {
		t.Fatalf("a run stopped with an ask in flight cannot be kept: %v", err)
	}
	if back, err := DecodeRun(b); err != nil || !reflect.DeepEqual(back, run) {
		t.Errorf("the record read back is not the run kept: %v", err)
	}
	// And the same run that had gone to its end has no ask without an answer.
	done := run
	done.TLS.State, done.TLS.Why = StepDone, ""
	if err := done.Validate(); err == nil {
		t.Error("a step that ran to the end with an ask that has no answer was accepted")
	}
}

func TestARefusalThatAppliesToTheWholeRunStopsItInTheOffersStep(t *testing.T) {
	e := newRunEnv(t).aTLSSite()
	e.p.offer = func(_ context.Context, host string, _ int, _ string) (*transport.OfferResult, error) {
		if host == "a.example.com" {
			return nil, refusal(authz.ErrNotActive)
		}
		return nil, errNoConnection
	}
	run, err := e.enumerate(t.Context(), planOf("a.example.com", "c.example.com"), tlsRunCfg())
	if !errors.Is(err, transport.ErrRefused) || !errors.Is(err, authz.ErrNotActive) || errors.Is(err, ErrAuditMismatch) {
		t.Fatalf("err = %v, want the refusal and its reason, and no mismatch", err)
	}
	if run.State != RunStopped || !strings.Contains(run.Why, "not active") || run.Web.State != StepDone || run.TLS.State != StepStopped {
		t.Errorf("run %s (%q), web %s, tls %s", run.State, run.Why, run.Web.State, run.TLS.State)
	}
	if o := run.TLS.Result.Hosts[0].Ports[0].Offers[0]; o.State != OfferRefused {
		t.Errorf("first offer = %+v", o)
	}
	// The refused ask is decided and has its record.
	if l := lineOf(t, run.TLS.Audit, transport.ActionOffer); l.Asked != l.Recorded || l.Asked < 1 {
		t.Errorf("offer line = %+v", l)
	}
	if !run.Consistent() {
		t.Errorf("a refusal left the log and the run disagreeing: %s", problemsOf(run))
	}
}

func TestAnOfferAnswerTheWarrantDoesNotPermitIsTwoRecordsAndOneRecheck(t *testing.T) {
	e := newRunEnv(t).aTLSSite()
	e.p.offer = func(_ context.Context, host string, port int, offer string) (*transport.OfferResult, error) {
		if host == "a.example.com" {
			return nil, refusal(authz.ErrAddressNotPermitted)
		}
		return reply(offer, port, transport.AnswerDeclinedByAlert), nil
	}
	run, err := e.enumerate(t.Context(), planOf("a.example.com", "c.example.com"), tlsRunCfg())
	if err != nil || run.State != RunComplete || run.TLS.State != StepDone {
		t.Fatalf("err %v, run %s, tls %s", err, run.State, run.TLS.State)
	}
	// The refusal is about the name, so a's other offers are not put (one ask) and
	// c's are (a decline by an alert shows a TLS server, so all three).
	if got := sequence(e.p.kinds("offer")); !strings.HasPrefix(got, "offer a.example.com:443 tls-1.0; offer c.example.com:443 tls-1.0") || strings.Count(got, "a.example.com") != 1 {
		t.Errorf("offers = %s", got)
	}
	if l := lineOf(t, run.TLS.Audit, transport.ActionOffer); l.Asked != 4 || l.Recorded != 4 || run.TLS.Audit.Rechecks != 1 {
		t.Errorf("audit = %+v", run.TLS.Audit)
	}
	if n := len(e.sink.Records()); run.Records != n || !run.Consistent() {
		t.Errorf("records %d (log %d), problems %s", run.Records, n, problemsOf(run))
	}
}

func TestAnOfferThatWentOutWithoutARecordIsAMismatchNamedForTheStep(t *testing.T) {
	e := newRunEnv(t).aTLSSite()
	e.p.records = func(ctx context.Context, c call, err error) []authz.Entry {
		if c.kind == "offer" && c.host == "a.example.com" {
			return nil
		}
		return e.p.contract(ctx, c, err)
	}
	run, err := e.enumerate(t.Context(), planOf("a.example.com"), tlsRunCfg())
	if !errors.Is(err, ErrAuditMismatch) {
		t.Fatalf("err = %v, want a mismatch", err)
	}
	if run.State != RunComplete || run.Consistent() || run.TLS.Audit.Consistent() {
		t.Fatalf("run %s, problems %q", run.State, problemsOf(run))
	}
	if p := problemsOf(run); !strings.Contains(p, "tls: the log gained 0 tls-offer records for 3 asks") {
		t.Errorf("problems = %s, want the offers step named and its action", p)
	}
	for _, s := range []StepInfo{run.Liveness.StepInfo, run.Services.StepInfo, run.Web.StepInfo} {
		if !s.Audit.Consistent() {
			t.Errorf("step %s disagrees too: %v", s.Name, s.Audit.Problems)
		}
	}
}

func TestARecordTheOffersStepNeverAskedForIsAMismatch(t *testing.T) {
	// A banner record under the run while only offers are being put: the offers step
	// does not ask for banners, so it is a record that something else wrote.
	e := newRunEnv(t).aTLSSite()
	e.p.records = func(ctx context.Context, c call, err error) []authz.Entry {
		out := e.p.contract(ctx, c, err)
		if c.kind == "offer" && c.host == "a.example.com" && c.offer == settings.TLSOffer10 {
			out = append(out, e.p.entry(c, transport.ActionBanner, authz.OutcomeAllowed, ""))
		}
		return out
	}
	run, err := e.enumerate(t.Context(), planOf("a.example.com"), tlsRunCfg())
	if !errors.Is(err, ErrAuditMismatch) {
		t.Fatalf("err = %v", err)
	}
	if p := problemsOf(run); !strings.Contains(p, `tls: the log gained records with the action "tcp-banner", which this step never asks for`) {
		t.Errorf("problems = %s", p)
	}
}

func TestOffersTheServicesStepFoundNoSilentPortForAreNotAskedAndTheStepIsStillDone(t *testing.T) {
	e := newRunEnv(t).aTLSSite()
	run, err := e.enumerate(t.Context(), planOf("b.example.com", "d.example.com"), tlsRunCfg())
	if err != nil {
		t.Fatal(err)
	}
	if run.TLS.State != StepDone || len(run.TLS.Result.Hosts) != 0 || run.TLS.Result.NoPorts != 1 || run.TLS.Result.Offers != 0 {
		t.Errorf("tls = %+v", run.TLS)
	}
	if l := lineOf(t, run.TLS.Audit, transport.ActionOffer); l.Asked != 0 || l.Recorded != 0 || !run.Consistent() {
		t.Errorf("audit = %+v, problems %s", run.TLS.Audit, problemsOf(run))
	}
}

func TestTheProblemsOfARunNameTheOffersStepToo(t *testing.T) {
	r := Run{TLS: Step[OffersResult]{StepInfo: StepInfo{Name: StepTLS, Audit: AuditCheck{Problems: []string{"one"}}}}}
	if got := strings.Join(r.AuditProblems(), "|"); got != "tls: one" || r.Consistent() {
		t.Errorf("problems = %q, consistent %v", got, r.Consistent())
	}
}

func TestARunCopyHasItsOffersStepCopiedToo(t *testing.T) {
	e := newRunEnv(t).aTLSSite()
	run, err := e.enumerate(t.Context(), planOf("a.example.com", "c.example.com"), tlsRunCfg())
	if err != nil {
		t.Fatal(err)
	}
	c := run.Clone()
	c.TLS.Result.Hosts[0].Ports[0].Offers[0].Why = "changed"
	c.TLS.Audit.Lines[0].Asked = 99
	if run.TLS.Result.Hosts[0].Ports[0].Offers[0].Why == "changed" || run.TLS.Audit.Lines[0].Asked == 99 {
		t.Error("changing a copy changed the run it came from")
	}
}
