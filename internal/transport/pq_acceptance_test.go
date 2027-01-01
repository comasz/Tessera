package transport_test

import (
	"crypto/tls"
	"errors"
	"slices"
	"testing"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/posture"
	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

// pqSite is four TLS servers that answer the offer for the hybrid key exchange group
// in the four ways a server can:
//
//	modern    takes TLS 1.2 and 1.3 with the tls package's default groups, the hybrid included
//	classic   takes TLS 1.3, with X25519 as its only group
//	old       takes TLS 1.2 at most
//	boxed     takes TLS 1.3 like modern, but a device in front of it drops the connection of a
//	          hello that lists the hybrid group alone
func pqSite(t *testing.T) *transport.ProbeFixture {
	t.Helper()
	dns := map[string]string{"modern.example.com": "192.0.2.30", "classic.example.com": "192.0.2.31", "old.example.com": "192.0.2.32", "boxed.example.com": "192.0.2.33"}
	f := transport.NewProbeFixture(t, []string{"modern.example.com", "classic.example.com", "old.example.com", "boxed.example.com"}, dns, transport.ProbeOptions{})
	f.ServeTLSWith("192.0.2.30:443", true, nil)
	f.ServeTLSWith("192.0.2.31:443", true, func(c *tls.Config) {
		c.MinVersion = tls.VersionTLS13
		c.CurvePreferences = []tls.CurveID{tls.X25519}
	})
	f.ServeTLSWith("192.0.2.32:443", true, func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 })
	f.ServeTLSWith("192.0.2.33:443", true, func(c *tls.Config) {
		c.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			if len(h.SupportedCurves) == 1 && h.SupportedCurves[0] == tls.X25519MLKEM768 {
				_ = h.Conn.Close()
				return nil, errors.New("this device drops a hello with a hybrid key share")
			}
			return nil, nil
		}
	})
	return f
}

func TestTheGroupOfferAndTheCheckOverTheRealLayerTellFourServersApartAndSendNothingAfterTheHello(t *testing.T) {
	f := pqSite(t)
	plan := enum.NewPlan(scopeOf(t, "modern.example.com", "classic.example.com", "old.example.com", "boxed.example.com"), nil)
	run, err := enum.Enumerate(t.Context(), f.Prober(), f.Audit(), plan, runConfigWithOffers(f))
	if err != nil {
		t.Fatal(err)
	}
	if run.State != enum.RunComplete || run.TLS.State != enum.StepDone || !run.Consistent() {
		t.Fatalf("run %s (%s), tls %+v, problems %v", run.State, run.Why, run.TLS.StepInfo, run.AuditProblems())
	}

	// What each server did with the offer for the group, and with the one for TLS 1.3.
	for name, want := range map[string]struct{ group, tls13 enum.OfferState }{
		"modern.example.com":  {enum.OfferAccepted, enum.OfferAccepted},
		"classic.example.com": {enum.OfferDeclinedByAlert, enum.OfferAccepted},
		"old.example.com":     {enum.OfferDeclinedByAlert, enum.OfferDeclinedByAlert},
		"boxed.example.com":   {enum.OfferDeclinedByClose, enum.OfferAccepted},
	} {
		pr := offersOf(t, run.TLS.Result, name, 443)
		if len(pr.Offers) != len(settings.KnownTLSOffers()) || !pr.TLSSeen {
			t.Fatalf("%s: %d offers, TLS seen %v", name, len(pr.Offers), pr.TLSSeen)
		}
		g, v := offerState(t, pr, settings.TLSOfferX25519MLKEM768), offerState(t, pr, settings.TLSOffer13)
		if g.State != want.group || v.State != want.tls13 {
			t.Errorf("%s: the group was %s (%q) and TLS 1.3 was %s (%q), want %s and %s", name, g.State, g.Why, v.State, v.Why, want.group, want.tls13)
		}
		if g.State == enum.OfferAccepted && (g.Version != "TLS 1.3" || g.CipherSuite == "" || !g.Addr.IsValid()) {
			t.Errorf("%s: the group accepted as %+v", name, g)
		}
	}

	// One record for each offer (four names, every offer), and nothing sent after a
	// hello: the group offer is a handshake like the rest.
	want := 4 * len(settings.KnownTLSOffers())
	if got := tally(t, f.Records())["tls-offer/allowed"]; got != want || run.TLS.Result.Offers != want {
		t.Errorf("%d offers recorded and %d counted, want %d of each", got, run.TLS.Result.Offers, want)
	}
	for _, addr := range []string{"192.0.2.30:443", "192.0.2.31:443", "192.0.2.32:443", "192.0.2.33:443"} {
		if got := f.Application(addr); got != 0 {
			t.Errorf("%s was sent %d bytes of application data", addr, got)
		}
	}

	check, err := posture.NewPQKeyExchange(posture.KeyExchangeConfigFrom(settings.Default().Posture))
	if err != nil {
		t.Fatal(err)
	}
	reg, err := posture.NewRegistry(posture.Config{Decider: allowAll{}, Limits: posture.LimitsFrom(settings.Default().Posture)}, check)
	if err != nil {
		t.Fatal(err)
	}
	dialsBefore, recordsBefore, lookupsBefore := len(f.Dials()), len(f.Records()), len(f.Lookups())
	rep, err := reg.Run(t.Context(), run)
	if err != nil {
		t.Fatal(err)
	}
	res := rep.Results[0]
	if res.State != posture.CheckRan || len(res.Incomplete) != 0 || res.Examined != 4 || res.Unreached != 0 {
		t.Fatalf("%s: %s (examined %d, unreached %d)", res.State, res.Why, res.Examined, res.Unreached)
	}
	// A check reads a record: nothing was dialled, looked up or written to the log.
	if len(f.Dials()) != dialsBefore || len(f.Records()) != recordsBefore || len(f.Lookups()) != lookupsBefore {
		t.Errorf("reading the run sent something")
	}

	for name, title := range map[string]string{
		"modern.example.com":  "The server accepted the post-quantum hybrid key exchange X25519MLKEM768",
		"classic.example.com": "The server did not accept the post-quantum hybrid key exchange X25519MLKEM768",
		"old.example.com":     "The server did not accept the post-quantum hybrid key exchange X25519MLKEM768",
		"boxed.example.com":   "The server closed the connection when offered the post-quantum hybrid key exchange X25519MLKEM768",
	} {
		if got := observationTitles(res, name); !slices.Equal(got, []string{title}) {
			t.Errorf("%s: %q, want %q", name, got, title)
		}
	}
	// The classic server took TLS 1.3 and the old one did not: the evidence says which,
	// and the detail sets the group against the version only where the same server
	// answered both.
	facts := map[string][]posture.Fact{}
	for _, o := range res.Observations {
		facts[o.Name] = o.Evidence
	}
	has := func(name, label, value string) bool {
		return slices.ContainsFunc(facts[name], func(f posture.Fact) bool { return f.Label == label && f.Value == value })
	}
	if !has("classic.example.com", "Offer tls-1.3", "accepted") || !has("old.example.com", "Offer tls-1.3", "declined with a TLS alert") {
		t.Errorf("the evidence does not say what TLS 1.3 did: %+v / %+v", facts["classic.example.com"], facts["old.example.com"])
	}
	// The address in the evidence is the one the run kept for the offer (the stand-ins
	// are reached over loopback, so it is not the documentation address of the name).
	for _, name := range []string{"modern.example.com", "classic.example.com", "old.example.com", "boxed.example.com"} {
		from := offerState(t, offersOf(t, run.TLS.Result, name, 443), settings.TLSOfferX25519MLKEM768).Addr.String()
		if !has(name, "Answered from", from) {
			t.Errorf("%s: the evidence does not say where the answer came from (%s): %+v", name, from, facts[name])
		}
	}

	// The run is kept as written and read back as it was, with the check reading the
	// copy as it read the original.
	b, err := enum.EncodeRun(run)
	if err != nil {
		t.Fatalf("a run that Enumerate made cannot be kept: %v", err)
	}
	back, err := enum.DecodeRun(b)
	if err != nil {
		t.Fatalf("a run that was kept cannot be read: %v", err)
	}
	rep2, err := reg.Run(t.Context(), back)
	if err != nil || len(rep2.Results[0].Observations) != len(res.Observations) {
		t.Fatalf("the kept run gives %d observations (%v), want %d", len(rep2.Results[0].Observations), err, len(res.Observations))
	}
}

func TestAnOperatorWhoLeavesTheGroupOfferOutGetsAnEmptyCheckAndNothingIsSaidOfTheGroup(t *testing.T) {
	f := pqSite(t)
	plan := enum.NewPlan(scopeOf(t, "modern.example.com", "old.example.com"), nil)
	cfg := runConfigWithOffers(f)
	cfg.TLS.Offers = slices.DeleteFunc(slices.Clone(settings.KnownTLSOffers()), func(o string) bool { return o == settings.TLSOfferX25519MLKEM768 })
	run, err := enum.Enumerate(t.Context(), f.Prober(), f.Audit(), plan, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if run.TLS.State != enum.StepDone {
		t.Fatalf("tls %+v", run.TLS.StepInfo)
	}
	// Seven offers on each of two servers, and no hello that lists the hybrid alone.
	if got := tally(t, f.Records())["tls-offer/allowed"]; got != 14 || run.TLS.Result.Offers != 14 {
		t.Errorf("%d offers recorded and %d counted, want 14 of each", got, run.TLS.Result.Offers)
	}
	check, err := posture.NewPQKeyExchange(posture.KeyExchangeConfigFrom(settings.Default().Posture))
	if err != nil {
		t.Fatal(err)
	}
	reg, err := posture.NewRegistry(posture.Config{Decider: allowAll{}, Limits: posture.LimitsFrom(settings.Default().Posture)}, check)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := reg.Run(t.Context(), run)
	if err != nil {
		t.Fatal(err)
	}
	res := rep.Results[0]
	if res.State != posture.CheckRan || len(res.Observations) != 0 || res.Examined != 0 || res.Unreached != 2 {
		t.Errorf("%s: %d observations, examined %d, unreached %d: a port the group was never offered on is not clean, it is not reached", res.State, len(res.Observations), res.Examined, res.Unreached)
	}
}

// The tier of the check is what the warrant must allow: a run made by asking servers
// is read by a check that declares active-safe, never a lower one.
func TestTheGroupCheckDeclaresTheTierOfTheAsksBehindIt(t *testing.T) {
	check, err := posture.NewPQKeyExchange(posture.KeyExchangeConfigFrom(settings.Default().Posture))
	if err != nil {
		t.Fatal(err)
	}
	if d := check.Declare(); d.Tier != authz.TierActiveSafe {
		t.Errorf("the check declares %s", d.Tier)
	}
}
