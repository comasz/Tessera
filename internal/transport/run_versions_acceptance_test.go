package transport_test

import (
	"crypto/tls"
	"reflect"
	"slices"
	"testing"

	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/posture"
	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

// versionsSite is a site of two old servers that answer a client they cannot meet by
// naming the version they speak, as a server written to RFC 5246 appendix E does and
// the tls package's own server does not:
//
//	old.example.com      speaks TLS 1.0 only, and has one suite, which is no weak one
//	current.example.com  speaks TLS 1.2 only, and has one suite, which is no weak one
func versionsSite(t *testing.T) *transport.ProbeFixture {
	t.Helper()
	dns := map[string]string{"old.example.com": "192.0.2.16", "current.example.com": "192.0.2.17"}
	f := transport.NewProbeFixture(t, []string{"old.example.com", "current.example.com"}, dns, transport.ProbeOptions{})
	f.ServeTLSNegotiatingDown("192.0.2.16:443", true, tls.VersionTLS10, func(c *tls.Config) {
		c.CipherSuites = []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA}
	})
	f.ServeTLSNegotiatingDown("192.0.2.17:443", true, tls.VersionTLS12, func(c *tls.Config) {
		c.CipherSuites = []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}
	})
	return f
}

func TestAServerThatAnswersByNamingItsVersionIsSeenToDeclineAndTheCheckSaysSo(t *testing.T) {
	f := versionsSite(t)
	plan := enum.NewPlan(scopeOf(t, "old.example.com", "current.example.com"), nil)
	run, err := enum.Enumerate(t.Context(), f.Prober(), f.Audit(), plan, runConfigWithOffers(f))
	if err != nil {
		t.Fatal(err)
	}
	if run.State != enum.RunComplete || run.TLS.State != enum.StepDone || !run.Consistent() {
		t.Fatalf("run %s (%s), tls %+v, problems %v", run.State, run.Why, run.TLS.StepInfo, run.AuditProblems())
	}

	// What each server did to each offer, in the order of the settings.
	type answer struct {
		state enum.OfferState
		said  string // the version accepted, or the version named
	}
	want := map[string][]answer{
		"old.example.com": {
			{enum.OfferAccepted, "TLS 1.0"}, {enum.OfferDeclinedByVersion, "TLS 1.0"}, {enum.OfferDeclinedByVersion, "TLS 1.0"}, {enum.OfferDeclinedByVersion, "TLS 1.0"},
			{enum.OfferDeclinedByAlert, ""}, {enum.OfferDeclinedByAlert, ""}, {enum.OfferDeclinedByAlert, ""},
			{enum.OfferDeclinedByVersion, "TLS 1.0"},
		},
		"current.example.com": {
			{enum.OfferDeclinedByAlert, ""}, {enum.OfferDeclinedByAlert, ""}, {enum.OfferAccepted, "TLS 1.2"}, {enum.OfferDeclinedByVersion, "TLS 1.2"},
			{enum.OfferDeclinedByAlert, ""}, {enum.OfferDeclinedByAlert, ""}, {enum.OfferDeclinedByAlert, ""},
			{enum.OfferDeclinedByVersion, "TLS 1.2"},
		},
	}
	for name, answers := range want {
		pr := offersOf(t, run.TLS.Result, name, 443)
		if len(pr.Offers) != len(answers) {
			t.Fatalf("%s: %d offers", name, len(pr.Offers))
		}
		for i, a := range answers {
			o := pr.Offers[i]
			said := o.Version + o.Named
			if o.State != a.state || said != a.said {
				t.Errorf("%s %s: %s %q (%q), want %s %q", name, o.Offer, o.State, said, o.Why, a.state, a.said)
			}
			if o.Offer != settings.KnownTLSOffers()[i] {
				t.Errorf("%s: offer %d is %s", name, i, o.Offer)
			}
		}
	}
	// The usual handshake of the service run was the one that could not complete on the
	// old server: it offers TLS 1.2 at the lowest, and was answered with TLS 1.0.
	if offersOf(t, run.TLS.Result, "old.example.com", 443).TLSSeen || !offersOf(t, run.TLS.Result, "current.example.com", 443).TLSSeen {
		t.Error("the usual handshake completed on the old server, or did not on the current one")
	}
	if got := tally(t, f.Records())["tls-offer/allowed"]; got != 16 || run.TLS.Result.Offers != 16 {
		t.Errorf("%d offers recorded and %d counted, want 16 of each", got, run.TLS.Result.Offers)
	}
	// Nothing was sent after any handshake: an offer asks and sends nothing more.
	for _, addr := range []string{"192.0.2.16:443", "192.0.2.17:443"} {
		if got := f.Application(addr); got != 0 {
			t.Errorf("%s was sent %d bytes of application data", addr, got)
		}
	}

	// The run is kept as written and read back as it was.
	b, err := enum.EncodeRun(run)
	if err != nil {
		t.Fatalf("a run that Enumerate made cannot be kept: %v", err)
	}
	back, err := enum.DecodeRun(b)
	if err != nil || !reflect.DeepEqual(run, back) {
		t.Fatalf("the run read back is not the run kept (%v)", err)
	}

	// What the check says of it.
	check, err := posture.NewTLSProtocols(posture.ProtocolConfigFrom(settings.Default().Posture))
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
	if res.State != posture.CheckRan || len(res.Incomplete) != 0 || res.Examined != 2 || res.Unreached != 0 {
		t.Fatalf("%s: %s (examined %d, unreached %d)", res.State, res.Why, res.Examined, res.Unreached)
	}
	// The old server took TLS 1.0 and named it to every offer above, so it is said to
	// have taken only older versions: this is what could not be said when such an
	// answer was only an offer that failed.
	wantOld := []string{
		"No TLS 1.2 or 1.3 handshake was accepted, only older versions",
		"The server accepted a TLS 1.0 handshake",
		"The usual TLS handshake did not complete, but another offer was accepted",
	}
	if got := observationTitles(res, "old.example.com"); !slices.Equal(got, wantOld) {
		t.Errorf("old.example.com: %q, want %q", got, wantOld)
	}
	// The current server took TLS 1.2 and named it when it was offered TLS 1.3.
	if got, want := observationTitles(res, "current.example.com"), []string{"TLS 1.3 was not seen to be accepted"}; !slices.Equal(got, want) {
		t.Errorf("current.example.com: %q, want %q", got, want)
	}
	for _, o := range res.Observations {
		if o.Name == "old.example.com" && o.Title == "No TLS 1.2 or 1.3 handshake was accepted, only older versions" {
			if !slices.ContainsFunc(o.Evidence, func(e posture.Fact) bool {
				return e.Label == "Offer tls-1.3" && e.Value == "declined by naming an older version (TLS 1.0)"
			}) {
				t.Errorf("the evidence does not say what the server named: %+v", o.Evidence)
			}
		}
	}
}
