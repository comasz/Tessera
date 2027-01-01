package transport_test

import (
	"crypto/tls"
	"slices"
	"testing"

	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/posture"
	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

// namedSite is a site of two old servers that answer a client they cannot meet by
// naming the version they speak:
//
//	ssl3.example.com  speaks SSL 3.0 only. The tls package cannot complete a handshake
//	                  at it, so all that can be known of it is what it named.
//	old.example.com   speaks TLS 1.0 only, with one suite that is no weak one.
func namedSite(t *testing.T) *transport.ProbeFixture {
	t.Helper()
	dns := map[string]string{"ssl3.example.com": "192.0.2.18", "old.example.com": "192.0.2.16"}
	f := transport.NewProbeFixture(t, []string{"ssl3.example.com", "old.example.com"}, dns, transport.ProbeOptions{})
	f.ServeTLSNegotiatingDown("192.0.2.18:443", true, 0x0300, nil)
	f.ServeTLSNegotiatingDown("192.0.2.16:443", true, tls.VersionTLS10, func(c *tls.Config) {
		c.CipherSuites = []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA}
	})
	return f
}

func TestAServerThatNamedSSL30AndOneThatNamedTLS10WithNoOfferForItAreSaidToHaveNamedThemAndSentNothing(t *testing.T) {
	f := namedSite(t)
	plan := enum.NewPlan(scopeOf(t, "ssl3.example.com", "old.example.com"), nil)
	cfg := runConfigWithOffers(f)
	// The operator leaves out the offer for TLS 1.0, so the old server is never asked
	// for the version it speaks: all there is of it is what it names.
	cfg.TLS.Offers = slices.DeleteFunc(slices.Clone(settings.KnownTLSOffers()), func(o string) bool { return o == settings.TLSOffer10 })
	run, err := enum.Enumerate(t.Context(), f.Prober(), f.Audit(), plan, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if run.State != enum.RunComplete || run.TLS.State != enum.StepDone || !run.Consistent() {
		t.Fatalf("run %s (%s), tls %+v, problems %v", run.State, run.Why, run.TLS.StepInfo, run.AuditProblems())
	}

	// What each server did to each of the seven offers that were put.
	ssl3 := offersOf(t, run.TLS.Result, "ssl3.example.com", 443)
	old := offersOf(t, run.TLS.Result, "old.example.com", 443)
	if len(ssl3.Offers) != 7 || len(old.Offers) != 7 {
		t.Fatalf("%d and %d offers, want 7 each", len(ssl3.Offers), len(old.Offers))
	}
	for _, o := range ssl3.Offers {
		if o.State != enum.OfferDeclinedByVersion || o.Named != "SSL 3.0" || o.Version != "" || o.CipherSuite != "" {
			t.Errorf("ssl3 %s: %s named %q version %q (%q)", o.Offer, o.State, o.Named, o.Version, o.Why)
		}
	}
	for _, o := range old.Offers {
		switch o.Offer {
		case settings.TLSOffer11, settings.TLSOffer12, settings.TLSOffer13, settings.TLSOfferX25519MLKEM768:
			if o.State != enum.OfferDeclinedByVersion || o.Named != "TLS 1.0" {
				t.Errorf("old %s: %s named %q (%q)", o.Offer, o.State, o.Named, o.Why)
			}
		default:
			// The families of weak suites share no suite with the server: an alert.
			if o.State != enum.OfferDeclinedByAlert {
				t.Errorf("old %s: %s (%q)", o.Offer, o.State, o.Why)
			}
		}
	}
	if got := tally(t, f.Records())["tls-offer/allowed"]; got != 14 || run.TLS.Result.Offers != 14 {
		t.Errorf("%d offers recorded and %d counted, want 14 of each", got, run.TLS.Result.Offers)
	}
	// Nothing was sent after any hello: the client ends a handshake it will not go on
	// with by one alert, and sends no application data.
	for _, addr := range []string{"192.0.2.18:443", "192.0.2.16:443"} {
		if got := f.Application(addr); got != 0 {
			t.Errorf("%s was sent %d bytes of application data", addr, got)
		}
	}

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
	// Each is said of what the server named and of nothing it was seen to accept: the
	// SSL 3.0 server has no handshake of any kind and the old server was never asked for
	// TLS 1.0, so neither "only older versions" nor an accepted version is claimed.
	if got, want := observationTitles(res, "ssl3.example.com"), []string{"The server named SSL 3.0 as the version it would use"}; !slices.Equal(got, want) {
		t.Errorf("ssl3.example.com: %q, want %q", got, want)
	}
	if got, want := observationTitles(res, "old.example.com"), []string{"The server named TLS 1.0 as the version it would use"}; !slices.Equal(got, want) {
		t.Errorf("old.example.com: %q, want %q", got, want)
	}
	for _, o := range res.Observations {
		var want []posture.Fact
		switch o.Name {
		case "ssl3.example.com":
			want = []posture.Fact{
				{Step: enum.StepTLS, Label: "Version named", Value: "SSL 3.0"},
				{Step: enum.StepTLS, Label: "Named to offers", Value: "tls-1.1, tls-1.2, tls-1.3, suites-rc4, suites-3des, suites-rsa-kex, group-x25519mlkem768"},
			}
		case "old.example.com":
			want = []posture.Fact{
				{Step: enum.StepTLS, Label: "Version named", Value: "TLS 1.0"},
				{Step: enum.StepTLS, Label: "Named to offers", Value: "tls-1.1, tls-1.2, tls-1.3, group-x25519mlkem768"},
				{Step: enum.StepTLS, Label: "Offer tls-1.0", Value: "not put"},
			}
		}
		if len(o.Evidence) < len(want) || !slices.Equal(o.Evidence[:len(want)], want) {
			t.Errorf("%s: evidence %+v, want it to start with %+v", o.Name, o.Evidence, want)
		}
	}
}
