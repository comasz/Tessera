package transport_test

import (
	"crypto/tls"
	"errors"
	"strings"
	"testing"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

// These put the offers to servers over the real layer, engine and audit log.
// Names resolve to documentation addresses, and a connection to one of them goes
// to a local server standing in for it.

func everyOffer() []string { return settings.KnownTLSOffers() }

// takesEverything is a server that still completes a handshake for any offer.
func takesEverything(c *tls.Config) {
	c.MinVersion = tls.VersionTLS10
	for _, s := range tls.CipherSuites() {
		c.CipherSuites = append(c.CipherSuites, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		c.CipherSuites = append(c.CipherSuites, s.ID)
	}
}

func TestEveryOfferIsOneLookupOneConnectionAndOneRecord(t *testing.T) {
	f := transport.NewProbeFixture(t, []string{"app.example.com"}, map[string]string{"app.example.com": "192.0.2.10"}, transport.ProbeOptions{})
	f.ServeTLSWith("192.0.2.10:443", false, takesEverything)
	p := f.Prober()

	for _, name := range everyOffer() {
		res, err := p.Offer(t.Context(), "app.example.com", 443, name)
		// The answer says where the connection was made, which here is the local
		// server standing behind the address, so only the offer is compared.
		if err != nil || !res.Accepted() || res.Offer != name || !res.Addr.IsValid() || res.Port == 0 {
			t.Fatalf("%s: %+v %v", name, res, err)
		}
	}
	for _, d := range f.Dials() {
		if d != "192.0.2.10:443" {
			t.Fatalf("a connection was tried to %s, want only the address the name resolves to", d)
		}
	}
	n := len(everyOffer())
	if got := f.Accepted("192.0.2.10:443"); got != n {
		t.Fatalf("the server saw %d connections for %d offers", got, n)
	}
	if got := len(f.Dials()); got != n {
		t.Fatalf("%d dials for %d offers", got, n)
	}
	if got := len(f.Lookups()); got != n {
		t.Fatalf("%d lookups for %d offers: a connection looks its name up again", got, n)
	}
	if got := f.Application("192.0.2.10:443"); got != 0 {
		t.Fatalf("%d bytes of application data were sent", got)
	}
	recs := f.Records()
	if len(recs) != n {
		t.Fatalf("%d records for %d offers: %+v", len(recs), n, recs)
	}
	for i, r := range recs {
		e := r.Entry
		if e.Action != transport.ActionOffer || e.Outcome != authz.OutcomeAllowed || e.Target != "app.example.com" ||
			e.Tier != "active-safe" || !strings.HasPrefix(e.Detail, "TLS offer "+everyOffer()[i]+" on port 443: ") {
			t.Fatalf("record %d: %+v", i, e)
		}
	}
}

func TestADeclinedOfferStillCostsOneRecordAndOneConnection(t *testing.T) {
	f := transport.NewProbeFixture(t, []string{"app.example.com"}, map[string]string{"app.example.com": "192.0.2.10"}, transport.ProbeOptions{})
	f.ServeTLS("192.0.2.10:443", false) // modern: the legacy offers are declined
	p := f.Prober()
	var declined int
	for _, name := range everyOffer() {
		res, err := p.Offer(t.Context(), "app.example.com", 443, name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !res.Accepted() {
			declined++
			if res.Answer != transport.AnswerDeclinedByAlert {
				t.Fatalf("%s declined as %v", name, res.Answer)
			}
		}
	}
	if declined != 5 {
		t.Fatalf("%d offers declined by a modern server, want 5 (1.0, 1.1 and the three weak families)", declined)
	}
	if got, want := f.Accepted("192.0.2.10:443"), len(everyOffer()); got != want {
		t.Fatalf("%d connections for %d offers", got, want)
	}
	if got := len(f.Records()); got != len(everyOffer()) {
		t.Fatalf("%d records", got)
	}
}

func TestAnOfferToANameThatNowPointsAtAPrivateAddressIsRefusedAndNothingIsDialled(t *testing.T) {
	f := transport.NewProbeFixture(t, []string{"app.example.com"}, map[string]string{"app.example.com": "192.0.2.10"}, transport.ProbeOptions{})
	f.ServeTLSWith("192.0.2.10:443", false, takesEverything)
	p := f.Prober()
	if res, err := p.Offer(t.Context(), "app.example.com", 443, settings.TLSOffer12); err != nil || !res.Accepted() {
		t.Fatalf("%+v %v", res, err)
	}
	dials := len(f.Dials())

	for _, bad := range []string{"10.0.0.7", "169.254.169.254", "127.0.0.1", "64:ff9b::a00:7", "192.0.2.10 10.0.0.7"} {
		f.Answer("app.example.com", bad)
		res, err := p.Offer(t.Context(), "app.example.com", 443, settings.TLSOffer10)
		if res != nil || !errors.Is(err, transport.ErrRefused) || !errors.Is(err, authz.ErrAddressNotPermitted) {
			t.Fatalf("%s: %+v %v", bad, res, err)
		}
	}
	if got := len(f.Dials()); got != dials {
		t.Fatalf("a refused answer was dialled: %d dials, want %d", got, dials)
	}
	// The refusals are the offer decided and allowed, then the answer refused.
	recs := f.Records()
	if len(recs) != 1+5*2 {
		t.Fatalf("%d records, want the first offer and a decision and a recheck for each of 5 refusals", len(recs))
	}
	for i := 1; i < len(recs); i += 2 {
		if recs[i].Entry.Action != transport.ActionOffer || recs[i].Entry.Outcome != authz.OutcomeAllowed ||
			recs[i+1].Entry.Action != authz.ActionDNSRecheck || recs[i+1].Entry.Outcome != authz.OutcomeRefused {
			t.Fatalf("records %d and %d: %+v %+v", i, i+1, recs[i].Entry, recs[i+1].Entry)
		}
	}
}

func TestAnOfferAfterTheWarrantIsRevokedIsRefusedAndTheServerIsLeftAlone(t *testing.T) {
	f := transport.NewProbeFixture(t, []string{"app.example.com"}, map[string]string{"app.example.com": "192.0.2.10"}, transport.ProbeOptions{})
	f.ServeTLSWith("192.0.2.10:443", false, takesEverything)
	p := f.Prober()
	if _, err := p.Offer(t.Context(), "app.example.com", 443, settings.TLSOffer10); err != nil {
		t.Fatal(err)
	}
	f.Revoke()
	for _, name := range everyOffer() {
		if _, err := p.Offer(t.Context(), "app.example.com", 443, name); !errors.Is(err, transport.ErrRefused) || !errors.Is(err, authz.ErrNotActive) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
	if got := f.Accepted("192.0.2.10:443"); got != 1 {
		t.Fatalf("the server saw %d connections, want only the first", got)
	}
}

func TestAnOfferToAHostOutsideTheWarrantNeverReachesTheResolverOrTheServer(t *testing.T) {
	f := transport.NewProbeFixture(t, []string{"app.example.com"}, map[string]string{"other.example.net": "192.0.2.20"}, transport.ProbeOptions{})
	f.ServeTLSWith("192.0.2.20:443", false, takesEverything)
	for _, name := range everyOffer() {
		_, err := f.Prober().Offer(t.Context(), "other.example.net", 443, name)
		if !errors.Is(err, transport.ErrRefused) || !errors.Is(err, authz.ErrOutOfScope) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
	if len(f.Lookups()) != 0 || len(f.Dials()) != 0 || f.Accepted("192.0.2.20:443") != 0 {
		t.Fatalf("lookups %v dials %v", f.Lookups(), f.Dials())
	}
	if recs := f.Records(); len(recs) != len(everyOffer()) {
		t.Fatalf("%d records, want one refusal for each offer", len(recs))
	}
}

func TestAnOfferToAPortThatIsNotListedIsInvalidAndLeavesNoRecord(t *testing.T) {
	f := transport.NewProbeFixture(t, []string{"app.example.com"}, map[string]string{"app.example.com": "192.0.2.10"}, transport.ProbeOptions{})
	f.ServeTLSWith("192.0.2.10:4443", false, takesEverything)
	for _, port := range []int{4443, 0, -1, 65536, 1 << 20} {
		if _, err := f.Prober().Offer(t.Context(), "app.example.com", port, settings.TLSOffer12); !errors.Is(err, transport.ErrInvalidRequest) {
			t.Fatalf("port %d: err = %v", port, err)
		}
	}
	if len(f.Dials()) != 0 || len(f.Records()) != 0 || len(f.Lookups()) != 0 {
		t.Fatal("a port the settings do not list was asked about")
	}
}
