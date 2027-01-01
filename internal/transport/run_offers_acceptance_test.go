package transport_test

import (
	"crypto/tls"
	"errors"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/enum/runstore"
	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

// These run the four steps as one run over the real layer, engine and audit log,
// with the offers step on. Names resolve to documentation addresses, and a
// connection to one goes to a local server standing in for it.

// offersSite is the site these tests use:
//
//	www.example.com     22 speaks SSH first, 443 is a modern web server over TLS, 80 a web server
//	legacy.example.com  443 is a TLS server that still takes every protocol version and suite
//	plain.example.com   443 is a web server on a plain port: it says nothing until it is spoken to
//	                    and then answers in plain text, so it is not a TLS server
//	closed.example.com  resolves, and nothing listens
func offersSite(t *testing.T, o transport.ProbeOptions) *transport.ProbeFixture {
	t.Helper()
	dns := map[string]string{"www.example.com": "192.0.2.10", "legacy.example.com": "192.0.2.13", "plain.example.com": "192.0.2.14", "closed.example.com": "192.0.2.15"}
	f := transport.NewProbeFixture(t, []string{"www.example.com", "legacy.example.com", "plain.example.com", "closed.example.com"}, dns, o)
	f.Serve("192.0.2.10:22", "SSH-2.0-synthetic\r\n")
	f.ServeWebTLS("192.0.2.10:443", true, okPage)
	f.ServeWeb("192.0.2.10:80", okPage)
	f.ServeTLSWith("192.0.2.13:443", true, func(c *tls.Config) {
		c.MinVersion = tls.VersionTLS10
		for _, s := range tls.CipherSuites() {
			c.CipherSuites = append(c.CipherSuites, s.ID)
		}
		for _, s := range tls.InsecureCipherSuites() {
			c.CipherSuites = append(c.CipherSuites, s.ID)
		}
	})
	f.ServeReplying("192.0.2.14:443")
	return f
}

func offersPlan(t *testing.T) enum.Plan {
	t.Helper()
	return enum.NewPlan(scopeOf(t, "www.example.com", "legacy.example.com", "plain.example.com", "closed.example.com"), nil)
}

// runConfigWithOffers is runConfig with every offer the settings know on. The web
// step reads port 80 only: the legacy server on 443 is TLS and no web server, and
// a page asked of it would only wait for the request timeout.
func runConfigWithOffers(f *transport.ProbeFixture) enum.RunConfig {
	c := runConfig(f, 1)
	c.Web.Endpoints = []enum.WebEndpoint{{Port: 80}}
	c.TLS.Offers = settings.KnownTLSOffers()
	return c
}

func offersOf(t *testing.T, r enum.OffersResult, name string, port int) enum.PortOffers {
	t.Helper()
	for _, h := range r.Hosts {
		if h.Name != name {
			continue
		}
		for _, p := range h.Ports {
			if p.Port == port {
				return p
			}
		}
	}
	t.Fatalf("no offers for %s:%d in the result", name, port)
	return enum.PortOffers{}
}

func offerState(t *testing.T, p enum.PortOffers, offer string) enum.OfferResult {
	t.Helper()
	for _, o := range p.Offers {
		if o.Offer == offer {
			return o
		}
	}
	t.Fatalf("no offer %s on port %d", offer, p.Port)
	return enum.OfferResult{}
}

func TestARunPutsTheOffersOverTheRealLayerAndKeepsTheRecord(t *testing.T) {
	f := offersSite(t, transport.ProbeOptions{})
	run, err := enum.Enumerate(t.Context(), f.Prober(), f.Audit(), offersPlan(t), runConfigWithOffers(f))
	if err != nil {
		t.Fatal(err)
	}
	if run.State != enum.RunComplete || run.TLS.State != enum.StepDone || !run.Consistent() {
		t.Fatalf("run %s (%s), tls %+v, problems %v", run.State, run.Why, run.TLS.StepInfo, run.AuditProblems())
	}

	res := run.TLS.Result
	// Only the open ports whose server stayed silent are asked: SSH on 22 spoke
	// first, so the only ports are the three on 443.
	var asked []string
	for _, h := range res.Hosts {
		for _, p := range h.Ports {
			asked = append(asked, h.Name)
			if p.Port != 443 {
				t.Errorf("an offer was put to %s:%d", h.Name, p.Port)
			}
		}
	}
	if strings.Join(asked, ",") != "legacy.example.com,plain.example.com,www.example.com" || res.NoPorts != 0 {
		t.Errorf("names asked = %v, no ports %d", asked, res.NoPorts)
	}

	// A modern server takes TLS 1.2 and 1.3 and says no to the rest, with an alert.
	www := offersOf(t, res, "www.example.com", 443)
	if !www.TLSSeen {
		t.Error("the service step completed a handshake on www:443")
	}
	for offer, want := range map[string]enum.OfferState{
		settings.TLSOffer10: enum.OfferDeclinedByAlert, settings.TLSOffer11: enum.OfferDeclinedByAlert,
		settings.TLSOffer12: enum.OfferAccepted, settings.TLSOffer13: enum.OfferAccepted,
		settings.TLSOfferRC4: enum.OfferDeclinedByAlert, settings.TLSOffer3DES: enum.OfferDeclinedByAlert,
		// It has the hybrid group, as a server from the tls package does by default.
		settings.TLSOfferX25519MLKEM768: enum.OfferAccepted,
	} {
		if o := offerState(t, www, offer); o.State != want {
			t.Errorf("www %s = %+v, want %s", offer, o, want)
		}
	}
	if o := offerState(t, www, settings.TLSOffer13); o.Version != "TLS 1.3" || !strings.HasPrefix(o.CipherSuite, "TLS_") {
		t.Errorf("www tls-1.3 = %+v: what the server chose, in words", o)
	}

	// A legacy server takes every one, and the words say what it chose.
	legacy := offersOf(t, res, "legacy.example.com", 443)
	for _, o := range legacy.Offers {
		if o.State != enum.OfferAccepted || o.Version == "" || o.CipherSuite == "" || o.Why != "" || !o.Addr.IsValid() {
			t.Errorf("legacy %s = %+v", o.Offer, o)
		}
	}
	if o := offerState(t, legacy, settings.TLSOffer10); o.Version != "TLS 1.0" {
		t.Errorf("legacy tls-1.0 accepted at %q", o.Version)
	}
	if o := offerState(t, legacy, settings.TLSOfferRC4); !strings.Contains(o.CipherSuite, "RC4") {
		t.Errorf("legacy suites-rc4 chose %q", o.CipherSuite)
	}

	// A server that is not TLS gets its one question, and the rest are left alone.
	plain := offersOf(t, res, "plain.example.com", 443)
	if plain.TLSSeen || plain.Offers[0].State != enum.OfferFailed || plain.Offers[0].Why == "" {
		t.Errorf("plain:443 first offer = %+v", plain.Offers[0])
	}
	for _, o := range plain.Offers[1:] {
		if o.State != enum.OfferNotChecked || o.Why == "" {
			t.Errorf("plain %s = %+v, want not checked with a reason", o.Offer, o)
		}
	}

	// One record for each offer put (8 + 8 + 1), set beside the asks at the door.
	if l := run.TLS.Audit.Lines; len(l) != 1 || l[0] != (enum.AuditLine{Action: "tls-offer", Asked: 17, Recorded: 17}) || run.TLS.Audit.Rechecks != 0 || res.Offers != 17 {
		t.Errorf("audit = %+v, offers %d", run.TLS.Audit, res.Offers)
	}
	if got := byAction(f.Records())["tls-offer/allowed"]; got != 17 {
		t.Errorf("the log holds %d tls-offer records, want 17", got)
	}
	if n := f.Audit().RunTally("w-1", "run-1").Total(); n != run.Records || run.Unattributed != 0 {
		t.Errorf("the log tallies %d records for the run, the run says %d (%d unattributed)", n, run.Records, run.Unattributed)
	}
	if err := authz.VerifyChain(recordsOf(f)); err != nil {
		t.Error(err)
	}

	// The record is one a store keeps and gives back whole.
	b, err := enum.EncodeRun(run)
	if err != nil {
		t.Fatalf("a run over the real layer cannot be kept: %v", err)
	}
	back, err := enum.DecodeRun(b)
	if err != nil || !reflect.DeepEqual(run, back) {
		t.Fatalf("the record read back is not the run kept: %v", err)
	}
	st, err := runstore.NewMemory(runstore.Limits{MaxRuns: 4, MaxRunBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Put(run); err != nil {
		t.Fatalf("the store refused the run: %v", err)
	}
	if got, err := st.Get("w-1", "run-1"); err != nil || !reflect.DeepEqual(got, run) {
		t.Errorf("the store gave back %v: %v", got.ID, err)
	}
}

func TestEveryOfferInARunIsOneConnectionToAnAddressTheNameResolvesTo(t *testing.T) {
	f := offersSite(t, transport.ProbeOptions{})
	run, err := enum.Enumerate(t.Context(), f.Prober(), f.Audit(), offersPlan(t), runConfigWithOffers(f))
	if err != nil {
		t.Fatal(err)
	}
	// Every connection went to one of the documentation addresses the names resolve
	// to, on a port a step reads: nothing was reached by an address a result named.
	for _, d := range f.Dials() {
		if !strings.HasPrefix(d, "192.0.2.1") {
			t.Errorf("a connection to %s", d)
		}
	}
	// One name lookup for each lookup, banner, handshake, page and offer that went to
	// a name with an address: a connection looks its name up again.
	opened := 0
	for _, r := range f.Records() {
		if r.Entry.Outcome == authz.OutcomeAllowed && r.Entry.Action != "dns-resolve" {
			opened++
		}
	}
	if n := len(f.Dials()); n != opened {
		t.Errorf("%d connections for %d allowed decisions that open one", n, opened)
	}
	if got := f.Accepted("192.0.2.13:443"); got < len(settings.KnownTLSOffers()) {
		t.Errorf("the legacy server saw %d connections, fewer than its offers", got)
	}
	if !run.Consistent() {
		t.Errorf("problems: %v", run.AuditProblems())
	}
}

func TestAWarrantRevokedWhileTheOffersArePutStopsTheStepAndKeepsWhatItFound(t *testing.T) {
	f := offersSite(t, transport.ProbeOptions{})
	// The hook sees the connections that reach the legacy server: one for liveness,
	// two for the service step (a banner and a handshake), and then the offers. The
	// warrant is revoked after the second offer, so the third is refused.
	var reached atomic.Int64
	f.OnDial(func(address string) {
		if address == "192.0.2.13:443" && reached.Add(1) == 5 {
			f.Revoke()
		}
	})
	run, err := enum.Enumerate(t.Context(), f.Prober(), f.Audit(), offersPlan(t), runConfigWithOffers(f))
	if !errors.Is(err, transport.ErrRefused) || !errors.Is(err, authz.ErrNotActive) || errors.Is(err, enum.ErrAuditMismatch) {
		t.Fatalf("err = %v, want a refusal because the warrant is not active, and no mismatch", err)
	}
	if run.State != enum.RunStopped || run.Web.State != enum.StepDone || run.TLS.State != enum.StepStopped || !strings.Contains(run.Why, "not active") {
		t.Fatalf("run %s (%s), web %s, tls %s", run.State, run.Why, run.Web.State, run.TLS.State)
	}
	legacy := offersOf(t, run.TLS.Result, "legacy.example.com", 443)
	got := make([]enum.OfferState, len(legacy.Offers))
	for i, o := range legacy.Offers {
		got[i] = o.State
	}
	want := []enum.OfferState{enum.OfferAccepted, enum.OfferAccepted, enum.OfferRefused, enum.OfferNotChecked, enum.OfferNotChecked, enum.OfferNotChecked, enum.OfferNotChecked, enum.OfferNotChecked}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("legacy offers = %v, want %v", got, want)
	}
	if run.TLS.Result.Count(enum.OfferNotChecked) == 0 || !run.Consistent() {
		t.Errorf("not checked %d, problems %v", run.TLS.Result.Count(enum.OfferNotChecked), run.AuditProblems())
	}
	// The refusal that stopped the run is the last record, and it is the offer's.
	recs := f.Records()
	if last := recs[len(recs)-1].Entry; last.Outcome != authz.OutcomeRefused || last.Action != "tls-offer" || last.Target != "legacy.example.com" {
		t.Errorf("the last record is %+v, want the refused offer that stopped the run", last)
	}
	if _, err := enum.EncodeRun(run); err != nil {
		t.Errorf("a stopped run cannot be kept: %v", err)
	}
}

func TestANameThatNowPointsAtPrivateSpaceIsJudgedAgainByEveryOfferAndNothingIsDialled(t *testing.T) {
	f := offersSite(t, transport.ProbeOptions{})
	// The answer changes once the front pages are read: www is the last name the web
	// step reads, and the offers come after it, so they are the first to see it.
	var dialsBefore atomic.Int64
	f.OnDial(func(address string) {
		if address == "192.0.2.10:80" {
			f.Answer("legacy.example.com", "10.0.0.7")
			dialsBefore.Store(int64(len(f.Dials())))
		}
	})
	run, err := enum.Enumerate(t.Context(), f.Prober(), f.Audit(), offersPlan(t), runConfigWithOffers(f))
	if err != nil {
		t.Fatal(err)
	}
	if run.State != enum.RunComplete || run.TLS.State != enum.StepDone {
		t.Fatalf("run %s (%s), tls %s: a refusal about one name does not stop the run", run.State, run.Why, run.TLS.State)
	}
	legacy := offersOf(t, run.TLS.Result, "legacy.example.com", 443)
	if o := legacy.Offers[0]; o.State != enum.OfferRefused || o.Addr.IsValid() {
		t.Errorf("first offer = %+v, want refused", o)
	}
	for _, o := range legacy.Offers[1:] {
		if o.State != enum.OfferNotChecked {
			t.Errorf("%s = %+v, want not checked: the check of the name ended", o.Offer, o)
		}
	}
	for _, d := range f.Dials()[dialsBefore.Load():] {
		if strings.HasPrefix(d, "10.") || d == "192.0.2.13:443" {
			t.Errorf("a connection to %s after the answer changed", d)
		}
	}
	// The other names were still asked, and the log holds the offer decided and the
	// answer refused: two records for the one ask.
	if o := offerState(t, offersOf(t, run.TLS.Result, "www.example.com", 443), settings.TLSOffer13); o.State != enum.OfferAccepted {
		t.Errorf("www tls-1.3 = %+v", o)
	}
	if run.TLS.Audit.Rechecks != 1 || !run.Consistent() {
		t.Errorf("rechecks %d, problems %v", run.TLS.Audit.Rechecks, run.AuditProblems())
	}
}

func recordsOf(f *transport.ProbeFixture) []authz.Record { return f.Records() }
