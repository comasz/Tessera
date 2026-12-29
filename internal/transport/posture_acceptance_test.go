package transport_test

import (
	"slices"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/posture"
	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

// allowAll is a stand-in for the engine's decision about a check. What it decides
// is covered with the real engine and audit log in the posture package; here the
// point is what a check reads out of a run made over the real layer.
type allowAll struct{}

func (allowAll) DecideCheck(authz.CheckRequest, time.Time) error { return nil }

func observationTitles(res posture.CheckResult, name string) []string {
	var titles []string
	for _, o := range res.Observations {
		if o.Name == name {
			titles = append(titles, o.Title)
		}
	}
	slices.Sort(titles)
	return titles
}

func TestTheProtocolCheckReadsARunMadeOverTheRealLayerAndSendsNothing(t *testing.T) {
	f := offersSite(t, transport.ProbeOptions{})
	run, err := enum.Enumerate(t.Context(), f.Prober(), f.Audit(), offersPlan(t), runConfigWithOffers(f))
	if err != nil {
		t.Fatal(err)
	}
	if run.State != enum.RunComplete || run.TLS.State != enum.StepDone {
		t.Fatalf("run %s (%s), tls %+v", run.State, run.Why, run.TLS.StepInfo)
	}

	check, err := posture.NewTLSProtocols(posture.ProtocolConfigFrom(settings.Default().Posture))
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
	if res.State != posture.CheckRan || len(res.Incomplete) != 0 {
		t.Fatalf("%s: %s", res.State, res.Why)
	}

	// A check reads a record: nothing was dialled, looked up or written to the log.
	if len(f.Dials()) != dialsBefore || len(f.Records()) != recordsBefore || len(f.Lookups()) != lookupsBefore {
		t.Errorf("reading the run sent something: dials %d to %d, records %d to %d, lookups %d to %d",
			dialsBefore, len(f.Dials()), recordsBefore, len(f.Records()), lookupsBefore, len(f.Lookups()))
	}

	// The legacy server took every offer: both retired versions and every weak
	// family. Its usual handshake completed, and it took TLS 1.3, so nothing is said
	// of versions set against each other.
	want := []string{
		"The server accepted a TLS 1.0 handshake", "The server accepted a TLS 1.1 handshake",
		"The server accepted an RC4 cipher suite", "The server accepted a Triple DES cipher suite",
		"The server accepted a key exchange without forward secrecy",
	}
	slices.Sort(want)
	if got := observationTitles(res, "legacy.example.com"); !slices.Equal(got, want) {
		t.Errorf("legacy.example.com: %q, want %q", got, want)
	}
	for _, o := range res.Observations {
		if o.Name == "legacy.example.com" && (o.Port != 443 || o.Check != "tls-protocols" || len(o.Evidence) == 0) {
			t.Errorf("observation %+v", o)
		}
	}

	// The modern server took TLS 1.2 and 1.3 and declined every older version and the
	// weak families that the record says it declined: whatever it said, the check
	// says only what the record shows.
	www := offersOf(t, run.TLS.Result, "www.example.com", 443)
	wantWWW := 0
	if offerState(t, www, settings.TLSOfferRSAKex).State == enum.OfferAccepted {
		wantWWW = 1
	}
	if got := observationTitles(res, "www.example.com"); len(got) != wantWWW {
		t.Errorf("www.example.com: %q for a server that declined every older version", got)
	}

	// The web server on a plain port is not TLS: its one offer failed, so there is
	// nothing to judge, and it is counted as not reached and not as clean.
	if got := observationTitles(res, "plain.example.com"); len(got) != 0 {
		t.Errorf("plain.example.com: %q", got)
	}
	if res.Examined != 2 || res.Unreached != 1 {
		t.Errorf("examined %d and unreached %d, want 2 and 1", res.Examined, res.Unreached)
	}
}
