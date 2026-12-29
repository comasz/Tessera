package posture

import (
	"slices"
	"strings"
	"testing"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/settings"
)

// These run the TLS protocols check through the registry, over a record that
// holds itself to the rules of a stored run, and over the real engine and audit
// log, so what is kept is what the registry accepts and not what the check meant.

func TestTheProtocolCheckRunsThroughTheRegistryOverAValidRecord(t *testing.T) {
	// sampleRunWithOffers: a.example.com:443 accepted TLS 1.0 (with a plain RSA suite)
	// and TLS 1.2, and its usual handshake gave TLS 1.3; b.example.com:80 closed on
	// the first offer and was put no more.
	rep, err := newRegistry(t, &fakeDecider{}, newProtocolCheck(t)).Run(t.Context(), sampleRunWithOffers(t))
	if err != nil {
		t.Fatal(err)
	}
	res := rep.Results[0]
	if res.State != CheckRan || res.Examined != 2 || res.Unreached != 0 || res.Cut != 0 || len(res.Incomplete) != 0 {
		t.Fatalf("%+v", res)
	}
	var got []string
	for _, o := range res.Observations {
		if o.Check != "tls-protocols" || o.Tier != authz.TierActiveSafe || o.Name != "a.example.com" || o.Port != 443 {
			t.Errorf("observation %+v", o)
		}
		got = append(got, o.Title)
	}
	// Sorted by title within a name and port.
	if want := []string{titleTLS10, titleRSA}; !slices.Equal(got, want) {
		t.Errorf("observations %q, want %q", got, want)
	}
	// Both rest on the offer for TLS 1.0: the version it negotiated, and the plain RSA
	// suite the server chose under it.
	tls10, rsa := res.Observations[0], res.Observations[1]
	if tls10.Evidence[0] != (Fact{enum.StepTLS, "Version negotiated", "TLS 1.0"}) || rsa.Evidence[0] != (Fact{enum.StepTLS, "Cipher suite", "TLS_RSA_WITH_AES_128_CBC_SHA"}) {
		t.Errorf("evidence %+v and %+v", tls10.Evidence, rsa.Evidence)
	}
	for _, o := range []Observation{tls10, rsa} {
		if !slices.Contains(o.Evidence, Fact{enum.StepTLS, "Offer", settings.TLSOffer10}) {
			t.Errorf("%q does not name the offer: %+v", o.Title, o.Evidence)
		}
	}
}

func TestTheProtocolCheckIsOneRecordInTheRealAuditLogAndReadsTheTwoStepsItNames(t *testing.T) {
	w := newWorld(t, authz.TierActiveSafe)
	rep, err := w.registry(t, newProtocolCheck(t)).Run(t.Context(), sampleRunWithOffers(t))
	if err != nil || states(rep) != "tls-protocols=ran" {
		t.Fatalf("%v %s", err, states(rep))
	}
	recs := w.records(t)
	want := authz.Entry{WarrantID: "w-1", RunID: "run-1", Action: "posture-check", Target: "tls-protocols", Tier: "active-safe",
		Outcome: authz.OutcomeAllowed, Detail: "reads services, tls of a run of 4 names"}
	if len(recs) != 1 || recs[0] != want {
		t.Fatalf("records %+v, want %+v", recs, want)
	}
	// A warrant that is passive cannot run it: the run was made by asking servers.
	w = newWorld(t, authz.TierPassive)
	rep, err = w.registry(t, newProtocolCheck(t)).Run(t.Context(), sampleRunWithOffers(t))
	if err != nil || states(rep) != "tls-protocols=refused" {
		t.Fatalf("%v %s", err, states(rep))
	}
}

func TestTheProtocolCheckIsSkippedWhenTheOffersStepOrTheServicesStepDidNotRunAndNothingIsRecorded(t *testing.T) {
	for name, tc := range map[string]struct {
		run  func() enum.Run
		want string
	}{
		// The default run has the offers step off.
		"offers off": {func() enum.Run { return sampleRun(t) }, "tls step"},
		"services off": {func() enum.Run {
			r := sampleRun(t)
			r.Services = enum.Step[enum.ServiceResult]{StepInfo: enum.StepInfo{Name: enum.StepServices, State: enum.StepOff, Why: "off"}}
			r.Web = enum.Step[enum.WebResult]{StepInfo: enum.StepInfo{Name: enum.StepWeb, State: enum.StepOff, Why: "off"}}
			r.Records = 4 + 5
			return r
		}, "services step"},
	} {
		w := newWorld(t, authz.TierActiveSafe)
		ck := newProtocolCheck(t)
		run := tc.run()
		if err := run.Validate(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		rep, err := w.registry(t, ck).Run(t.Context(), run)
		if err != nil || states(rep) != "tls-protocols=skipped" || !strings.Contains(rep.Results[0].Why, tc.want) {
			t.Errorf("%s: %v %s %q", name, err, states(rep), rep.Results[0].Why)
		}
		if recs := w.records(t); len(recs) != 0 {
			t.Errorf("%s: %d records for a check that was not run", name, len(recs))
		}
	}
}

func TestAnOffersStepThatWasStoppedMakesTheResultIncompleteAndStillReportsWhatWasSeen(t *testing.T) {
	run := sampleRunWithOffers(t)
	run.State, run.Why = enum.RunCancelled, "the run was cancelled"
	run.TLS.State, run.TLS.Why = enum.StepStopped, "the run was cancelled"
	if err := run.Validate(); err != nil {
		t.Fatal(err)
	}
	rep, err := newRegistry(t, &fakeDecider{}, newProtocolCheck(t)).Run(t.Context(), run)
	if err != nil {
		t.Fatal(err)
	}
	res := rep.Results[0]
	if res.State != CheckRan || !slices.Equal(res.Incomplete, []enum.StepName{enum.StepTLS}) || len(res.Observations) != 2 {
		t.Errorf("%+v", res)
	}
}

func TestTheProtocolCheckGetsOnlyTheTwoStepsItDeclared(t *testing.T) {
	ck := &fakeCheck{decl: newProtocolCheck(t).Declare()}
	ck.do = func(r enum.Run) (Outcome, error) { return newProtocolCheck(t).Examine(r) }
	if _, err := newRegistry(t, &fakeDecider{}, ck).Run(t.Context(), sampleRunWithOffers(t)); err != nil {
		t.Fatal(err)
	}
	v := ck.views[0]
	if len(v.Liveness.Result.Hosts) != 0 || len(v.Web.Result.Hosts) != 0 || len(v.Services.Result.Hosts) == 0 || len(v.TLS.Result.Hosts) == 0 {
		t.Errorf("the view held liveness %d, services %d, web %d, offers %d names", len(v.Liveness.Result.Hosts), len(v.Services.Result.Hosts), len(v.Web.Result.Hosts), len(v.TLS.Result.Hosts))
	}
}

func TestEveryNoteTheProtocolCheckCanMakeIsKeptByTheRegistry(t *testing.T) {
	// A run in which one port makes every observation at once: TLS 1.0 and 1.1, RC4,
	// Triple DES and plain RSA key exchange, a usual handshake that did not complete,
	// and only older versions. A second port makes the TLS 1.3 note. If the registry
	// refused any one, it would drop the whole output, so every one is in the report.
	all := []enum.OfferResult{
		prAccept(settings.TLSOffer10, "TLS 1.0", suiteRC4RSA), prAccept(settings.TLSOffer11, "TLS 1.1", suiteECDHECBC),
		prAlert(settings.TLSOffer12), prShut(settings.TLSOffer13),
		prAccept(settings.TLSOfferRC4, "TLS 1.0", suiteRC4RSA), prAccept(settings.TLSOffer3DES, "TLS 1.1", suite3DES), prAccept(settings.TLSOfferRSAKex, "TLS 1.0", suiteRC4RSA),
	}
	check := newProtocolCheck(t)
	view := prRun(nil, all)
	out, err := check.Examine(view)
	if err != nil {
		t.Fatal(err)
	}
	wantTitles(t, out, titleTLS10, titleTLS11, titleRC4, title3DES, titleRSA, titleUsual, titleOnlyOlder)
	if _, _, err := accept(check.Declare(), testLimits(), view, out); err != nil {
		t.Fatalf("the registry refused it: %v", err)
	}
	only12 := prRun(prUsual("TLS 1.2"), prWith(prModern(), prAlert(settings.TLSOffer13)))
	out, err = check.Examine(only12)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := accept(check.Declare(), testLimits(), only12, out); err != nil {
		t.Fatalf("the registry refused it: %v", err)
	}
}
