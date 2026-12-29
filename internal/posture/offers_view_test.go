package posture

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/enum"
)

// The offers step is the fourth step a check can read. What it holds is the same
// kind of thing the others hold, which a check may see only if it said it reads it.

func TestACheckSeesTheOffersStepOnlyIfItDeclaredIt(t *testing.T) {
	run := sampleRunWithOffers(t)
	tlsOnly, webOnly := newCheck("tls-only", enum.StepTLS), newCheck("web-only", enum.StepWeb)
	both := newCheck("both", enum.StepServices, enum.StepTLS)
	if _, err := newRegistry(t, &fakeDecider{}, tlsOnly, webOnly, both).Run(t.Context(), run); err != nil {
		t.Fatal(err)
	}
	empty := func(v enum.Run) bool { return reflect.DeepEqual(v.TLS, enum.Step[enum.OffersResult]{}) }
	if empty(tlsOnly.views[0]) || empty(both.views[0]) {
		t.Error("a check that declared the offers step was not given it")
	}
	if !empty(webOnly.views[0]) {
		t.Errorf("a check that did not declare the offers step saw it: %+v", webOnly.views[0].TLS)
	}
	// What a check is given for the step it declared is the step, whole, and the
	// steps it did not declare are empty.
	if !reflect.DeepEqual(tlsOnly.views[0].TLS, run.TLS) {
		t.Error("the offers step was not given whole")
	}
	v := tlsOnly.views[0]
	if !reflect.DeepEqual(v.Liveness, enum.Step[enum.Result]{}) || !reflect.DeepEqual(v.Services, enum.Step[enum.ServiceResult]{}) || !reflect.DeepEqual(v.Web, enum.Step[enum.WebResult]{}) {
		t.Error("a check that reads only the offers step saw another step")
	}
	if both.views[0].Services.Result.Hosts == nil || !empty(webOnly.views[0]) {
		t.Error("the services step was not given to the check that declared it")
	}
}

func TestACheckThatChangesTheOffersItReadsChangesNothingForTheOthers(t *testing.T) {
	run := sampleRunWithOffers(t)
	before := run.Clone()
	wild := newCheck("wild", enum.StepTLS)
	wild.do = func(r enum.Run) (Outcome, error) {
		slices.Reverse(r.TLS.Result.Hosts)
		for i := range r.TLS.Result.Hosts {
			for j := range r.TLS.Result.Hosts[i].Ports {
				p := &r.TLS.Result.Hosts[i].Ports[j]
				slices.Reverse(p.Offers)
				for k := range p.Offers {
					p.Offers[k].Version = "scribbled"
				}
			}
		}
		r.TLS.Audit.Lines[0].Asked = 99
		return aNote(decl("wild", enum.StepTLS))(r)
	}
	after := newCheck("after", enum.StepTLS)
	if _, err := newRegistry(t, &fakeDecider{}, wild, after).Run(t.Context(), run); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(run, before) {
		t.Error("the caller's run was changed by a check")
	}
	want := before.Clone()
	want.Liveness, want.Services, want.Web = enum.Step[enum.Result]{}, enum.Step[enum.ServiceResult]{}, enum.Step[enum.WebResult]{}
	if !reflect.DeepEqual(after.views[0], want) {
		t.Error("the second check saw what the first one had done to its copy of the offers")
	}
}

func TestACheckCanDeclareTheOffersStepAtActiveSafeAndNotBelow(t *testing.T) {
	if _, err := register(newCheck("offers", enum.StepTLS)); err != nil {
		t.Fatalf("a check that reads the offers step was refused: %v", err)
	}
	low := newCheck("low", enum.StepTLS)
	low.decl.Tier = authz.TierPassive
	if _, err := register(low); err == nil || !strings.Contains(err.Error(), "cannot be less intrusive than its evidence") {
		t.Errorf("a passive check of what was gathered by asking servers: got %v", err)
	}
	// The offers step is one of the steps a check may list with others.
	if _, err := register(newCheck("all-four", enum.StepLiveness, enum.StepServices, enum.StepWeb, enum.StepTLS)); err != nil {
		t.Errorf("a check that reads every step was refused: %v", err)
	}
}

func TestACheckOfTheOffersIsSkippedWhenTheStepDidNotRunAndSaysWhy(t *testing.T) {
	for name, edit := range map[string]func(r *enum.Run){
		"off": func(*enum.Run) {},
		"not run": func(r *enum.Run) {
			r.State, r.Why = enum.RunStopped, "the warrant was revoked"
			r.Services.State, r.Services.Why = enum.StepStopped, "the warrant was revoked"
			notRun := func(n enum.StepName) enum.StepInfo {
				return enum.StepInfo{Name: n, State: enum.StepNotRun, Why: "an earlier step ended the run"}
			}
			r.Web = enum.Step[enum.WebResult]{StepInfo: notRun(enum.StepWeb)}
			r.TLS = enum.Step[enum.OffersResult]{StepInfo: notRun(enum.StepTLS)}
		},
	} {
		run := sampleRun(t)
		edit(&run)
		if err := run.Validate(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		ck := newCheck("offers", enum.StepTLS)
		dec := &fakeDecider{}
		rep, err := newRegistry(t, dec, ck).Run(t.Context(), run)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := states(rep); got != "offers=skipped" || ck.calls() != 0 || len(dec.requests()) != 0 {
			t.Errorf("%s: %s, %d calls, %d decisions: a check whose step did not run attempted nothing", name, got, ck.calls(), len(dec.requests()))
		}
		if w := rep.Results[0].Why; !strings.Contains(w, "tls step") {
			t.Errorf("%s: the reason is %q, want one that names the tls step", name, w)
		}
	}
}

func TestACheckOfTheOffersGetsAStoppedStepAndTheResultSaysSo(t *testing.T) {
	run := sampleRunWithOffers(t)
	run.State, run.Why = enum.RunCancelled, "the run was cancelled"
	run.TLS.State, run.TLS.Why = enum.StepStopped, "the run was cancelled"
	if err := run.Validate(); err != nil {
		t.Fatal(err)
	}
	ck := newCheck("offers", enum.StepTLS)
	rep, err := newRegistry(t, &fakeDecider{}, ck).Run(t.Context(), run)
	if err != nil {
		t.Fatal(err)
	}
	if states(rep) != "offers=ran" || !slices.Equal(rep.Results[0].Incomplete, []enum.StepName{enum.StepTLS}) {
		t.Errorf("got %s, incomplete %v", states(rep), rep.Results[0].Incomplete)
	}
}

func TestANoteAboutAPortOfTheOffersStepIsAcceptedAndOtherPortsAreNot(t *testing.T) {
	// A note may only be about a name and port the steps the check reads have an
	// entry for, so a check that reads only the offers must be able to speak of the
	// ports in them, and of no other.
	run := sampleRunWithOffers(t)
	note := func(name string, port int) func(enum.Run) (Outcome, error) {
		return func(enum.Run) (Outcome, error) {
			return Outcome{Notes: []Note{{Name: name, Port: port, Title: "an offer was accepted", Detail: "TLS 1.0 was accepted",
				Evidence: []Fact{{Step: enum.StepTLS, Label: "offer", Value: "tls-1.0"}}}}, Examined: 1}, nil
		}
	}
	for _, tc := range []struct {
		name string
		port int
		ok   bool
	}{
		{"a.example.com", 443, true},
		{"b.example.com", 80, true},
		{"a.example.com", 80, false}, // a port of the services step, which this check does not read
		{"c.example.com", 443, false},
	} {
		ck := newCheck("offers", enum.StepTLS)
		ck.do = note(tc.name, tc.port)
		rep, err := newRegistry(t, &fakeDecider{}, ck).Run(t.Context(), run)
		if err != nil {
			t.Fatal(err)
		}
		got := states(rep) == "offers=ran" && len(rep.Results[0].Observations) == 1
		if got != tc.ok {
			t.Errorf("a note about %s:%d: %s %v, want accepted = %v", tc.name, tc.port, states(rep), rep.Results[0].Why, tc.ok)
		}
	}
}

func TestTheNamesTheEngineIsAskedAboutIncludeThoseOfTheOffersStep(t *testing.T) {
	// The engine is asked whether every name a run holds is inside the warrant's
	// scope, whichever step holds it, so a name that only the offers step names is
	// asked about too.
	run := enum.Run{TLS: enum.Step[enum.OffersResult]{Result: enum.OffersResult{Hosts: []enum.HostOffers{
		{Name: "only-in-offers.example.com"}, {Name: "a.example.com"},
	}}}}
	run.Services.Result.Hosts = []enum.HostServices{{Name: "a.example.com"}}
	if got := strings.Join(names(run), ","); got != "a.example.com,only-in-offers.example.com" {
		t.Errorf("names = %s", got)
	}
}

func TestACheckOfTheOffersIsDecidedOnEveryNameTheWholeRunHolds(t *testing.T) {
	run := sampleRunWithOffers(t)
	dec := &fakeDecider{}
	if _, err := newRegistry(t, dec, newCheck("offers", enum.StepTLS)).Run(t.Context(), run); err != nil {
		t.Fatal(err)
	}
	reqs := dec.requests()
	if len(reqs) != 1 || reqs[0].Detail != "reads tls of a run of 4 names" || !slices.Equal(reqs[0].Hosts, []string{"a.example.com", "b.example.com", "c.example.com", "gone.example.com"}) {
		t.Errorf("decisions = %+v", reqs)
	}
}
