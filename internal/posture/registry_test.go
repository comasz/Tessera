package posture

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/enum"
)

func states(rep Report) string {
	var s []string
	for _, r := range rep.Results {
		s = append(s, r.Declaration.Name+"="+string(r.State))
	}
	return strings.Join(s, " ")
}

func TestEveryCheckIsDecidedOnceAndCalledOnceInTheOrderRegistered(t *testing.T) {
	run := sampleRun(t)
	dec := &fakeDecider{}
	a, b, c := newCheck("alpha", enum.StepWeb), newCheck("bravo", enum.StepServices, enum.StepWeb), newCheck("charlie", enum.StepLiveness)
	rep, err := newRegistry(t, dec, a, b, c).Run(t.Context(), run)
	if err != nil {
		t.Fatal(err)
	}
	if got := states(rep); got != "alpha=ran bravo=ran charlie=ran" {
		t.Fatalf("got %s", got)
	}
	reqs := dec.requests()
	if len(reqs) != 3 {
		t.Fatalf("%d decisions for three checks", len(reqs))
	}
	for i, want := range []struct {
		name   string
		detail string
	}{
		{"alpha", "reads web of a run of 4 names"},
		{"bravo", "reads services, web of a run of 4 names"},
		{"charlie", "reads liveness of a run of 4 names"},
	} {
		r := reqs[i]
		if r.WarrantID != "w-1" || r.RunID != "run-1" || r.Check != want.name || r.Tier != authz.TierActiveSafe ||
			!slices.Equal(r.Hosts, allNames) || r.Detail != want.detail {
			t.Errorf("decision %d: %+v", i, r)
		}
	}
	for _, ck := range []*fakeCheck{a, b, c} {
		if ck.calls() != 1 {
			t.Errorf("%s was called %d times", ck.decl.Name, ck.calls())
		}
	}
	if rep.RunID != "run-1" || rep.WarrantID != "w-1" || !rep.Consistent || !rep.At.Equal(base.Add(10*60e9)) || rep.At.Location().String() != "UTC" {
		t.Errorf("report header %+v", rep)
	}
}

func TestTheDecisionIsMadeBeforeTheCheckIsCalledAndEveryCheckIsDecidedAgainstTheWholeRun(t *testing.T) {
	// The engine is asked about every name in the run, not only those a check reads,
	// because the record is what is being read and it must all be the warrant's.
	var order []string
	dec := &fakeDecider{onCall: func() { order = append(order, "decide") }}
	ck := newCheck("alpha", enum.StepLiveness)
	ck.do = func(enum.Run) (Outcome, error) { order = append(order, "call"); return Outcome{}, nil }
	if _, err := newRegistry(t, dec, ck).Run(t.Context(), sampleRun(t)); err != nil {
		t.Fatal(err)
	}
	if strings.Join(order, ",") != "decide,call" {
		t.Errorf("order %v", order)
	}
	webOnly := newCheck("web-only", enum.StepWeb)
	dec = &fakeDecider{}
	if _, err := newRegistry(t, dec, webOnly).Run(t.Context(), sampleRun(t)); err != nil {
		t.Fatal(err)
	}
	if got := dec.requests()[0].Hosts; !slices.Equal(got, allNames) {
		t.Errorf("a web-only check was decided against %v, not the whole run", got)
	}
}

func TestAStepTheRunDidNotMakeLeavesTheCheckSkippedNotCalledAndNotDecided(t *testing.T) {
	for _, tc := range []struct {
		name string
		mut  func(*enum.Run)
		why  string
	}{
		{"off", func(r *enum.Run) {
			r.Web = enum.Step[enum.WebResult]{StepInfo: enum.StepInfo{Name: enum.StepWeb, State: enum.StepOff}}
			r.Records -= 4
		}, "the settings turn it off"},
		{"never began", func(r *enum.Run) {
			r.State, r.Why = enum.RunStopped, "stopped by a refusal"
			r.Services.State, r.Services.Why = enum.StepStopped, "the warrant ended"
			r.Web = enum.Step[enum.WebResult]{StepInfo: enum.StepInfo{Name: enum.StepWeb, State: enum.StepNotRun, Why: "an earlier step ended the run"}}
			r.Records -= 4
		}, "never began"},
	} {
		run := sampleRun(t)
		tc.mut(&run)
		if err := run.Validate(); err != nil {
			t.Fatalf("%s: the changed run is not valid: %v", tc.name, err)
		}
		dec := &fakeDecider{}
		web, svc := newCheck("web-check", enum.StepWeb), newCheck("service-check", enum.StepServices)
		both := newCheck("both", enum.StepServices, enum.StepWeb)
		rep, err := newRegistry(t, dec, web, svc, both).Run(t.Context(), run)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := states(rep); got != "web-check=skipped service-check=ran both=skipped" {
			t.Errorf("%s: got %s", tc.name, got)
		}
		if web.calls() != 0 || both.calls() != 0 || svc.calls() != 1 {
			t.Errorf("%s: calls %d %d %d", tc.name, web.calls(), svc.calls(), both.calls())
		}
		if reqs := dec.requests(); len(reqs) != 1 || reqs[0].Check != "service-check" {
			t.Errorf("%s: decisions %+v: a skipped check attempted nothing, so it has none", tc.name, reqs)
		}
		if w := rep.Results[0]; !strings.Contains(w.Why, "web step") || !strings.Contains(w.Why, tc.why) || len(w.Observations) != 0 || w.Examined != 0 {
			t.Errorf("%s: the skipped check says %+v", tc.name, w)
		}
	}
}

func TestARunWithEverythingOffSkipsEveryCheck(t *testing.T) {
	off := func(n enum.StepName) enum.StepInfo { return enum.StepInfo{Name: n, State: enum.StepOff} }
	run := enum.Run{ID: "run-1", WarrantID: "w-1", Tier: authz.TierActiveSafe, StartedAt: base, EndedAt: base, State: enum.RunComplete,
		Liveness: enum.Step[enum.Result]{StepInfo: off(enum.StepLiveness)},
		Services: enum.Step[enum.ServiceResult]{StepInfo: off(enum.StepServices)},
		Web:      enum.Step[enum.WebResult]{StepInfo: off(enum.StepWeb)},
		TLS:      enum.Step[enum.OffersResult]{StepInfo: off(enum.StepTLS)}}
	dec := &fakeDecider{}
	rep, err := newRegistry(t, dec, newCheck("a", enum.StepLiveness), newCheck("b", enum.StepWeb)).Run(t.Context(), run)
	if err != nil || states(rep) != "a=skipped b=skipped" || len(dec.requests()) != 0 {
		t.Errorf("got %v %v %d", err, states(rep), len(dec.requests()))
	}
}

func TestAStepThatWasStoppedStillGivesTheCheckItsRunButSaysSo(t *testing.T) {
	// What a stopped step did not reach is not a clean result. The check is called
	// on what there is, and the result lists the steps that were cut.
	run := sampleRun(t)
	run.State, run.Why = enum.RunStopped, "the warrant was revoked"
	run.Web.State, run.Web.Why = enum.StepStopped, "the warrant was revoked"
	if err := run.Validate(); err != nil {
		t.Fatal(err)
	}
	rep, err := newRegistry(t, &fakeDecider{}, newCheck("web-check", enum.StepWeb), newCheck("service-check", enum.StepServices),
		newCheck("both", enum.StepServices, enum.StepWeb)).Run(t.Context(), run)
	if err != nil {
		t.Fatal(err)
	}
	if states(rep) != "web-check=ran service-check=ran both=ran" {
		t.Fatalf("got %s", states(rep))
	}
	for i, want := range [][]enum.StepName{{enum.StepWeb}, nil, {enum.StepWeb}} {
		if got := rep.Results[i].Incomplete; !slices.Equal(got, want) {
			t.Errorf("%s: incomplete %v, want %v", rep.Results[i].Declaration.Name, got, want)
		}
	}
}

func TestACheckSeesOnlyTheStepsItDeclaredAndTheIdentityOfTheRun(t *testing.T) {
	run := sampleRun(t)
	webOnly, liveOnly := newCheck("web-only", enum.StepWeb), newCheck("live-only", enum.StepLiveness)
	both := newCheck("both", enum.StepServices, enum.StepWeb)
	if _, err := newRegistry(t, &fakeDecider{}, webOnly, liveOnly, both).Run(t.Context(), run); err != nil {
		t.Fatal(err)
	}
	empty := func(v enum.Run) (l, s, w bool) {
		return reflect.DeepEqual(v.Liveness, enum.Step[enum.Result]{}), reflect.DeepEqual(v.Services, enum.Step[enum.ServiceResult]{}), reflect.DeepEqual(v.Web, enum.Step[enum.WebResult]{})
	}
	for _, tc := range []struct {
		ck      *fakeCheck
		l, s, w bool // which steps are empty in what the check saw
	}{
		{webOnly, true, true, false}, {liveOnly, false, true, true}, {both, true, false, false},
	} {
		v := tc.ck.views[0]
		l, s, w := empty(v)
		if l != tc.l || s != tc.s || w != tc.w {
			t.Errorf("%s saw liveness empty=%v services empty=%v web empty=%v", tc.ck.decl.Name, l, s, w)
		}
		if v.ID != run.ID || v.WarrantID != run.WarrantID || v.Tier != run.Tier || v.State != run.State || !v.StartedAt.Equal(run.StartedAt) {
			t.Errorf("%s did not see the identity of the run: %+v", tc.ck.decl.Name, v)
		}
	}
	// What it was given for a step it declared is the step, whole.
	if !reflect.DeepEqual(webOnly.views[0].Web, run.Web) || !reflect.DeepEqual(liveOnly.views[0].Liveness, run.Liveness) {
		t.Error("a declared step was not given whole")
	}
}

// scribbler changes everything it is given, as a check that sorts, trims or fills in
// a list "to tidy it" would.
func scribbler(name string, needs ...enum.StepName) *fakeCheck {
	ck := newCheck(name, needs...)
	ck.do = func(run enum.Run) (Outcome, error) {
		for i := range run.Web.Result.Hosts {
			slices.Reverse(run.Web.Result.Hosts[i].Endpoints)
			for j := range run.Web.Result.Hosts[i].Endpoints {
				if p := run.Web.Result.Hosts[i].Endpoints[j].Page; p != nil {
					p.Status = 999
					slices.Reverse(p.Headers)
					for k := range p.Headers {
						p.Headers[k].Value = "scribbled"
					}
				}
			}
		}
		slices.Reverse(run.Web.Result.Hosts)
		run.Liveness.Result.Hosts[0].Name = "scribbled.example.com"
		slices.Reverse(run.Liveness.Result.Hosts)
		run.ID = "scribbled"
		return aNote(decl(name, needs...))(run)
	}
	return ck
}

func TestACheckThatChangesWhatItReadsChangesNothingForTheOtherChecksOrTheCaller(t *testing.T) {
	run := sampleRun(t)
	before := run.Clone()
	wild := scribbler("wild", enum.StepWeb, enum.StepLiveness)
	after := newCheck("after", enum.StepWeb, enum.StepLiveness)
	rep, err := newRegistry(t, &fakeDecider{}, wild, after).Run(t.Context(), run)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(run, before) {
		t.Error("the caller's run was changed by a check")
	}
	// The check after it saw the run as it was, and the first saw it as it was too.
	want := before.Clone()
	want.Services = enum.Step[enum.ServiceResult]{}
	want.TLS = enum.Step[enum.OffersResult]{}
	if !reflect.DeepEqual(after.views[0], want) {
		t.Error("the second check saw what the first one had done to its copy")
	}
	if rep.RunID != "run-1" {
		t.Errorf("the report names the run %q: a check changed it", rep.RunID)
	}
}

func TestACheckThatStopsUnexpectedlyIsReportedAsFailedAndTheOthersGoOn(t *testing.T) {
	for name, do := range map[string]func(enum.Run) (Outcome, error){
		"a panic with text":     func(enum.Run) (Outcome, error) { panic("secret-looking text from inside the check") },
		"a panic with an error": func(enum.Run) (Outcome, error) { panic(errors.New("secret-looking error")) },
		"a panic with nil":      func(enum.Run) (Outcome, error) { panic(nil) },
		"a runtime error": func(enum.Run) (Outcome, error) {
			var p *enum.Run
			return Outcome{Examined: len(p.ID)}, nil
		},
		"an index out of range": func(r enum.Run) (Outcome, error) { _ = r.Web.Result.Hosts[99]; return Outcome{}, nil },
	} {
		boom, next := newCheck("boom", enum.StepWeb), newCheck("next", enum.StepWeb)
		boom.do = do
		dec := &fakeDecider{}
		rep, err := newRegistry(t, dec, boom, next).Run(t.Context(), sampleRun(t))
		if err != nil || states(rep) != "boom=failed next=ran" {
			t.Errorf("%s: %v %s", name, err, states(rep))
			continue
		}
		r := rep.Results[0]
		if !strings.Contains(r.Why, "stopped unexpectedly") || strings.Contains(r.Why, "secret") || len(r.Observations) != 0 {
			t.Errorf("%s: %+v", name, r)
		}
		if len(dec.requests()) != 2 {
			t.Errorf("%s: a check that fails was still decided first: %d decisions", name, len(dec.requests()))
		}
	}
}

func TestAnErrorFromACheckIsKeptAsCleanBoundedTextAndTheOutputIsThrownAway(t *testing.T) {
	ck := newCheck("c", enum.StepWeb)
	hostile := "bad\nline\x1b[31m " + string(rune(0x202e)) + strings.Repeat("x", 2000)
	ck.do = func(run enum.Run) (Outcome, error) {
		out, _ := aNote(ck.decl)(run)
		return out, errors.New(hostile)
	}
	rep, err := newRegistry(t, &fakeDecider{}, ck).Run(t.Context(), sampleRun(t))
	if err != nil {
		t.Fatal(err)
	}
	r := rep.Results[0]
	if r.State != CheckFailed || len(r.Observations) != 0 || r.Examined != 0 {
		t.Fatalf("%+v", r)
	}
	if textProblem(r.Why, maxWhy, false) != "" {
		t.Errorf("the reason is not plain bounded text (%d bytes): %q", len(r.Why), r.Why)
	}
	if !strings.HasSuffix(r.Why, "...") {
		t.Errorf("a cut reason does not say it was cut: %q", r.Why[len(r.Why)-20:])
	}
}

func TestARefusalAboutOneCheckLeavesItRefusedAndTheOthersRun(t *testing.T) {
	for _, reason := range []error{authz.ErrTierTooHigh, authz.ErrInvalidTier, authz.ErrNeedsApproval} {
		dec := &fakeDecider{err: func(r authz.CheckRequest) error {
			if r.Check == "second" {
				return fmt.Errorf("warrant w-1: %w", reason)
			}
			return nil
		}}
		a, b, c := newCheck("first", enum.StepWeb), newCheck("second", enum.StepWeb), newCheck("third", enum.StepWeb)
		rep, err := newRegistry(t, dec, a, b, c).Run(t.Context(), sampleRun(t))
		if err != nil {
			t.Fatalf("%v: %v", reason, err)
		}
		if got := states(rep); got != "first=ran second=refused third=ran" {
			t.Errorf("%v: %s", reason, got)
		}
		if b.calls() != 0 {
			t.Errorf("%v: a refused check was called", reason)
		}
		if why := rep.Results[1].Why; !strings.Contains(why, "the engine did not allow the check") || !strings.Contains(why, reason.Error()[:20]) {
			t.Errorf("%v: %q", reason, why)
		}
	}
}

func TestARefusalThatAppliesToTheWholeRunStopsTheRestAndSaysWhy(t *testing.T) {
	cause := map[string]error{
		"the warrant has ended":              authz.ErrNotActive,
		"no warrant":                         authz.ErrWarrantNotFound,
		"a name outside the scope":           authz.ErrOutOfScope,
		"the record could not be written":    authz.ErrAuditWrite,
		"a reason that is not known here":    errors.New("something new went wrong"),
		"a reason that wraps a tier reason ": fmt.Errorf("%w (and the refusal could not be recorded: %w)", errors.New("disk full"), authz.ErrAuditWrite),
	}
	for name, why := range cause {
		dec := &fakeDecider{err: func(authz.CheckRequest) error { return fmt.Errorf("warrant w-1: %w", why) }}
		a, b, c := newCheck("first", enum.StepWeb), newCheck("second", enum.StepServices), newCheck("third", enum.StepLiveness)
		rep, err := newRegistry(t, dec, a, b, c).Run(t.Context(), sampleRun(t))
		if !errors.Is(err, ErrStopped) || !errors.Is(err, why) {
			t.Errorf("%s: err %v", name, err)
		}
		if got := states(rep); got != "first=refused second=not-run third=not-run" {
			t.Errorf("%s: %s", name, got)
		}
		if len(dec.requests()) != 1 {
			t.Errorf("%s: %d decisions: the rest would have been refused the same way, one at a time", name, len(dec.requests()))
		}
		if a.calls()+b.calls()+c.calls() != 0 {
			t.Errorf("%s: a check was called", name)
		}
		if w := rep.Results[1].Why; !strings.Contains(w, "stopped before this one was reached") || textProblem(w, maxWhy, false) != "" {
			t.Errorf("%s: %q", name, w)
		}
	}
}

func TestACheckThatIsSkippedDoesNotHideAStopThatComesAfterIt(t *testing.T) {
	// A skipped check makes no decision. The check after it is still decided, and a
	// refusal then still stops the run.
	run := sampleRun(t)
	run.Web = enum.Step[enum.WebResult]{StepInfo: enum.StepInfo{Name: enum.StepWeb, State: enum.StepOff}}
	run.Records -= 4
	dec := &fakeDecider{err: func(authz.CheckRequest) error { return authz.ErrNotActive }}
	rep, err := newRegistry(t, dec, newCheck("skipped", enum.StepWeb), newCheck("refused", enum.StepServices), newCheck("never", enum.StepServices)).Run(t.Context(), run)
	if !errors.Is(err, ErrStopped) || states(rep) != "skipped=skipped refused=refused never=not-run" {
		t.Errorf("%v %s", err, states(rep))
	}
}

func TestAContextThatEndsStopsTheChecksAndIsNotTakenForAnAnswer(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	dec := &fakeDecider{}
	a, b := newCheck("first", enum.StepWeb), newCheck("second", enum.StepWeb)
	rep, err := newRegistry(t, dec, a, b).Run(ctx, sampleRun(t))
	if !errors.Is(err, ErrStopped) || !errors.Is(err, context.Canceled) || states(rep) != "first=not-run second=not-run" {
		t.Errorf("%v %s", err, states(rep))
	}
	if len(dec.requests()) != 0 || a.calls() != 0 {
		t.Error("something was decided or called after the context ended")
	}

	// Ending between two checks: the first stays as it was, the rest are not run.
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	dec = &fakeDecider{onCall: cancel}
	a, b = newCheck("first", enum.StepWeb), newCheck("second", enum.StepWeb)
	rep, err = newRegistry(t, dec, a, b).Run(ctx, sampleRun(t))
	if !errors.Is(err, context.Canceled) || states(rep) != "first=ran second=not-run" || b.calls() != 0 {
		t.Errorf("%v %s", err, states(rep))
	}
}

func TestARunThatIsNotAValidRecordIsNotReadAndNothingIsDecided(t *testing.T) {
	good := sampleRun(t)
	for name, mut := range map[string]func(*enum.Run){
		"an empty run":             func(r *enum.Run) { *r = enum.Run{} },
		"a state it does not know": func(r *enum.Run) { r.State = "weird" },
		"a tier below active-safe": func(r *enum.Run) { r.Tier = authz.TierPassive },
		"a name in two forms":      func(r *enum.Run) { r.Liveness.Result.Hosts[0].Name = "A.example.com" },
		"a host twice":             func(r *enum.Run) { r.Liveness.Result.Hosts[1].Name = r.Liveness.Result.Hosts[0].Name },
		"a text with a line break": func(r *enum.Run) { r.Web.Result.Hosts[0].Endpoints[0].Page.Headers[0].Value = "a\nb" },
		"an id that is not plain":  func(r *enum.Run) { r.WarrantID = "w\n1" },
	} {
		run := good.Clone()
		mut(&run)
		dec := &fakeDecider{}
		ck := newCheck("c", enum.StepWeb)
		rep, err := newRegistry(t, dec, ck).Run(t.Context(), run)
		if !errors.Is(err, ErrBadRun) || len(rep.Results) != 0 || len(dec.requests()) != 0 || ck.calls() != 0 {
			t.Errorf("%s: %v %+v", name, err, rep)
		}
		if strings.Contains(fmt.Sprint(err), "scribbled") {
			t.Errorf("%s: the error quotes the record", name)
		}
	}
}

func TestTheReportSaysWhenTheAuditLogDisagreedWithTheRun(t *testing.T) {
	run := sampleRun(t)
	rep, err := newRegistry(t, &fakeDecider{}, newCheck("c", enum.StepWeb)).Run(t.Context(), run)
	if err != nil || !rep.Consistent {
		t.Fatalf("%v %+v", err, rep)
	}
	run.Records, run.Unattributed = 22, 1
	if err := run.Validate(); err != nil {
		t.Fatal(err)
	}
	rep, err = newRegistry(t, &fakeDecider{}, newCheck("c", enum.StepWeb)).Run(t.Context(), run)
	if err != nil || rep.Consistent {
		t.Errorf("a run the log disagrees with was reported as consistent: %v %+v", err, rep)
	}
}

func TestTheRunGivenIsNotChangedByRunningTheChecks(t *testing.T) {
	run := sampleRun(t)
	before := run.Clone()
	if _, err := newRegistry(t, &fakeDecider{}, newCheck("a", enum.StepWeb), newCheck("b", enum.StepServices, enum.StepLiveness)).Run(t.Context(), run); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(run, before) {
		t.Error("the run changed")
	}
}

func TestOneRegistryCanBeUsedFromSeveralPlacesAtOnce(t *testing.T) {
	run := sampleRun(t)
	r := newRegistry(t, &fakeDecider{}, newCheck("a", enum.StepWeb), scribbler("b", enum.StepWeb, enum.StepLiveness), newCheck("c", enum.StepServices))
	var wg sync.WaitGroup
	reports := make([]Report, 8)
	for i := range reports {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rep, err := r.Run(context.Background(), run)
			if err != nil {
				t.Error(err)
			}
			reports[i] = rep
		}()
	}
	wg.Wait()
	for i := 1; i < len(reports); i++ {
		if !reflect.DeepEqual(reports[0], reports[i]) {
			t.Fatalf("report %d differs from report 0", i)
		}
	}
}
