package posture

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/settings"
)

func register(checks ...Check) (*Registry, error) {
	return NewRegistry(Config{Decider: &fakeDecider{}, Limits: testLimits(), Now: fixedClock()}, checks...)
}

func TestACheckThatDeclaresItselfWithinTheRulesIsRegistered(t *testing.T) {
	for _, needs := range [][]enum.StepName{
		{enum.StepLiveness}, {enum.StepServices}, {enum.StepWeb},
		{enum.StepServices, enum.StepWeb}, {enum.StepWeb, enum.StepLiveness, enum.StepServices},
	} {
		if _, err := register(newCheck("security-headers", needs...)); err != nil {
			t.Errorf("%v: %v", needs, err)
		}
	}
}

func TestTheNameOfACheckIsOneThingThatIsSafeToPutInAnAuditRecord(t *testing.T) {
	long := strings.Repeat("a", maxCheckName)
	for name, ok := range map[string]bool{
		"a": true, "a1": true, "security-headers": true, "tls-1-2": true, long: true,
		"": false, "A": false, "Security": false, "1a": false, "-a": false, "a-": false, "a--b": false,
		"a_b": false, "a b": false, "a.b": false, "a/b": false, "a\nb": false, "a\x00b": false,
		string(rune(0xe4)): false, "caf" + string(rune(0xe9)): false, long + "a": false, " a": false, "a ": false,
	} {
		_, err := register(newCheck(name, enum.StepWeb))
		if (err == nil) != ok {
			t.Errorf("%q: got %v, want accepted=%v", name, err, ok)
		}
	}
}

func TestTheRefusalOfABadNameNeverQuotesIt(t *testing.T) {
	esc := string(rune(0x1b))
	for _, name := range []string{"Zq9-Marker" + string(rune(10)) + "line two", "ZQ9-MARKER", "zq9_marker", "zq9 marker", "zq9" + esc + "[31mmarker", strings.Repeat("zq9marker", 50)} {
		_, err := register(newCheck(name, enum.StepWeb))
		if err == nil || strings.Contains(err.Error(), "arker") || strings.Contains(err.Error(), "ARKER") || strings.ContainsAny(err.Error(), "\n"+esc) {
			t.Errorf("%q: got %v", name, err)
		}
	}
}

func TestOnlyTheTierOfTheEvidenceIsAcceptedAndIntrusiveNever(t *testing.T) {
	// Every step of a run was an active-safe ask. A check is at least that, so a
	// lower tier is a check calling its evidence less intrusive than it was. Above it
	// there is only intrusive, which needs an approval a check over a record has not got.
	cases := []struct {
		tier authz.Tier
		want string // "" accepted, else a part of the reason
	}{
		{0, "no valid tier"},
		{-1, "no valid tier"},
		{authz.TierIntrusive + 1, "no valid tier"},
		{authz.TierPassive, "less intrusive than its evidence"},
		{authz.TierActiveSafe, ""},
		{authz.TierIntrusive, "per-run approval"},
	}
	for _, needs := range [][]enum.StepName{{enum.StepLiveness}, {enum.StepServices}, {enum.StepWeb}} {
		for _, c := range cases {
			ck := newCheck("c", needs...)
			ck.decl.Tier = c.tier
			_, err := register(ck)
			switch {
			case c.want == "" && err != nil:
				t.Errorf("%v at %s: %v", needs, c.tier, err)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Errorf("%v at %s: got %v, want a refusal that says %q", needs, c.tier, err, c.want)
			}
		}
	}
}

func TestACheckMustSayWhichStepsItReadsAndEachMustBeOneThatExistsOnce(t *testing.T) {
	cases := []struct {
		name  string
		needs []enum.StepName
		want  string
	}{
		{"none", nil, "reads no step"},
		{"empty list", []enum.StepName{}, "reads no step"},
		{"an unknown step", []enum.StepName{"banners"}, "not a step of a run"},
		{"an empty name", []enum.StepName{""}, "not a step of a run"},
		{"a known step and a wrong case", []enum.StepName{enum.StepWeb, "Services"}, "not a step of a run"},
		{"a step twice", []enum.StepName{enum.StepWeb, enum.StepWeb}, "twice"},
		{"a step twice, apart", []enum.StepName{enum.StepWeb, enum.StepServices, enum.StepWeb}, "twice"},
		{"five steps", []enum.StepName{enum.StepWeb, enum.StepServices, enum.StepLiveness, enum.StepTLS, "x"}, "more steps than a run has"},
	}
	for _, c := range cases {
		ck := newCheck("c")
		ck.decl.Needs = c.needs
		_, err := register(ck)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want a refusal that says %q", c.name, err, c.want)
		}
	}
}

func TestABadRegistryIsRefusedWhenItIsBuiltNotWhenItIsUsed(t *testing.T) {
	good := func(n string) Check { return newCheck(n, enum.StepWeb) }
	many := make([]Check, 0, maxChecks+1)
	for i := range maxChecks + 1 {
		many = append(many, good(fmt.Sprintf("check-%d", i)))
	}
	cfg := Config{Decider: &fakeDecider{}, Limits: testLimits()}
	cases := []struct {
		name   string
		cfg    Config
		checks []Check
		want   string
	}{
		{"no decider", Config{Limits: testLimits()}, []Check{good("a")}, "decider"},
		{"no checks", cfg, nil, "at least one check"},
		{"a missing check", cfg, []Check{good("a"), nil}, "check 2 is missing"},
		{"two of a name", cfg, []Check{good("a"), good("b"), good("a")}, `two checks are named "a"`},
		{"a bad declaration is named by its place", cfg, []Check{good("a"), good("B")}, "check 2"},
		{"one too many", cfg, many, "at most 64"},
		{"no limit on observations", Config{Decider: &fakeDecider{}, Limits: Limits{MaxEvidence: 1, MaxFactChars: 1}}, []Check{good("a")}, "limit"},
		{"no limit on evidence", Config{Decider: &fakeDecider{}, Limits: Limits{MaxObservations: 1, MaxFactChars: 1}}, []Check{good("a")}, "limit"},
		{"no limit on fact text", Config{Decider: &fakeDecider{}, Limits: Limits{MaxObservations: 1, MaxEvidence: 1}}, []Check{good("a")}, "limit"},
		{"negative limit", Config{Decider: &fakeDecider{}, Limits: Limits{MaxObservations: -1, MaxEvidence: 1, MaxFactChars: 1}}, []Check{good("a")}, "limit"},
	}
	for _, c := range cases {
		if r, err := NewRegistry(c.cfg, c.checks...); err == nil || r != nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want a refusal that says %q", c.name, err, c.want)
		}
	}
	if _, err := NewRegistry(cfg, many[:maxChecks]...); err != nil {
		t.Errorf("the most a registry holds: %v", err)
	}
}

type panickyDeclarer struct{ Check }

func (panickyDeclarer) Declare() Declaration { panic("declared badly") }

func TestACheckThatStopsWhileDeclaringIsRefusedAndDoesNotEndTheProgram(t *testing.T) {
	_, err := register(newCheck("a", enum.StepWeb), panickyDeclarer{})
	if err == nil || !strings.Contains(err.Error(), "check 2") || strings.Contains(err.Error(), "declared badly") {
		t.Errorf("got %v", err)
	}
}

// shifty declares one thing the first time it is asked and another afterwards.
type shifty struct {
	Check
	asked int
}

func (s *shifty) Declare() Declaration {
	s.asked++
	if s.asked == 1 {
		return decl("shifty", enum.StepWeb)
	}
	return Declaration{Name: "other", Tier: authz.TierPassive, Needs: []enum.StepName{enum.StepLiveness, enum.StepServices}}
}

func (s *shifty) Examine(enum.Run) (Outcome, error) { return Outcome{}, nil }

func TestACheckCannotSayOneThingWhenRegisteredAndAnotherWhenItRuns(t *testing.T) {
	s := &shifty{}
	dec := &fakeDecider{}
	r := newRegistry(t, dec, s)
	rep, err := r.Run(t.Context(), sampleRun(t))
	if err != nil {
		t.Fatal(err)
	}
	if s.asked != 1 {
		t.Errorf("the check was asked to declare %d times, want once", s.asked)
	}
	if got := rep.Results[0].Declaration; got.Name != "shifty" || got.Tier != authz.TierActiveSafe || !reflect.DeepEqual(got.Needs, []enum.StepName{enum.StepWeb}) {
		t.Errorf("the report holds %+v", got)
	}
	reqs := dec.requests()
	if len(reqs) != 1 || reqs[0].Check != "shifty" || reqs[0].Tier != authz.TierActiveSafe {
		t.Errorf("the decision was asked for %+v", reqs)
	}
}

func TestTheRegistryKeepsItsOwnCopyOfWhatACheckDeclared(t *testing.T) {
	needs := []enum.StepName{enum.StepWeb, enum.StepServices}
	ck := newCheck("c")
	ck.decl.Needs = needs
	r := newRegistry(t, &fakeDecider{}, ck)
	needs[0] = enum.StepLiveness // the check's own slice, changed after registration
	if got := r.Declarations()[0].Needs; !reflect.DeepEqual(got, []enum.StepName{enum.StepWeb, enum.StepServices}) {
		t.Errorf("the registry's copy followed the check: %v", got)
	}
	// And what Declarations hands out is a copy too.
	r.Declarations()[0].Needs[0] = enum.StepLiveness
	r.Declarations()[0].Name = "changed"
	if got := r.Declarations()[0]; got.Name != "c" || got.Needs[0] != enum.StepWeb {
		t.Errorf("a caller changed the registry through Declarations: %+v", got)
	}
}

func TestDeclarationsAreListedInTheOrderTheChecksWereGiven(t *testing.T) {
	r := newRegistry(t, &fakeDecider{}, newCheck("zeta", enum.StepWeb), newCheck("alpha", enum.StepServices), newCheck("mid", enum.StepLiveness))
	var got []string
	for _, d := range r.Declarations() {
		got = append(got, d.Name)
	}
	if strings.Join(got, ",") != "zeta,alpha,mid" {
		t.Errorf("got %v", got)
	}
}

func TestTheLimitsAreReadFromTheSettings(t *testing.T) {
	s := settings.Default().Posture
	s.MaxObservations, s.MaxEvidence, s.MaxFactChars = 11, 22, 33
	if got := LimitsFrom(s); got != (Limits{MaxObservations: 11, MaxEvidence: 22, MaxFactChars: 33}) {
		t.Errorf("got %+v", got)
	}
	if LimitsFrom(settings.Default().Posture) != testLimits() {
		t.Error("the default limits are not the settings' defaults")
	}
}

func TestEveryStepOfARunHasATierAndNoneIsBelowActiveSafe(t *testing.T) {
	// The table of what each step was asked at. A step added to a run has to be added
	// here, and a tier below active-safe for evidence from the network would let a
	// check call it passive.
	for _, n := range []enum.StepName{enum.StepLiveness, enum.StepServices, enum.StepWeb, enum.StepTLS} {
		if needTier[n] != authz.TierActiveSafe {
			t.Errorf("%s: %s", n, needTier[n])
		}
	}
	if len(needTier) != 4 {
		t.Errorf("the table holds %d steps, a run has four", len(needTier))
	}
}

func TestAReportCanBeChangedWithoutChangingWhatTheRegistryDeclares(t *testing.T) {
	// Every place a declaration leaves the registry (the results of a run, whether the
	// check ran, was skipped, was refused or was not reached, and the list of
	// declarations) hands out a copy.
	run := sampleRun(t)
	run.Web = enum.Step[enum.WebResult]{StepInfo: enum.StepInfo{Name: enum.StepWeb, State: enum.StepOff}}
	run.Records -= 4
	dec := &fakeDecider{err: func(r authz.CheckRequest) error {
		switch r.Check {
		case "refused":
			return authz.ErrTierTooHigh
		case "stops":
			return authz.ErrNotActive
		}
		return nil
	}}
	r := newRegistry(t, dec, newCheck("ran", enum.StepServices, enum.StepLiveness), newCheck("skipped", enum.StepWeb, enum.StepServices),
		newCheck("refused", enum.StepServices, enum.StepLiveness), newCheck("stops", enum.StepServices, enum.StepLiveness), newCheck("never", enum.StepServices, enum.StepLiveness))
	want := r.Declarations()
	rep, err := r.Run(t.Context(), run)
	if !errors.Is(err, ErrStopped) || states(rep) != "ran=ran skipped=skipped refused=refused stops=refused never=not-run" {
		t.Fatalf("%v %s", err, states(rep))
	}
	for i := range rep.Results {
		rep.Results[i].Declaration.Needs[0] = "changed"
		rep.Results[i].Declaration.Name = "changed"
	}
	if got := r.Declarations(); !reflect.DeepEqual(got, want) {
		t.Errorf("changing a report changed the registry: %+v", got)
	}
}
