package posture

import (
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/enum"
)

// returning makes a web check that returns what it is given.
func returning(out Outcome) *fakeCheck {
	ck := newCheck("c", enum.StepWeb)
	ck.do = func(enum.Run) (Outcome, error) { return out, nil }
	return ck
}

func runOne(t testing.TB, ck Check) CheckResult {
	t.Helper()
	rep, err := newRegistry(t, &fakeDecider{}, ck).Run(t.Context(), sampleRun(t))
	if err != nil {
		t.Fatal(err)
	}
	return rep.Results[0]
}

func note(name string, port int, title string) Note {
	return Note{Name: name, Port: port, Title: title, Detail: "detail", Evidence: []Fact{{Step: enum.StepWeb, Label: "status", Value: "200"}}}
}

func TestAnAcceptedNoteBecomesAnObservationStampedWithTheCheckAndItsTier(t *testing.T) {
	// The check has no way to say which check it is or at which tier: the registry
	// writes both from the declaration.
	n := Note{Name: "a.example.com", Port: 443, Title: "Strict-Transport-Security is short", Detail: "max-age is one day",
		Evidence: []Fact{{Step: enum.StepWeb, Label: "Strict-Transport-Security", Value: "max-age=86400"}, {Step: enum.StepWeb, Label: "status", Value: "200"}}}
	r := runOne(t, returning(Outcome{Notes: []Note{n}, Examined: 3, Unreached: 1}))
	if r.State != CheckRan || r.Why != "" || r.Cut != 0 || r.Examined != 3 || r.Unreached != 1 {
		t.Fatalf("%+v", r)
	}
	want := Observation{Check: "c", Tier: authz.TierActiveSafe, Name: n.Name, Port: n.Port, Title: n.Title, Detail: n.Detail, Evidence: n.Evidence}
	if len(r.Observations) != 1 || !reflect.DeepEqual(r.Observations[0], want) {
		t.Errorf("%+v", r.Observations)
	}
}

func TestACheckThatFoundNothingSaysHowMuchItLookedAt(t *testing.T) {
	r := runOne(t, returning(Outcome{Examined: 0, Unreached: 4}))
	if r.State != CheckRan || len(r.Observations) != 0 || r.Examined != 0 || r.Unreached != 4 {
		t.Errorf("%+v", r)
	}
}

func TestOutputThatBreaksARuleIsRefusedWholeAndTheReasonNamesTheFirstProblem(t *testing.T) {
	long := func(n int) string { return strings.Repeat("x", n) }
	ev := func(fs ...Fact) []Fact { return fs }
	fact := Fact{Step: enum.StepWeb, Label: "status", Value: "200"}
	with := func(edit func(*Note)) Note {
		n := note("a.example.com", 443, "title")
		edit(&n)
		return n
	}
	cases := []struct {
		name string
		n    Note
		want string
	}{
		{"a name that is not in the run", with(func(n *Note) { n.Name = "z.example.com" }), "not in the steps the check reads"},
		{"the right name in another case", with(func(n *Note) { n.Name = "A.example.com" }), "not in the steps the check reads"},
		{"an empty name", with(func(n *Note) { n.Name = "" }), "not in the steps the check reads"},
		{"a name the run holds only as not live", with(func(n *Note) { n.Name = "c.example.com"; n.Port = 0 }), "not in the steps the check reads"},
		{"a negative port", with(func(n *Note) { n.Port = -1 }), "port that is not between"},
		{"a port past the last", with(func(n *Note) { n.Port = 65536 }), "port that is not between"},
		{"a port the run has no entry for", with(func(n *Note) { n.Port = 8080 }), "no entry for under that name"},
		{"a port another step has but this one has not", with(func(n *Note) { n.Port = 22 }), "no entry for under that name"},
		{"a port of another name", with(func(n *Note) { n.Name = "b.example.com"; n.Port = 8443 }), "no entry for under that name"},
		{"no title", with(func(n *Note) { n.Title = "" }), "title that is empty"},
		{"a title with a line break", with(func(n *Note) { n.Title = "one\ntwo" }), "title that holds a character that is not printable ASCII"},
		{"a title with a tab", with(func(n *Note) { n.Title = "one\ttwo" }), "title that holds a character that is not printable ASCII"},
		{"a title with an escape", with(func(n *Note) { n.Title = "one\x1b[31m" }), "title that holds a character that is not printable ASCII"},
		{"a title with a letter outside ASCII", with(func(n *Note) { n.Title = "caf" + string(rune(0xe9)) }), "title that holds a character that is not printable ASCII"},
		{"a title with a right-to-left override", with(func(n *Note) { n.Title = "ab" + string(rune(0x202e)) + "cd" }), "title that holds a character that is not printable ASCII"},
		{"a title with a NUL", with(func(n *Note) { n.Title = "a\x00b" }), "title that holds a character that is not printable ASCII"},
		{"a title with a space before it", with(func(n *Note) { n.Title = " title" }), "title that starts or ends with a space"},
		{"a title with a space after it", with(func(n *Note) { n.Title = "title " }), "title that starts or ends with a space"},
		{"a title of only spaces", with(func(n *Note) { n.Title = "   " }), "title that starts or ends with a space"},
		{"a title one too long", with(func(n *Note) { n.Title = long(maxTitle + 1) }), "title that is longer than the limit"},
		{"a detail with a line break", with(func(n *Note) { n.Detail = "one\r\ntwo" }), "detail that holds a character"},
		{"a detail one too long", with(func(n *Note) { n.Detail = long(maxDetail + 1) }), "detail that is longer than the limit"},
		{"no evidence", with(func(n *Note) { n.Evidence = nil }), "cites no evidence"},
		{"empty evidence", with(func(n *Note) { n.Evidence = ev() }), "cites no evidence"},
		{"too much evidence", with(func(n *Note) { n.Evidence = slices.Repeat(ev(fact), testLimits().MaxEvidence+1) }), "cites more than 8 facts"},
		{"a fact from a step the check did not declare", with(func(n *Note) { n.Evidence = ev(fact, Fact{Step: enum.StepServices, Label: "l", Value: "v"}) }), "fact 2 from a step the check did not declare"},
		{"a fact from no step", with(func(n *Note) { n.Evidence = ev(Fact{Label: "l", Value: "v"}) }), "fact 1 from a step the check did not declare"},
		{"a fact from a step that does not exist", with(func(n *Note) { n.Evidence = ev(Fact{Step: "x", Label: "l", Value: "v"}) }), "fact 1 from a step the check did not declare"},
		{"a fact with no label", with(func(n *Note) { n.Evidence = ev(Fact{Step: enum.StepWeb, Value: "v"}) }), "fact 1 with a label that is empty"},
		{"a label with a line break", with(func(n *Note) { n.Evidence = ev(Fact{Step: enum.StepWeb, Label: "a\nb", Value: "v"}) }), "label that holds a character"},
		{"a label one too long", with(func(n *Note) { n.Evidence = ev(Fact{Step: enum.StepWeb, Label: long(maxLabel + 1), Value: "v"}) }), "label that is longer than the limit"},
		{"a value with a line break", with(func(n *Note) { n.Evidence = ev(fact, Fact{Step: enum.StepWeb, Label: "l", Value: "a\nb"}) }), "fact 2 with a value that holds a character"},
		{"a value with a letter outside ASCII", with(func(n *Note) {
			n.Evidence = ev(Fact{Step: enum.StepWeb, Label: "l", Value: "caf" + string(rune(0xe9))})
		}), "value that holds a character"},
		{"a value one too long", with(func(n *Note) {
			n.Evidence = ev(Fact{Step: enum.StepWeb, Label: "l", Value: long(testLimits().MaxFactChars + 1)})
		}), "value that is longer than the limit"},
	}
	for _, c := range cases {
		// A good note comes first and another after it: all of it is thrown away.
		out := Outcome{Notes: []Note{note("b.example.com", 80, "good one"), c.n, note("a.example.com", 80, "good two")}, Examined: 2}
		r := runOne(t, returning(out))
		if r.State != CheckFailed || len(r.Observations) != 0 || r.Examined != 0 || r.Cut != 0 {
			t.Errorf("%s: %+v", c.name, r)
			continue
		}
		if !strings.Contains(r.Why, "observation 2 ") || !strings.Contains(r.Why, c.want) {
			t.Errorf("%s: the reason is %q, want one that says %q", c.name, r.Why, c.want)
		}
		if textProblem(r.Why, maxWhy, false) != "" {
			t.Errorf("%s: the reason is not plain text: %q", c.name, r.Why)
		}
	}
}

func TestAReasonForRefusingOutputNeverQuotesIt(t *testing.T) {
	marker := "ZQ9MARKER"
	for name, n := range map[string]Note{
		"name":   note(marker+".example.net", 0, "t"),
		"title":  note("a.example.com", 0, marker+"\n"),
		"detail": {Name: "a.example.com", Title: "t", Detail: marker + "\x00", Evidence: []Fact{{Step: enum.StepWeb, Label: "l"}}},
		"label":  {Name: "a.example.com", Title: "t", Evidence: []Fact{{Step: enum.StepWeb, Label: marker + "\n"}}},
		"value":  {Name: "a.example.com", Title: "t", Evidence: []Fact{{Step: enum.StepWeb, Label: "l", Value: marker + "\n"}}},
		"step":   {Name: "a.example.com", Title: "t", Evidence: []Fact{{Step: enum.StepName(marker), Label: "l"}}},
	} {
		r := runOne(t, returning(Outcome{Notes: []Note{n}}))
		if r.State != CheckFailed || strings.Contains(r.Why, marker) {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

func TestTheTextThatIsAtTheLimitIsAcceptedAndOneMoreIsNot(t *testing.T) {
	lim := testLimits()
	n := Note{Name: "a.example.com", Port: 443, Title: strings.Repeat("t", maxTitle), Detail: strings.Repeat("d", maxDetail),
		Evidence: slices.Repeat([]Fact{{Step: enum.StepWeb, Label: strings.Repeat("l", maxLabel), Value: strings.Repeat("v", lim.MaxFactChars)}}, lim.MaxEvidence)}
	if r := runOne(t, returning(Outcome{Notes: []Note{n}})); r.State != CheckRan {
		t.Errorf("text exactly at every limit: %+v", r)
	}
	// Text with spaces inside, and an empty detail and value, are fine.
	n = Note{Name: "a.example.com", Title: "two words", Evidence: []Fact{{Step: enum.StepWeb, Label: "two words", Value: ""}}}
	if r := runOne(t, returning(Outcome{Notes: []Note{n}})); r.State != CheckRan {
		t.Errorf("%+v", r)
	}
}

func TestANoteAboutTheNameAsAWholeOrAPortTheStepsKnowIsAccepted(t *testing.T) {
	var notes []Note
	for _, p := range []int{0, 80, 443} {
		notes = append(notes, note("a.example.com", p, "t"), note("b.example.com", p, "t"))
	}
	if r := runOne(t, returning(Outcome{Notes: notes})); r.State != CheckRan || len(r.Observations) != 6 {
		t.Errorf("%+v", r)
	}
	// The ports a check may name are those of the steps it declared: services has 22.
	ck := newCheck("svc", enum.StepServices)
	ck.do = func(enum.Run) (Outcome, error) {
		n := note("b.example.com", 22, "t")
		n.Evidence[0].Step = enum.StepServices
		return Outcome{Notes: []Note{n}}, nil
	}
	if r := runOne(t, ck); r.State != CheckRan {
		t.Errorf("%+v", r)
	}
	// And the ports a liveness check may name are the ones tried.
	ck = newCheck("live", enum.StepLiveness)
	ck.do = func(enum.Run) (Outcome, error) {
		var ns []Note
		for _, p := range []int{0, 80, 443} {
			n := note("b.example.com", p, "t")
			n.Evidence[0].Step = enum.StepLiveness
			ns = append(ns, n)
		}
		n := note("c.example.com", 80, "t")
		n.Evidence[0].Step = enum.StepLiveness
		return Outcome{Notes: append(ns, n)}, nil
	}
	if r := runOne(t, ck); r.State != CheckRan {
		t.Errorf("%+v", r)
	}
}

func TestTheSameThingSaidTwiceIsAMistakeButTheSameNameWithAnotherTitleIsNot(t *testing.T) {
	dup := Outcome{Notes: []Note{note("a.example.com", 443, "t"), note("b.example.com", 80, "t"), note("a.example.com", 443, "t")}}
	if r := runOne(t, returning(dup)); r.State != CheckFailed || !strings.Contains(r.Why, "observation 3 repeats an earlier one") {
		t.Errorf("%+v", r)
	}
	ok := Outcome{Notes: []Note{note("a.example.com", 443, "t"), note("a.example.com", 443, "u"), note("a.example.com", 0, "t"), note("b.example.com", 443, "t")}}
	if r := runOne(t, returning(ok)); r.State != CheckRan || len(r.Observations) != 4 {
		t.Errorf("%+v", r)
	}
}

func TestTheCountsOfSubjectsAreHeldToWhatARunCanHold(t *testing.T) {
	for name, out := range map[string]Outcome{
		"examined below zero":               {Examined: -1},
		"unreached below zero":              {Unreached: -1},
		"examined past it":                  {Examined: subjectCeiling() + 1},
		"unreached past it":                 {Unreached: subjectCeiling() + 1},
		"examined at the limit of an int":   {Examined: math.MaxInt},
		"unreached at the bottom of an int": {Unreached: math.MinInt},
	} {
		if r := runOne(t, returning(out)); r.State != CheckFailed || !strings.Contains(r.Why, "counts of subjects") {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if r := runOne(t, returning(Outcome{Examined: subjectCeiling(), Unreached: subjectCeiling()})); r.State != CheckRan {
		t.Errorf("the most a run can hold: %+v", r)
	}
	if got := subjectCeiling(); got != 5000*(4+16+8) {
		t.Errorf("the ceiling is %d: it is every name on every port any step may ask about", got)
	}
}

func TestObservationsAreKeptInOrderOfNamePortAndTitleWhateverOrderTheCheckGaveThem(t *testing.T) {
	notes := []Note{
		note("b.example.com", 80, "b"), note("a.example.com", 443, "z"), note("a.example.com", 0, "m"),
		note("a.example.com", 443, "a"), note("b.example.com", 0, "a"), note("a.example.com", 80, "a"),
	}
	want := []string{"a.example.com:0:m", "a.example.com:80:a", "a.example.com:443:a", "a.example.com:443:z", "b.example.com:0:a", "b.example.com:80:b"}
	for shift := range notes {
		rotated := append(slices.Clone(notes[shift:]), notes[:shift]...)
		r := runOne(t, returning(Outcome{Notes: rotated}))
		var got []string
		for _, o := range r.Observations {
			got = append(got, fmt.Sprintf("%s:%d:%s", o.Name, o.Port, o.Title))
		}
		if !slices.Equal(got, want) {
			t.Errorf("shift %d: %v", shift, got)
		}
	}
}

func TestMoreObservationsThanTheLimitAreCutFromTheEndAndCounted(t *testing.T) {
	lim := Limits{MaxObservations: 3, MaxEvidence: 8, MaxFactChars: 512}
	for n, wantCut := range map[int]int{0: 0, 1: 0, 2: 0, 3: 0, 4: 1, 5: 2} {
		var notes []Note
		for i := range n {
			notes = append(notes, note("a.example.com", 0, fmt.Sprintf("title-%d", i)))
		}
		slices.Reverse(notes)
		r, err := NewRegistry(Config{Decider: &fakeDecider{}, Limits: lim, Now: fixedClock()}, returning(Outcome{Notes: notes}))
		if err != nil {
			t.Fatal(err)
		}
		rep, err := r.Run(t.Context(), sampleRun(t))
		if err != nil {
			t.Fatal(err)
		}
		res := rep.Results[0]
		if res.State != CheckRan || res.Cut != wantCut || len(res.Observations) != n-wantCut {
			t.Errorf("%d observations: kept %d, cut %d, state %s", n, len(res.Observations), res.Cut, res.State)
		}
		for i, o := range res.Observations {
			if want := fmt.Sprintf("title-%d", i); o.Title != want {
				t.Errorf("%d observations: kept %q in place %d, want the first in order: %q", n, o.Title, i, want)
			}
		}
	}
}

func TestAnInvalidNoteBeyondTheLimitIsStillARefusalNotACutOffMistake(t *testing.T) {
	lim := Limits{MaxObservations: 1, MaxEvidence: 8, MaxFactChars: 512}
	notes := []Note{note("a.example.com", 0, "a"), note("a.example.com", 0, "b"), note("zzz.example.com", 0, "c")}
	r, err := NewRegistry(Config{Decider: &fakeDecider{}, Limits: lim, Now: fixedClock()}, returning(Outcome{Notes: notes}))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := r.Run(t.Context(), sampleRun(t))
	if err != nil || rep.Results[0].State != CheckFailed || !strings.Contains(rep.Results[0].Why, "observation 3") {
		t.Errorf("%v %+v", err, rep.Results[0])
	}
}

func TestACheckThatKeepsWhatItReturnedCannotChangeTheReportAfterwards(t *testing.T) {
	var kept []Note
	ck := newCheck("c", enum.StepWeb)
	ck.do = func(enum.Run) (Outcome, error) {
		kept = []Note{note("a.example.com", 443, "t")}
		return Outcome{Notes: kept}, nil
	}
	r := runOne(t, ck)
	kept[0].Title = "changed after the fact"
	kept[0].Evidence[0].Value = "changed after the fact"
	kept[0].Evidence[0].Label = "changed after the fact"
	got := r.Observations[0]
	if got.Title != "t" || got.Evidence[0].Value != "200" || got.Evidence[0].Label != "status" {
		t.Errorf("the check changed the report through what it kept: %+v", got)
	}
}

func TestAnObservationCannotBeMadeAboutANameOrPortOnlyAnUndeclaredStepKnows(t *testing.T) {
	// The web step's names are the live ones, and a name the liveness step holds as
	// not live is in no web entry: a check that declared only web cannot talk about
	// it. The same note from a check that declared liveness is fine.
	n := note("gone.example.com", 0, "t")
	if r := runOne(t, returning(Outcome{Notes: []Note{n}})); r.State != CheckFailed {
		t.Errorf("web only: %+v", r)
	}
	n.Evidence[0].Step = enum.StepLiveness
	ck := newCheck("live", enum.StepLiveness)
	ck.do = func(enum.Run) (Outcome, error) { return Outcome{Notes: []Note{n}}, nil }
	if r := runOne(t, ck); r.State != CheckRan {
		t.Errorf("liveness: %+v", r)
	}
}

func TestTheNamesTheEngineIsAskedAboutAreEveryNameInAnyStepSortedOnce(t *testing.T) {
	// A valid record holds the same names in every step (the later steps are of the
	// names the first found live), but the engine must be asked about every name the
	// record holds, so the function reads each step and does not lean on that. Built
	// by hand, without the record's own checks, to show it.
	var run enum.Run
	run.Liveness.Result.Hosts = []enum.Host{{Name: "m.example.com"}, {Name: "a.example.com"}, {Name: "m.example.com"}}
	run.Services.Result.Hosts = []enum.HostServices{{Name: "s.example.com"}, {Name: "a.example.com"}}
	run.Web.Result.Hosts = []enum.HostWeb{{Name: "w.example.com"}, {Name: "a.example.com"}}
	want := []string{"a.example.com", "m.example.com", "s.example.com", "w.example.com"}
	if got := names(run); !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if got := names(enum.Run{}); len(got) != 0 {
		t.Errorf("an empty run holds names %v", got)
	}
}

func TestTheIndexHoldsTheNamesAndPortsOfTheStepsInTheViewAndNothingElse(t *testing.T) {
	var view enum.Run
	view.Liveness.Result.Hosts = []enum.Host{
		{Name: "live.example.com", Port: 80, Tried: []int{443, 80}},
		{Name: "dead.example.com", Tried: []int{443}},
		{Name: "none.example.com"},
	}
	view.Services.Result.Hosts = []enum.HostServices{{Name: "svc.example.com", Ports: []enum.PortResult{{Port: 22}, {Port: 25}}}, {Name: "bare-svc.example.com"}}
	view.Web.Result.Hosts = []enum.HostWeb{{Name: "web.example.com", Endpoints: []enum.EndpointResult{{Port: 8443}, {Port: 8080}}}, {Name: "bare-web.example.com"}}
	x := indexOf(view)
	want := map[string][]int{
		"live.example.com": {80, 443}, "dead.example.com": {443}, "none.example.com": nil,
		"svc.example.com": {22, 25}, "web.example.com": {8080, 8443}, "bare-svc.example.com": nil, "bare-web.example.com": nil,
	}
	if len(x) != len(want) {
		t.Errorf("the index holds %d names, want %d: %v", len(x), len(want), x)
	}
	for name, ports := range want {
		set, ok := x[name]
		if !ok || len(set) != len(ports) {
			t.Errorf("%s: %v", name, set)
		}
		for _, p := range ports {
			if !set[p] {
				t.Errorf("%s: port %d missing", name, p)
			}
		}
	}
	if len(indexOf(enum.Run{})) != 0 {
		t.Error("an empty view has names")
	}
}
