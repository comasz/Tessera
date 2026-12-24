package posture

import (
	"testing"

	"github.com/comasz/tessera/internal/enum"
)

// printable says s is printable ASCII on one line, written here on its own and not
// by calling the code under test.
func printable(s string) bool {
	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

func FuzzWhatACheckReturnsIsKeptOnlyWhenItKeepsTheRules(f *testing.F) {
	f.Add("a.example.com", 443, "title", "detail", "label", "value", uint8(1), uint8(2), 3, 0)
	f.Add("A.example.com", 80, "a\nb", "", "l", "v", uint8(0), uint8(1), 0, 0)
	f.Add("b.example.com", 22, "t", "d", "l\x1b[0m", "v", uint8(1), uint8(3), 1, 1)
	f.Add("", -1, "", "", "", "", uint8(9), uint8(0), -5, 1<<40)
	f.Add("gone.example.com", 0, " t", "d ", "l", string(rune(0x202e)), uint8(2), uint8(4), 0, 0)
	f.Add("a.example.com", 65536, "t", "d", "l", "v", uint8(1), uint8(1), 0, 0)
	steps := []enum.StepName{enum.StepWeb, enum.StepServices, enum.StepLiveness, "other", ""}
	run := sampleRun(f)
	validNames := map[string]bool{"a.example.com": true, "b.example.com": true}
	validPorts := map[string]map[int]bool{"a.example.com": {0: true, 443: true, 80: true}, "b.example.com": {0: true, 443: true, 80: true}}
	f.Fuzz(func(t *testing.T, name string, port int, title, detail, label, value string, step, count uint8, examined, unreached int) {
		ck := newCheck("fuzzed", enum.StepWeb)
		ck.do = func(enum.Run) (Outcome, error) {
			var notes []Note
			for i := range int(count % 5) {
				notes = append(notes, Note{Name: name, Port: port + i, Title: title, Detail: detail,
					Evidence: []Fact{{Step: steps[int(step)%len(steps)], Label: label, Value: value}}})
			}
			return Outcome{Notes: notes, Examined: examined, Unreached: unreached}, nil
		}
		rep, err := newRegistry(t, &fakeDecider{}, ck).Run(t.Context(), run)
		if err != nil {
			t.Fatal(err)
		}
		r := rep.Results[0]
		switch r.State {
		case CheckFailed:
			if len(r.Observations) != 0 || r.Cut != 0 || r.Examined != 0 || r.Unreached != 0 {
				t.Fatalf("a refused output left something behind: %+v", r)
			}
		case CheckRan:
			lim := testLimits()
			if len(r.Observations) > lim.MaxObservations || examined < 0 || unreached < 0 {
				t.Fatalf("kept %d observations with counts %d and %d", len(r.Observations), examined, unreached)
			}
			for _, o := range r.Observations {
				switch {
				case o.Check != "fuzzed" || o.Tier != ck.decl.Tier:
					t.Fatalf("an observation is stamped %q at %s", o.Check, o.Tier)
				case !validNames[o.Name] || !validPorts[o.Name][o.Port]:
					t.Fatalf("an observation about %q port %d, which the web step does not hold", o.Name, o.Port)
				case o.Title == "" || len(o.Title) > 120 || !printable(o.Title) || o.Title[0] == ' ' || o.Title[len(o.Title)-1] == ' ':
					t.Fatalf("a title that is not kept text: %q", o.Title)
				case len(o.Detail) > 600 || !printable(o.Detail) || (o.Detail != "" && (o.Detail[0] == ' ' || o.Detail[len(o.Detail)-1] == ' ')):
					t.Fatalf("a detail that is not kept text: %q", o.Detail)
				case len(o.Evidence) == 0 || len(o.Evidence) > lim.MaxEvidence:
					t.Fatalf("%d facts", len(o.Evidence))
				}
				for _, ev := range o.Evidence {
					if ev.Step != enum.StepWeb || ev.Label == "" || len(ev.Label) > 40 || !printable(ev.Label) || !printable(ev.Value) || len(ev.Value) > lim.MaxFactChars {
						t.Fatalf("a fact that is not kept: %+v", ev)
					}
				}
			}
		default:
			t.Fatalf("state %s for a check that was decided and called", r.State)
		}
		if textProblem(r.Why, maxWhy, true) != "" {
			t.Fatalf("a reason that is not kept text: %q", r.Why)
		}
	})
}

func FuzzCleanedTextIsAlwaysFitToKeep(f *testing.F) {
	for _, s := range []string{"", "plain", "a\nb", "\x00\x01\x02", "caf\xc3\xa9", "\xff\xfe", "  spaces  ", string(rune(0x202e)) + "x", "x"} {
		f.Add(s, 10)
	}
	f.Fuzz(func(t *testing.T, s string, limit int) {
		if limit < 4 || limit > 1000 {
			return
		}
		out := clean(s, limit)
		if textProblem(out, limit, true) != "" {
			t.Fatalf("clean(%q, %d) = %q is not fit to keep: %s", s, limit, out, textProblem(out, limit, true))
		}
		if textProblem(s, limit, true) == "" && out != s {
			t.Fatalf("text that was already fit was changed: %q -> %q", s, out)
		}
	})
}
