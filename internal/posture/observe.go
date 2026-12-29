package posture

import (
	"cmp"
	"fmt"
	"slices"

	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/settings"
)

// index is what a view of a run holds: the names, and for each the ports it has
// an entry for. A note may only be about a name and port in it, so a check cannot
// say something about a host or a port the run never looked at.
type index map[string]map[int]bool

// indexOf reads the names and ports of the steps the view holds. A step the check
// did not declare is empty in the view and adds nothing.
func indexOf(view enum.Run) index {
	x := index{}
	add := func(name string, ports ...int) {
		set, ok := x[name]
		if !ok {
			set = map[int]bool{}
			x[name] = set
		}
		for _, p := range ports {
			if p > 0 {
				set[p] = true
			}
		}
	}
	for _, h := range view.Liveness.Result.Hosts {
		// The port that answered is the last one tried, so the ports tried are all of them.
		add(h.Name, h.Tried...)
	}
	for _, h := range view.Services.Result.Hosts {
		add(h.Name)
		for _, p := range h.Ports {
			add(h.Name, p.Port)
		}
	}
	for _, h := range view.Web.Result.Hosts {
		add(h.Name)
		for _, e := range h.Endpoints {
			add(h.Name, e.Port)
		}
	}
	for _, h := range view.TLS.Result.Hosts {
		// A name here always has a port: the step holds only names with an open
		// silent one, and adding a port adds the name.
		for _, p := range h.Ports {
			add(h.Name, p.Port)
		}
	}
	return x
}

// names lists every name a run holds, in any of its steps, sorted and once each.
// It is what the engine is asked to find inside the warrant's scope, so it reads
// the whole run and not a check's view of it.
func names(run enum.Run) []string {
	seen := map[string]bool{}
	var out []string
	add := func(n string) {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	for _, h := range run.Liveness.Result.Hosts {
		add(h.Name)
	}
	for _, h := range run.Services.Result.Hosts {
		add(h.Name)
	}
	for _, h := range run.Web.Result.Hosts {
		add(h.Name)
	}
	for _, h := range run.TLS.Result.Hosts {
		add(h.Name)
	}
	slices.Sort(out)
	return out
}

// subjectCeiling is the most subjects a check can have judged: every name a step
// may look at, on every port any step may ask about. Examined and Unreached are
// each held to it.
func subjectCeiling() int {
	c := settings.EnumCeilings()
	return c.Hosts * (c.LivenessPorts + c.ServicePorts + c.WebPorts)
}

// accept turns what a check returned into observations, or says why it cannot.
// Every rule is checked and nothing is repaired: output that breaks one rule is
// not trusted for the rest, so the whole of it is refused and the reason names
// the first thing found. A refusal never quotes what it refuses.
func accept(d Declaration, lim Limits, view enum.Run, out Outcome) (obs []Observation, cut int, err error) {
	ceiling := subjectCeiling()
	if out.Examined < 0 || out.Examined > ceiling || out.Unreached < 0 || out.Unreached > ceiling {
		return nil, 0, fmt.Errorf("the counts of subjects examined and unreached are not between 0 and %d", ceiling)
	}
	x := indexOf(view)
	type key struct {
		name  string
		port  int
		title string
	}
	seen := make(map[key]bool, len(out.Notes))
	obs = make([]Observation, 0, len(out.Notes))
	for i, n := range out.Notes {
		if why := noteProblem(d, lim, x, n); why != "" {
			return nil, 0, fmt.Errorf("observation %d %s", i+1, why)
		}
		k := key{n.Name, n.Port, n.Title}
		if seen[k] {
			return nil, 0, fmt.Errorf("observation %d repeats an earlier one (the same name, port and title)", i+1)
		}
		seen[k] = true
		obs = append(obs, Observation{
			Check:    d.Name,
			Tier:     d.Tier,
			Name:     n.Name,
			Port:     n.Port,
			Title:    n.Title,
			Detail:   n.Detail,
			Evidence: slices.Clone(n.Evidence),
		})
	}
	slices.SortFunc(obs, func(a, b Observation) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Port, b.Port), cmp.Compare(a.Title, b.Title))
	})
	if len(obs) > lim.MaxObservations {
		cut = len(obs) - lim.MaxObservations
		obs = obs[:lim.MaxObservations]
	}
	return obs, cut, nil
}

// noteProblem says what is wrong with a note, or returns "". The words complete
// the sentence "observation N ...".
func noteProblem(d Declaration, lim Limits, x index, n Note) string {
	ports, known := x[n.Name]
	switch {
	case !known:
		return "is about a name that is not in the steps the check reads"
	case n.Port < 0 || n.Port > 65535:
		return "has a port that is not between 0 and 65535"
	case n.Port != 0 && !ports[n.Port]:
		return "is about a port the steps the check reads have no entry for under that name"
	}
	if why := textProblem(n.Title, maxTitle, false); why != "" {
		return "has a title that " + why
	}
	if why := textProblem(n.Detail, maxDetail, true); why != "" {
		return "has a detail that " + why
	}
	switch {
	case len(n.Evidence) == 0:
		return "cites no evidence"
	case len(n.Evidence) > lim.MaxEvidence:
		return fmt.Sprintf("cites more than %d facts", lim.MaxEvidence)
	}
	for j, f := range n.Evidence {
		if !slices.Contains(d.Needs, f.Step) {
			return fmt.Sprintf("cites fact %d from a step the check did not declare", j+1)
		}
		if why := textProblem(f.Label, maxLabel, false); why != "" {
			return fmt.Sprintf("has fact %d with a label that %s", j+1, why)
		}
		if why := textProblem(f.Value, lim.MaxFactChars, true); why != "" {
			return fmt.Sprintf("has fact %d with a value that %s", j+1, why)
		}
	}
	return ""
}
