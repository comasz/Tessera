package posture

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/settings"
)

// Errors a registry reports.
var (
	// ErrBadRun means the run record does not hold together (it fails the checks
	// enum applies to a record it reads back), so no check reads it and nothing was
	// decided or recorded.
	ErrBadRun = errors.New("posture: the run is not a valid record")
	// ErrStopped means the checks ended before every one had run: the context ended,
	// or a refusal that applies to the whole run came back. The report that comes
	// with it says which checks ran and which were not reached, and the error wraps
	// the cause.
	ErrStopped = errors.New("posture: the checks stopped before every one had run")
)

// maxChecks bounds how many checks one registry holds.
const maxChecks = 64

// needTier is the tier of the asks behind each step of a run. A check that reads a
// step is at least at that tier, so it cannot be declared at a lower one.
var needTier = map[enum.StepName]authz.Tier{
	enum.StepLiveness: authz.TierActiveSafe,
	enum.StepServices: authz.TierActiveSafe,
	enum.StepWeb:      authz.TierActiveSafe,
	enum.StepTLS:      authz.TierActiveSafe,
}

// Decider is what the registry asks before it calls a check: the engine's
// decision about the check, which also writes its audit record.
// *authz.Engine is the real one.
type Decider interface {
	DecideCheck(req authz.CheckRequest, now time.Time) error
}

var _ Decider = (*authz.Engine)(nil)

// Limits bound what one check may report. They come from the settings.
type Limits struct {
	// MaxObservations is how many observations are kept for one check, MaxEvidence
	// how many facts one observation may cite, and MaxFactChars how long a fact's
	// value may be.
	MaxObservations, MaxEvidence, MaxFactChars int
}

// LimitsFrom reads the limits from the posture settings.
func LimitsFrom(s settings.PostureSettings) Limits {
	return Limits{MaxObservations: s.MaxObservations, MaxEvidence: s.MaxEvidence, MaxFactChars: s.MaxFactChars}
}

// Config is what a registry is built from.
type Config struct {
	// Decider decides each check and writes its audit record. It is required.
	Decider Decider
	Limits  Limits
	// Now is the clock the decisions are made by; time.Now when nil.
	Now func() time.Time
}

type entry struct {
	check Check
	decl  Declaration
}

// Registry holds the checks and runs them over a run. It is built once and not
// changed afterwards, so it can be shared.
type Registry struct {
	decider Decider
	lim     Limits
	now     func() time.Time
	checks  []entry
}

// NewRegistry validates every check's declaration and holds the checks in the
// order given. A declaration that breaks a rule, a name given twice or a check
// that cannot be called refuses the whole registry, so a wrong check is found when
// the program starts and not when it is needed.
func NewRegistry(cfg Config, checks ...Check) (*Registry, error) {
	switch {
	case cfg.Decider == nil:
		return nil, errors.New("posture: a registry needs the decider that records each check")
	case cfg.Limits.MaxObservations < 1 || cfg.Limits.MaxEvidence < 1 || cfg.Limits.MaxFactChars < 1:
		return nil, errors.New("posture: every limit on what a check may report must be at least 1 (posture.max_observations, posture.max_evidence, posture.max_fact_chars)")
	case len(checks) == 0:
		return nil, errors.New("posture: a registry needs at least one check")
	case len(checks) > maxChecks:
		return nil, fmt.Errorf("posture: a registry holds at most %d checks", maxChecks)
	}
	r := &Registry{decider: cfg.Decider, lim: cfg.Limits, now: cfg.Now, checks: make([]entry, 0, len(checks))}
	if r.now == nil {
		r.now = time.Now
	}
	seen := map[string]bool{}
	for i, c := range checks {
		if c == nil {
			return nil, fmt.Errorf("posture: check %d is missing", i+1)
		}
		d, err := declare(c)
		if err != nil {
			return nil, fmt.Errorf("posture: check %d: %w", i+1, err)
		}
		if err := d.validate(); err != nil {
			return nil, fmt.Errorf("posture: check %d: %w", i+1, err)
		}
		if seen[d.Name] {
			return nil, fmt.Errorf("posture: two checks are named %q", d.Name)
		}
		seen[d.Name] = true
		r.checks = append(r.checks, entry{check: c, decl: d})
	}
	return r, nil
}

// declare reads a check's declaration and keeps a copy of it. A check that stops
// unexpectedly while declaring is refused like any other bad declaration.
func declare(c Check) (d Declaration, err error) {
	defer func() {
		if recover() != nil {
			d, err = Declaration{}, errors.New("the check stopped unexpectedly while declaring itself")
		}
	}()
	return c.Declare().copy(), nil
}

// copy returns the declaration with a list of steps of its own, so that what is
// handed out can be changed without changing the registry's copy.
func (d Declaration) copy() Declaration {
	d.Needs = slices.Clone(d.Needs)
	return d
}

// validate holds a declaration to the rules. The words never quote the declaration.
func (d Declaration) validate() error {
	if err := checkName(d.Name); err != nil {
		return err
	}
	floor := authz.Tier(0)
	switch {
	case len(d.Needs) == 0:
		return errors.New("it reads no step of a run, so there is nothing for it to check")
	case len(d.Needs) > len(needTier):
		return errors.New("it lists more steps than a run has")
	}
	for i, n := range d.Needs {
		t, ok := needTier[n]
		if !ok {
			return fmt.Errorf("step %d of the steps it reads is not a step of a run", i+1)
		}
		if slices.Contains(d.Needs[:i], n) {
			return fmt.Errorf("it lists step %q twice", n)
		}
		floor = max(floor, t)
	}
	switch {
	case !d.Tier.Valid():
		return errors.New("it declares no valid tier")
	case d.Tier == authz.TierIntrusive:
		return errors.New("it declares the intrusive tier, which takes a per-run approval from the operator that a check over a stored run does not have")
	case d.Tier < floor:
		return fmt.Errorf("it declares the %s tier but reads steps gathered at the %s tier, and a check cannot be less intrusive than its evidence", d.Tier, floor)
	}
	return nil
}

// checkName holds a name to the rule: lower-case letters and digits in words
// joined by single hyphens, starting with a letter, at most maxCheckName long.
func checkName(n string) error {
	bad := errors.New("its name must be lower-case letters and digits in words joined by single hyphens, starting with a letter, at most 40 characters")
	if n == "" || len(n) > maxCheckName || n[0] < 'a' || n[0] > 'z' || n[len(n)-1] == '-' || strings.Contains(n, "--") {
		return bad
	}
	for i := range len(n) {
		c := n[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return bad
		}
	}
	return nil
}

// Declarations lists what every registered check declared, in order. The copies
// can be changed without changing the registry.
func (r *Registry) Declarations() []Declaration {
	out := make([]Declaration, len(r.checks))
	for i, e := range r.checks {
		out[i] = e.decl.copy()
	}
	return out
}

// Run reads the run with every registered check, one after another in the order
// they were registered, and reports what became of each.
//
// The run is held to the checks enum applies to a record it reads back, and
// refused whole (ErrBadRun, nothing decided or recorded) if it fails them.
// Each check then goes through the same steps. If a step it needs was not run, it is
// skipped. Otherwise the engine decides it and writes one audit record, and only an
// allowed check is called. It is called on its own copy of the steps it declared,
// and what it returns is accepted only if every rule holds (see Note).
//
// A refusal about one check (its tier is above the warrant's) leaves that check
// refused and the others go on. Any other refusal (the warrant has ended or was
// revoked, the record holds a name the warrant does not cover, the audit record
// could not be written, or a reason not known here) would come back for every
// check, so the rest are left not run and the error says why, as does the end of
// the context. The report comes back whole with the error.
func (r *Registry) Run(ctx context.Context, run enum.Run) (Report, error) {
	if err := run.Validate(); err != nil {
		return Report{}, fmt.Errorf("%w: %w", ErrBadRun, err)
	}
	rep := Report{
		RunID:      run.ID,
		WarrantID:  run.WarrantID,
		At:         r.now().UTC(),
		Consistent: run.Consistent(),
		Results:    make([]CheckResult, 0, len(r.checks)),
	}
	held := names(run)
	var stop error
	for _, e := range r.checks {
		if stop == nil {
			stop = ctx.Err()
		}
		if stop != nil {
			rep.Results = append(rep.Results, notRun(e.decl, stop))
			continue
		}
		res, cause := r.runOne(run, held, e)
		rep.Results = append(rep.Results, res)
		stop = cause
	}
	if stop != nil {
		return rep, fmt.Errorf("%w: %w", ErrStopped, stop)
	}
	return rep, nil
}

func notRun(d Declaration, cause error) CheckResult {
	return CheckResult{
		Declaration: d.copy(),
		State:       CheckNotRun,
		Why:         "the checks stopped before this one was reached: " + clean(cause.Error(), maxWhy-60),
	}
}

// runOne takes one check through its steps. The second result is the reason the
// checks cannot go on, or nil.
func (r *Registry) runOne(run enum.Run, held []string, e entry) (CheckResult, error) {
	d := e.decl
	res := CheckResult{Declaration: d.copy()}
	missing, incomplete := stepsOf(run, d.Needs)
	if missing != "" {
		res.State, res.Why = CheckSkipped, missing
		return res, nil
	}
	res.Incomplete = incomplete

	req := authz.CheckRequest{
		WarrantID: run.WarrantID,
		RunID:     run.ID,
		Check:     d.Name,
		Tier:      d.Tier,
		Hosts:     held,
		Detail:    fmt.Sprintf("reads %s of a run of %d names", joinSteps(d.Needs), len(held)),
	}
	if err := r.decider.DecideCheck(req, r.now()); err != nil {
		res.State, res.Why = CheckRefused, "the engine did not allow the check: "+clean(err.Error(), maxWhy-60)
		if aboutThisCheck(err) {
			return res, nil
		}
		return res, err
	}

	view := viewOf(run, d.Needs)
	out, err := call(e.check, view)
	if err != nil {
		res.State, res.Why = CheckFailed, "the check returned an error: "+clean(err.Error(), maxWhy-60)
		return res, nil
	}
	obs, cut, err := accept(d, r.lim, view, out)
	if err != nil {
		res.State, res.Why = CheckFailed, "the check returned output that was refused: "+clean(err.Error(), maxWhy-60)
		return res, nil
	}
	res.State = CheckRan
	res.Observations, res.Cut = obs, cut
	res.Examined, res.Unreached = out.Examined, out.Unreached
	return res, nil
}

// aboutThisCheck says a refusal concerns only the check asked about, as against
// the whole run.
func aboutThisCheck(err error) bool {
	return errors.Is(err, authz.ErrTierTooHigh) || errors.Is(err, authz.ErrInvalidTier) || errors.Is(err, authz.ErrNeedsApproval)
}

// errPanicked is what a check that stopped unexpectedly is reported as. The value it
// stopped with is not kept: it could be anything.
var errPanicked = errors.New("the check stopped unexpectedly (a mistake in the check)")

// call is the one place a check is called. A check that panics is reported as
// failed, so a mistake in one check cannot end the others or the program.
func call(c Check, view enum.Run) (out Outcome, err error) {
	defer func() {
		if recover() != nil {
			out, err = Outcome{}, errPanicked
		}
	}()
	return c.Examine(view)
}

// stepsOf reads the state of the steps a check needs. The first result says in
// words why the check cannot be given them, or is empty; the second lists the ones
// that were stopped before the end.
func stepsOf(run enum.Run, needs []enum.StepName) (missing string, incomplete []enum.StepName) {
	for _, n := range needs {
		var s enum.StepInfo
		switch n {
		case enum.StepLiveness:
			s = run.Liveness.StepInfo
		case enum.StepServices:
			s = run.Services.StepInfo
		case enum.StepWeb:
			s = run.Web.StepInfo
		case enum.StepTLS:
			s = run.TLS.StepInfo
		}
		switch s.State {
		case enum.StepDone:
		case enum.StepStopped:
			incomplete = append(incomplete, n)
		case enum.StepOff:
			return fmt.Sprintf("the run did not make the asks behind the %s step: the settings turn it off", n), nil
		default:
			return fmt.Sprintf("the run did not make the asks behind the %s step: it never began, because an earlier step ended the run", n), nil
		}
	}
	return "", incomplete
}

func joinSteps(steps []enum.StepName) string {
	s := make([]string, len(steps))
	for i, n := range steps {
		s[i] = string(n)
	}
	return strings.Join(s, ", ")
}

// viewOf makes the copy of a run a check reads: the identity of the run and the
// steps the check declared, and nothing of the other steps. It shares no memory
// with the run, so what a check does to it is seen by nobody else.
func viewOf(run enum.Run, needs []enum.StepName) enum.Run {
	if !slices.Contains(needs, enum.StepLiveness) {
		run.Liveness = enum.Step[enum.Result]{}
	}
	if !slices.Contains(needs, enum.StepServices) {
		run.Services = enum.Step[enum.ServiceResult]{}
	}
	if !slices.Contains(needs, enum.StepWeb) {
		run.Web = enum.Step[enum.WebResult]{}
	}
	if !slices.Contains(needs, enum.StepTLS) {
		run.TLS = enum.Step[enum.OffersResult]{}
	}
	return run.Clone()
}
