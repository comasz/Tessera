package posture

import (
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/enum"
)

// Declaration is what a check says about itself before it is allowed to run. The
// registry reads it once, when the check is registered, and keeps its own copy:
// a check cannot say one thing at registration and another when it runs.
type Declaration struct {
	// Name identifies the check: lower-case words joined by hyphens, at most 40
	// characters (for example "security-headers"). It is the target of the check's
	// audit record and the label on every observation it makes.
	Name string
	// Tier is the tier of the check, and it must not be lower than the tier of
	// what the check reads: a check cannot call evidence passive that was gathered
	// by an active-safe ask. Every step of a run was an active-safe ask, so a check
	// that reads any of them is at least active-safe. The tier is held against the
	// warrant before the check runs. An intrusive check is not accepted: running one
	// takes an approval from the operator, and a check over a stored run has none.
	Tier authz.Tier
	// Needs lists the steps of a run the check reads, each once. The check is given
	// those steps and no others, and it only runs when the run made the asks behind
	// them: a step that is off or never ran leaves the check skipped, and a check
	// that is skipped is not a check that found nothing.
	Needs []enum.StepName
}

// Check is one posture check. It reads a finished run and says what it saw; it
// has no prober, no network and no clock, and what it returns is held to the
// rules in this package before anything is kept.
type Check interface {
	// Declare says what the check is. It is called once, at registration.
	Declare() Declaration
	// Examine reads the run it is given and returns what it saw. The run holds only
	// the steps the check declared it needs (the rest are empty), and it is a copy
	// of the caller's, so changing it changes nothing anywhere else.
	Examine(run enum.Run) (Outcome, error)
}

// Outcome is what a check returns for one run.
type Outcome struct {
	// Notes are the observations, without a check name or a tier: the registry
	// adds both from the declaration, so a check cannot say it is another check or
	// that it ran at a lower tier.
	Notes []Note
	// Examined counts the subjects the check was able to judge, and Unreached
	// counts those it was meant to judge and the run holds no evidence for (a port
	// that did not answer, a name that was refused or never reached). A subject is
	// one name, or one name and port, counted the same way for both numbers. They
	// are what tells an operator "nothing wrong" from "nothing looked at": a check
	// that examined nothing found nothing, and says so.
	Examined  int
	Unreached int
}

// Note is one thing a check saw, about one name and optionally one of its ports.
type Note struct {
	// Name is the host name the note is about, as the run spells it. It must be a
	// name in the steps the check reads.
	Name string
	// Port is the port the note is about, or 0 for the name as a whole. A port must
	// be one the steps the check reads have an entry for under that name.
	Port int
	// Title says what was seen in one line, and Detail says more in a few
	// sentences, for an operator. Both are printable ASCII on one line.
	Title  string
	Detail string
	// Evidence is what the note rests on, at least one fact and no more than
	// posture.max_evidence.
	Evidence []Fact
}

// Fact is one piece of evidence: a value read from one step of the run.
type Fact struct {
	// Step is the step of the run the value was read from. It must be one the check
	// declared it needs.
	Step enum.StepName
	// Label says what the value is (for example "Strict-Transport-Security"), and
	// Value is the value, at most posture.max_fact_chars characters. A value is
	// printable ASCII on one line, as a run keeps its text.
	Label string
	Value string
}

// Observation is a Note the registry accepted, with the check that made it and
// the tier that check declared. It is a fact about a name at the time of the run,
// not a finding: severity, scoring and the place in a framework come later.
type Observation struct {
	Check    string
	Tier     authz.Tier
	Name     string
	Port     int
	Title    string
	Detail   string
	Evidence []Fact
}

// CheckState says what happened to one check.
type CheckState string

const (
	// CheckRan means the check was decided, read the run and returned output the
	// registry accepted. It may have found nothing; Examined says how much it looked at.
	CheckRan CheckState = "ran"
	// CheckSkipped means the run did not make an ask the check reads: a step it
	// needs is off or never ran. Nothing was decided or recorded, because nothing was
	// attempted, and the check was not called.
	CheckSkipped CheckState = "skipped"
	// CheckRefused means the engine would not allow this check (its tier is above
	// the warrant's, or it declares one that cannot be run on a stored record).
	// The refusal is in the audit log and the check was not called.
	CheckRefused CheckState = "refused"
	// CheckFailed means the check was called and did not give output the registry
	// would keep: it returned an error, stopped unexpectedly, or returned something
	// that breaks a rule. Everything it returned is thrown away.
	CheckFailed CheckState = "failed"
	// CheckNotRun means the checks were stopped before this one was reached: the
	// context ended, or a refusal that applies to the whole run (the warrant ended or
	// was revoked, the audit record could not be written, the record holds a name
	// the warrant does not cover) came back.
	CheckNotRun CheckState = "not-run"
)

// CheckResult is what became of one check in one report.
type CheckResult struct {
	// Declaration is the registry's copy of what the check declared.
	Declaration Declaration
	State       CheckState
	// Why explains every state except CheckRan, in words written here: plain
	// printable ASCII on one line.
	Why string
	// Observations are the accepted ones, in order of name, port and title. They
	// are empty unless the state is CheckRan.
	Observations []Observation
	// Cut counts the observations left out because the check made more than
	// posture.max_observations.
	Cut int
	// Examined and Unreached are what the check reported (see Outcome).
	Examined  int
	Unreached int
	// Incomplete lists the steps the check reads that began and were stopped before
	// the end, so the run holds less than it was meant to: what is missing from them
	// is not a clean result.
	Incomplete []enum.StepName
}

// Report is the result of running the registered checks over one run.
type Report struct {
	// RunID and WarrantID are the run and warrant the record names.
	RunID     string
	WarrantID string
	// At is when the checks began, in UTC. Every observation is about the run, which
	// is older than this; the run's own times say when its facts were gathered.
	At time.Time
	// Consistent says the audit log agreed with the run when it was made (see
	// enum.Run.Consistent). A run whose accounting disagrees is still read, and
	// whatever is built from this report should say so.
	Consistent bool
	// Results has one entry per registered check, in the order they were registered.
	Results []CheckResult
}

// Count says how many checks ended in the given state.
func (r Report) Count(s CheckState) int {
	n := 0
	for _, c := range r.Results {
		if c.State == s {
			n++
		}
	}
	return n
}
