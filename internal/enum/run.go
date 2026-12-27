package enum

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

// doors is what the four steps may ask of the network between them: a name
// lookup, a banner read, a TLS handshake, a front page and a TLS offer.
type doors interface {
	Prober
	ServiceProber
	WebProber
	OfferProber
}

// RunProber is what a whole run is handed: the five doors the steps use, and a
// way to read which warrant, run and tier the prober was bound to. *transport.Prober
// is the real one. Each step still sees only its own interface, so a step can
// ask for what it needs and nothing else; the union exists so one prober, bound
// to one warrant and one run, serves the whole run.
type RunProber interface {
	doors
	// Binding says what the prober was bound to. The record of the run takes its
	// warrant and its run from here and nowhere else.
	Binding() transport.Binding
}

var _ RunProber = (*transport.Prober)(nil)

// AuditTally is the read path a run needs to the audit log: how many records
// the log holds for one run of one warrant. *authz.AuditLog is the real one. It
// can only be read from, so a run cannot write or change a record.
type AuditTally interface {
	RunTally(warrantID, runID string) authz.RunTally
}

var _ AuditTally = (*authz.AuditLog)(nil)

// StepName names a step of a run.
type StepName string

// The steps, in the order a run takes them.
const (
	StepLiveness StepName = "liveness"
	StepServices StepName = "services"
	StepWeb      StepName = "web"
	StepTLS      StepName = "tls"
)

// StepState says how far a step got.
type StepState string

const (
	// StepDone means the step ran to the end. Names and ports it reached are in
	// its result; nothing in it was left unreached.
	StepDone StepState = "done"
	// StepStopped means the step began and ended early: the context ended, or a
	// refusal that applies to every name stopped it. What it found is in its
	// result, with what it did not reach marked as such, and Why says what ended it.
	StepStopped StepState = "stopped"
	// StepNotRun means the step never began, because an earlier step had ended the
	// run.
	StepNotRun StepState = "not-run"
	// StepOff means the settings turn the step off: its port list (or, for the TLS
	// step, its list of offers) is empty. Nothing was asked.
	StepOff StepState = "off"
)

// RunState says how a run ended.
type RunState string

const (
	// RunComplete means every step that is on ran to the end.
	RunComplete RunState = "complete"
	// RunStopped means a step was ended by a refusal that applies to the whole run
	// (the warrant ended or was revoked, the tier or an approval does not fit, an
	// audit record could not be written, or a reason the run does not know).
	RunStopped RunState = "stopped"
	// RunCancelled means the context ended.
	RunCancelled RunState = "cancelled"
)

// AuditLine compares, for one kind of ask, what a step asked the prober for with
// what the audit log holds.
type AuditLine struct {
	// Action is the label the log uses for the ask, such as "tcp-banner".
	Action string `json:"action"`
	// Asked is how many times the step called the prober for it. It is counted at
	// the prober's door, not read from the step's own counter.
	Asked int `json:"asked"`
	// Recorded is how many records with that action the log gained during the step,
	// whether the engine allowed or refused the ask.
	Recorded int `json:"recorded"`
	// TurnedAway is how many of the asks ended in a way that can leave no record:
	// the rate limit, a request the transport will not build, a record that could
	// not be written, or the end of the context. Each ask that reached a decision
	// has exactly one record, so Recorded lies between Asked less TurnedAway and Asked.
	TurnedAway int `json:"turned_away"`
}

// AuditCheck is a step's accounting against the audit log.
type AuditCheck struct {
	// Lines has one entry for each kind of ask the step makes, in the order the
	// step makes them.
	Lines []AuditLine `json:"lines"`
	// Rechecks is how many "dns-recheck" records the log gained during the step:
	// answers refused after the ask was decided because they held an address the
	// warrant does not permit. Each belongs to a refused ask.
	Rechecks int `json:"rechecks"`
	// Problems says, in words written here, where the log and the step disagree.
	// It is empty when they agree.
	Problems []string `json:"problems"`
}

// Consistent says the step and the audit log agree.
func (a AuditCheck) Consistent() bool { return len(a.Problems) == 0 }

// StepInfo is what a run keeps about one step apart from what the step found.
type StepInfo struct {
	Name  StepName  `json:"name"`
	State StepState `json:"state"`
	// Why explains every state except StepDone, in words written here.
	Why string `json:"why"`
	// StartedAt and EndedAt are the times the step began and ended, in UTC. They are
	// zero for a step that did not begin.
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at"`
	// Audit compares the step with the audit log. It is empty for a step that did
	// not begin.
	Audit AuditCheck `json:"audit"`
}

// Step is one step of a run with what it found.
type Step[R any] struct {
	StepInfo
	Result R `json:"result"`
}

// Run is the record of one enumeration run: which warrant and run it was, when
// it began and ended, how each of the four steps went and what each found, and
// whether the audit log agrees with what the steps say they asked for.
//
// It holds the four results and text this package wrote, and nothing else: what
// a target said is in it only as the steps keep it, cleaned and bounded.
type Run struct {
	// ID and WarrantID are the run and the warrant the prober was bound to.
	ID        string     `json:"id"`
	WarrantID string     `json:"warrant_id"`
	Tier      authz.Tier `json:"tier"`
	StartedAt time.Time  `json:"started_at"`
	EndedAt   time.Time  `json:"ended_at"`
	State     RunState   `json:"state"`
	// Why says what ended the run, for every state except RunComplete.
	Why      string              `json:"why"`
	Liveness Step[Result]        `json:"liveness"`
	Services Step[ServiceResult] `json:"services"`
	Web      Step[WebResult]     `json:"web"`
	// TLS is what the TLS offers step found out about the servers the services step
	// found open and silent. It reads the services result and nothing of the others.
	TLS Step[OffersResult] `json:"tls"`
	// Records is how many records the audit log holds for the run when it ended,
	// and Unattributed how many of them fall outside every step: written between
	// steps or after the last, by something other than the steps.
	Records      int `json:"records"`
	Unattributed int `json:"unattributed"`
}

// AuditProblems lists everything in which the audit log and the run disagree, the
// step's own first.
func (r Run) AuditProblems() []string {
	var out []string
	for _, s := range []StepInfo{r.Liveness.StepInfo, r.Services.StepInfo, r.Web.StepInfo, r.TLS.StepInfo} {
		for _, p := range s.Audit.Problems {
			out = append(out, string(s.Name)+": "+p)
		}
	}
	if r.Unattributed > 0 {
		out = append(out, fmt.Sprintf("the log holds %d records for this run that no step asked for", r.Unattributed))
	}
	return out
}

// Consistent says the audit log agrees with the run.
func (r Run) Consistent() bool { return len(r.AuditProblems()) == 0 }

// Errors a run reports.
var (
	// ErrRunUsed means the audit log already holds records for the run the prober
	// is bound to. A run id is used once: a second run under it could not be told
	// from the first in the log, and its accounting would be wrong. Nothing was
	// asked.
	ErrRunUsed = errors.New("enum: the audit log already holds records for this run, and a run id is used once")
	// ErrAuditMismatch means the run finished (or stopped) and the audit log
	// disagrees with what the steps asked for. The record comes back with it and
	// says where.
	ErrAuditMismatch = errors.New("enum: the audit log and the run disagree")
)

// RunConfig bounds a whole run: one configuration for each step. Every field
// comes from the settings (see RunConfigFrom). A step whose port list is empty is
// off, and so is the TLS step when no offer is listed.
type RunConfig struct {
	Liveness Config
	Services ServiceConfig
	Web      WebConfig
	TLS      OfferConfig
	// Now stamps the run and its steps. Nil means time.Now. A step with no clock
	// of its own uses this one, so the record has one. It is not what a warrant's
	// window is judged by: the transport has its own clock.
	Now func() time.Time
}

// RunConfigFrom takes the limits of every step from the settings: the names and
// ports from the enumeration settings, and the offers the TLS step may put from
// the TCP settings (tcp.tls_offers).
func RunConfigFrom(e settings.EnumSettings, t settings.TCPSettings) RunConfig {
	return RunConfig{Liveness: ConfigFrom(e), Services: ServiceConfigFrom(e), Web: WebConfigFrom(e), TLS: OfferConfigFrom(e, t)}
}

func (c RunConfig) livenessOn() bool { return len(c.Liveness.Ports) > 0 }
func (c RunConfig) servicesOn() bool { return len(c.Services.Ports) > 0 }
func (c RunConfig) webOn() bool      { return len(c.Web.Endpoints) > 0 }
func (c RunConfig) tlsOn() bool      { return len(c.TLS.Offers) > 0 }

// validate checks every step that is on, before anything is asked, so a bad
// limit in a late step cannot be found only after the early steps have run.
func (c RunConfig) validate() error {
	if c.livenessOn() {
		if err := c.Liveness.validate(); err != nil {
			return err
		}
	}
	if c.servicesOn() {
		if err := c.Services.validate(); err != nil {
			return err
		}
	}
	if c.webOn() {
		if err := c.Web.validate(); err != nil {
			return err
		}
	}
	if c.tlsOn() {
		if err := c.TLS.validate(); err != nil {
			return err
		}
	}
	if !c.livenessOn() && (c.servicesOn() || c.webOn()) {
		return errors.New("enum: no liveness port is listed (enum.liveness_ports) while the service or web step is on: " +
			"they ask only about names a liveness check found answering, so nothing would be asked; " +
			"list a liveness port, or empty the service and web ports as well")
	}
	if !c.servicesOn() && c.tlsOn() {
		return errors.New("enum: no service port is listed (enum.service_ports) while TLS offers are (tcp.tls_offers): " +
			"the offers step asks only about the open ports a service run found, so nothing would be asked; " +
			"list a service port, or empty the list of offers as well")
	}
	return nil
}

// clocked returns the configuration with every step that has no clock using the run's.
func (c RunConfig) clocked() RunConfig {
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Liveness.Now == nil {
		c.Liveness.Now = c.Now
	}
	if c.Services.Now == nil {
		c.Services.Now = c.Now
	}
	if c.Web.Now == nil {
		c.Web.Now = c.Now
	}
	if c.TLS.Now == nil {
		c.TLS.Now = c.Now
	}
	return c
}

// Enumerate runs the four steps of active-safe enumeration over a plan, one
// after another, and returns the record of the run: liveness first, then the
// services and the front pages of the names it found live, and last the TLS
// offers put to the servers the services step found open and silent. The steps
// are sequential, so the rate limits are shared fairly among them. The two that
// follow the liveness check are given its result and read nothing of it but the
// names, their state, their origin and the sources that named them, and the last
// is given the services result as it is and reads of it only what PutOffers does.
//
// The prober is bound to one warrant, one run and one tier before it gets here,
// and the record takes its warrant and its run from the prober, so it cannot name
// another. Nothing here widens a scope, raises a tier or approves anything: every
// lookup, connection and request is still decided and recorded by the engine,
// whatever the plan says.
//
// The record is checked against the audit log. Each step's calls to the prober
// are counted at the prober's door and set beside the records the log gained
// during the step, per kind of ask: each call that reached a decision has one
// record, a call refused after its decision has a second ("dns-recheck"), and a
// call turned away before a decision (the rate limit, a request the transport
// will not build, the end of the context) has none. A disagreement is listed in
// the step's Audit, and in the record, and makes the error wrap ErrAuditMismatch.
// The count of calls the step keeps in its own result is held against the count
// at the door as well. A run id that the log already holds records for is
// refused before anything is asked (ErrRunUsed), because a second run under it
// could not be told from the first.
//
// Every step that is on is checked for valid limits before the first call, and a
// step that is off (an empty port list, or no listed offer) asks nothing. The
// service and web steps ask about names a liveness check found answering, so they
// cannot be on while the liveness check is off, and the TLS step asks about the
// ports a service run found open, so it cannot be on while the services step is off.
//
// When the context ends, or a refusal that applies to the whole run stops a step,
// the record comes back with what the steps found, the step that was cut marked
// as stopped and the steps after it as not run, and the error says why.
func Enumerate(ctx context.Context, p RunProber, audit AuditTally, plan Plan, cfg RunConfig) (Run, error) {
	if p == nil {
		return Run{}, errors.New("enum: a run needs a prober")
	}
	if audit == nil {
		return Run{}, errors.New("enum: a run needs to read the audit log, to check what it asked against what was recorded")
	}
	cfg = cfg.clocked()
	if err := cfg.validate(); err != nil {
		return Run{}, err
	}
	b := p.Binding()
	if strings.TrimSpace(b.WarrantID) == "" || strings.TrimSpace(b.RunID) == "" {
		return Run{}, errors.New("enum: the prober is bound to no warrant or no run")
	}
	// The ids go into the record, the log and every screen that shows them, and the
	// record is kept: an id that is not plain text of a sensible length would make a
	// record that cannot be stored or shown, so the run does not begin.
	if !validID(b.WarrantID) || !validID(b.RunID) {
		return Run{}, fmt.Errorf("enum: the prober is bound to a warrant or run id that is not plain text of at most %d characters (no control characters, no line breaks, no spaces at the ends)", maxIDChars)
	}
	if n := audit.RunTally(b.WarrantID, b.RunID).Total(); n != 0 {
		return Run{}, fmt.Errorf("%w (%d records)", ErrRunUsed, n)
	}

	x := &execution{ctx: ctx, p: p, audit: audit, b: b, now: func() time.Time { return cfg.Now().UTC() }}
	run := Run{ID: b.RunID, WarrantID: b.WarrantID, Tier: b.Tier, StartedAt: x.now()}

	run.Liveness = runStep(x, stepPlan[Result]{
		name: StepLiveness, on: cfg.livenessOn(), off: whyPortsOff,
		doors: []doorSpec{{doorResolve, transport.ActionResolve}, {doorBanner, transport.ActionBanner}},
		run: func(ctx context.Context, d *ledger) (Result, error) {
			return CheckLiveness(ctx, d, plan, cfg.Liveness)
		},
		own: func(r Result) [doorCount]int {
			return [doorCount]int{doorResolve: r.Lookups, doorBanner: r.Contacts}
		},
	})
	run.Services = runStep(x, stepPlan[ServiceResult]{
		name: StepServices, on: cfg.servicesOn(), off: whyPortsOff,
		doors: []doorSpec{{doorBanner, transport.ActionBanner}, {doorHandshake, transport.ActionHandshake}},
		run: func(ctx context.Context, d *ledger) (ServiceResult, error) {
			return DetectServices(ctx, d, run.Liveness.Result, cfg.Services)
		},
		own: func(r ServiceResult) [doorCount]int {
			return [doorCount]int{doorBanner: r.Contacts, doorHandshake: r.Handshakes}
		},
	})
	run.Web = runStep(x, stepPlan[WebResult]{
		name: StepWeb, on: cfg.webOn(), off: whyPortsOff,
		doors: []doorSpec{{doorPage, transport.ActionGet}},
		run: func(ctx context.Context, d *ledger) (WebResult, error) {
			return ReadWeb(ctx, d, run.Liveness.Result, cfg.Web)
		},
		own: func(r WebResult) [doorCount]int { return [doorCount]int{doorPage: r.Requests} },
	})
	run.TLS = runStep(x, stepPlan[OffersResult]{
		name: StepTLS, on: cfg.tlsOn(), off: whyOffersOff,
		doors: []doorSpec{{doorOffer, transport.ActionOffer}},
		run: func(ctx context.Context, d *ledger) (OffersResult, error) {
			return PutOffers(ctx, d, run.Services.Result, cfg.TLS)
		},
		own: func(r OffersResult) [doorCount]int { return [doorCount]int{doorOffer: r.Offers} },
	})

	run.EndedAt = x.now()
	run.Records = audit.RunTally(b.WarrantID, b.RunID).Total()
	run.Unattributed = run.Records - x.accounted
	switch {
	case x.cause == nil:
		run.State = RunComplete
	case ctx.Err() != nil:
		run.State, run.Why = RunCancelled, plain(x.cause.Error())
	default:
		run.State, run.Why = RunStopped, plain(x.cause.Error())
	}

	var errs []error
	if x.cause != nil {
		errs = append(errs, x.cause)
	}
	if problems := run.AuditProblems(); len(problems) > 0 {
		errs = append(errs, fmt.Errorf("%w: %s", ErrAuditMismatch, problems[0]))
	}
	return run, errors.Join(errs...)
}

// execution is the state of one run: what the steps share.
type execution struct {
	ctx   context.Context
	p     doors
	audit AuditTally
	b     transport.Binding
	now   func() time.Time

	// accounted is how many audit records the steps so far account for.
	accounted int
	// cause is what ended the run early: the first step's error. Nil while the run
	// goes on.
	cause error
}

// stepPlan describes one step to runStep.
type stepPlan[R any] struct {
	name StepName
	on   bool
	// off says in words what turns the step off, for the record of a step that is.
	off   string
	doors []doorSpec
	// run makes the step's calls, all through the ledger it is given.
	run func(ctx context.Context, d *ledger) (R, error)
	// own reads from the result how many calls the step says it made at each door.
	own func(R) [doorCount]int
}

// What a step that is off says about why, by what switches it off.
const (
	whyPortsOff  = "turned off in the settings: its port list is empty"
	whyOffersOff = "turned off in the settings: its list of offers is empty (tcp.tls_offers)"
)

// doorSpec pairs a door with the action its records carry.
type doorSpec struct {
	door   door
	action string
}

// runStep runs one step and accounts for it. A step that is off asks nothing, and
// one that follows a step that ended the run is not started.
func runStep[R any](x *execution, sp stepPlan[R]) Step[R] {
	st := Step[R]{StepInfo: StepInfo{Name: sp.name}}
	switch {
	case !sp.on:
		st.State, st.Why = StepOff, sp.off
		return st
	case x.cause != nil:
		st.State, st.Why = StepNotRun, "an earlier step ended the run before this one began"
		return st
	}

	before := x.audit.RunTally(x.b.WarrantID, x.b.RunID)
	led := &ledger{p: x.p}
	st.StartedAt = x.now()
	res, err := sp.run(x.ctx, led)
	st.EndedAt = x.now()
	st.Result = res

	delta := x.audit.RunTally(x.b.WarrantID, x.b.RunID).Since(before)
	x.accounted += delta.Total()
	st.Audit = reconcile(sp.doors, led.counts(), sp.own(res), delta)

	if err != nil {
		st.State, st.Why = StepStopped, plain(err.Error())
		x.cause = fmt.Errorf("the %s step: %w", sp.name, err)
		return st
	}
	st.State = StepDone
	return st
}

// door identifies one of the five ways a step asks the prober for something.
type door int

const (
	doorResolve door = iota
	doorBanner
	doorHandshake
	doorPage
	doorOffer
	doorCount
)

// ledger counts the calls a step makes at the prober's door. It passes every
// call through unchanged, with the arguments it was given, and returns what the
// prober returned: it only counts, so a step cannot tell it from the prober, and
// it cannot ask for anything the step could not.
type ledger struct {
	p doors

	mu sync.Mutex
	c  ledgerCounts
}

// ledgerCounts is what a ledger counted.
type ledgerCounts struct {
	// asked is how many calls were made at each door, and turnedAway how many of
	// those ended in a way that can leave no record.
	asked, turnedAway [doorCount]int
	// refused is how many calls ended in a refusal, at any door.
	refused int
}

func (l *ledger) asking(d door) {
	l.mu.Lock()
	l.c.asked[d]++
	l.mu.Unlock()
}

// answered notes how a call ended.
func (l *ledger) answered(ctx context.Context, d door, err error) {
	if err == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if mayLeaveNoRecord(ctx, err) {
		l.c.turnedAway[d]++
	}
	if errors.Is(err, transport.ErrRefused) {
		l.c.refused++
	}
}

// counts is what the ledger has counted. The steps have all returned by the time
// it is read, which orders it after every ask; the lock keeps a read while asks
// are still in flight safe too.
func (l *ledger) counts() ledgerCounts {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.c
}

func (l *ledger) Resolve(ctx context.Context, host string) (*transport.Resolution, error) {
	l.asking(doorResolve)
	r, err := l.p.Resolve(ctx, host)
	l.answered(ctx, doorResolve, err)
	return r, err
}

func (l *ledger) Banner(ctx context.Context, host string, port int) (*transport.Banner, error) {
	l.asking(doorBanner)
	b, err := l.p.Banner(ctx, host, port)
	l.answered(ctx, doorBanner, err)
	return b, err
}

func (l *ledger) Handshake(ctx context.Context, host string, port int, opts transport.HandshakeOptions) (*transport.Handshake, error) {
	l.asking(doorHandshake)
	h, err := l.p.Handshake(ctx, host, port, opts)
	l.answered(ctx, doorHandshake, err)
	return h, err
}

func (l *ledger) Page(ctx context.Context, host string, port int, secure bool) (*transport.Page, error) {
	l.asking(doorPage)
	pg, err := l.p.Page(ctx, host, port, secure)
	l.answered(ctx, doorPage, err)
	return pg, err
}

func (l *ledger) Offer(ctx context.Context, host string, port int, offer string) (*transport.OfferResult, error) {
	l.asking(doorOffer)
	r, err := l.p.Offer(ctx, host, port, offer)
	l.answered(ctx, doorOffer, err)
	return r, err
}

// mayLeaveNoRecord says whether a call that ended in err can have ended before
// the engine decided it, or without a record of the decision. A call that
// reaches a decision has a record whatever happens after; these are the ways to
// end without one: held back by the rate limit, a request the transport will not
// build, a decision that could not be recorded, or the end of the context. An
// error that is only in one of these classes by being a timeout after the
// decision widens the tolerance and never narrows the check.
func mayLeaveNoRecord(ctx context.Context, err error) bool {
	return errors.Is(err, transport.ErrRateLimited) ||
		errors.Is(err, transport.ErrInvalidRequest) ||
		errors.Is(err, authz.ErrAuditWrite) ||
		ctx.Err() != nil ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded)
}

// reconcile sets what a step asked at each of its doors beside what the audit log
// gained during it. It returns the comparison and every disagreement. It is
// built from numbers and the fixed action labels only, so nothing a target said
// can reach the text of a problem.
func reconcile(specs []doorSpec, c ledgerCounts, own [doorCount]int, delta authz.RunTally) AuditCheck {
	var ac AuditCheck
	known := map[string]bool{authz.ActionDNSRecheck: true}
	for _, sp := range specs {
		known[sp.action] = true
		line := AuditLine{Action: sp.action, Asked: c.asked[sp.door], Recorded: delta.Count(sp.action), TurnedAway: c.turnedAway[sp.door]}
		ac.Lines = append(ac.Lines, line)
		if own[sp.door] != line.Asked {
			ac.Problems = append(ac.Problems, fmt.Sprintf("the step counted %d asks for %s but the prober was called %d times for it",
				own[sp.door], sp.action, line.Asked))
		}
		if line.Recorded > line.Asked {
			ac.Problems = append(ac.Problems, fmt.Sprintf("the log gained %d %s records but the step asked %d times: something else wrote under this run",
				line.Recorded, sp.action, line.Asked))
		}
		if line.Recorded < line.Asked-line.TurnedAway {
			ac.Problems = append(ac.Problems, fmt.Sprintf("the log gained %d %s records for %d asks, of which at most %d can have been turned away before a decision: an ask may have gone out without a record",
				line.Recorded, sp.action, line.Asked, line.TurnedAway))
		}
	}
	ac.Rechecks = delta.Count(authz.ActionDNSRecheck)
	if ac.Rechecks > c.refused {
		ac.Problems = append(ac.Problems, fmt.Sprintf("the log gained %d %s records but only %d asks were refused", ac.Rechecks, authz.ActionDNSRecheck, c.refused))
	}
	for _, a := range delta.Actions() {
		if !known[a] {
			ac.Problems = append(ac.Problems, "the log gained records with the action "+strconv.Quote(plain(a))+", which this step never asks for")
		}
	}
	// A list of disagreements is for a person to read, and the record of the run is
	// kept: it is cut at a fixed length, with the number left out, so a run that
	// the log disagrees with in many ways can still be stored.
	if n := len(ac.Problems); n > maxProblems {
		ac.Problems = append(ac.Problems[:maxProblems-1], fmt.Sprintf("and %d more disagreements", n-maxProblems+1))
	}
	return ac
}

// Bounds on the text of a record that is kept.
const (
	// maxIDChars is the longest warrant or run id a run is made under.
	maxIDChars = 128
	// maxProblems is the most disagreements one step lists, the last of them saying
	// how many more there were. A real step has a handful: each kind of ask can
	// disagree in three ways, and the log has few kinds of action.
	maxProblems = 64
	// maxProblemChars is the longest text of one disagreement: the longest is the
	// one that quotes an action label, which is cleaned and cut at maxWhy and may
	// double in length when quoted.
	maxProblemChars = 1024
)

// validID says whether s is usable as a warrant or run id in a record.
func validID(s string) bool { return s != "" && isPlain(s, maxIDChars, false) }
