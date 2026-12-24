package posture

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/enum"
)

// These tests run the registry over the real engine, a real warrant store and a
// real audit log, so what is counted is what the log says and not what a stand-in
// was told. Nothing here touches a network: a check only reads a record.

type failingSink struct{}

func (failingSink) Write(authz.Record) error { return errors.New("disk full") }

type world struct {
	engine *authz.Engine
	sink   *authz.MemorySink
	log    *authz.AuditLog
	store  authz.Store
}

func newWorld(t *testing.T, tier authz.Tier, scope ...string) *world {
	t.Helper()
	if len(scope) == 0 {
		scope = []string{"*.example.com"}
	}
	store := authz.NewMemoryStore(authz.DefaultLimits())
	err := store.Put(authz.Warrant{
		ID: "w-1", Scope: scope, Tier: tier,
		Authority:   authz.Authority{Holder: "Example Org", Basis: "asset ownership"},
		NotBefore:   base.Add(-time.Hour),
		NotAfter:    base.Add(24 * time.Hour),
		Attestation: authz.Attestation{Statement: "I am authorised", By: "op", At: base.Add(-2 * time.Hour)},
	})
	if err != nil {
		t.Fatal(err)
	}
	sink := &authz.MemorySink{}
	log := authz.NewAuditLog(sink)
	e, err := authz.NewEngine(store, log, authz.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return &world{engine: e, sink: sink, log: log, store: store}
}

func (w *world) registry(t *testing.T, checks ...Check) *Registry {
	t.Helper()
	return newRegistry(t, w.engine, checks...)
}

func (w *world) records(t *testing.T) []authz.Entry {
	t.Helper()
	recs := w.sink.Records()
	if err := authz.VerifyChain(recs); err != nil {
		t.Fatal(err)
	}
	out := make([]authz.Entry, len(recs))
	for i, r := range recs {
		out[i] = r.Entry
	}
	return out
}

func TestEveryCheckLeavesExactlyOneRecordInTheRealAuditLog(t *testing.T) {
	w := newWorld(t, authz.TierActiveSafe)
	a, b, c := newCheck("alpha", enum.StepWeb), newCheck("bravo", enum.StepServices, enum.StepWeb), newCheck("charlie", enum.StepLiveness)
	rep, err := w.registry(t, a, b, c).Run(t.Context(), sampleRun(t))
	if err != nil || states(rep) != "alpha=ran bravo=ran charlie=ran" {
		t.Fatalf("%v %s", err, states(rep))
	}
	recs := w.records(t)
	if len(recs) != 3 {
		t.Fatalf("%d records for three checks: %+v", len(recs), recs)
	}
	for i, want := range []authz.Entry{
		{Target: "alpha", Detail: "reads web of a run of 4 names"},
		{Target: "bravo", Detail: "reads services, web of a run of 4 names"},
		{Target: "charlie", Detail: "reads liveness of a run of 4 names"},
	} {
		want.WarrantID, want.RunID, want.Action, want.Tier, want.Outcome = "w-1", "run-1", "posture-check", "active-safe", authz.OutcomeAllowed
		if recs[i] != want {
			t.Errorf("record %d: %+v, want %+v", i, recs[i], want)
		}
	}
	// The log's count for the run says the same, and a check is not counted as a
	// lookup, a connection or a request.
	tally := w.log.RunTally("w-1", "run-1")
	if tally.Total() != 3 || tally.Count("posture-check") != 3 || tally.CountOutcome("posture-check", authz.OutcomeAllowed) != 3 {
		t.Errorf("tally: %+v", tally)
	}
}

func TestRunningTheChecksAgainAddsOneRecordPerCheckAgain(t *testing.T) {
	w := newWorld(t, authz.TierActiveSafe)
	r := w.registry(t, newCheck("alpha", enum.StepWeb), newCheck("bravo", enum.StepServices))
	for range 3 {
		if _, err := r.Run(t.Context(), sampleRun(t)); err != nil {
			t.Fatal(err)
		}
	}
	if recs := w.records(t); len(recs) != 6 {
		t.Errorf("%d records for three runs of two checks", len(recs))
	}
}

func TestACheckThatWasSkippedLeavesNoRecordBecauseNothingWasAttempted(t *testing.T) {
	w := newWorld(t, authz.TierActiveSafe)
	run := sampleRun(t)
	run.Web = enum.Step[enum.WebResult]{StepInfo: enum.StepInfo{Name: enum.StepWeb, State: enum.StepOff}}
	run.Records -= 4
	rep, err := w.registry(t, newCheck("web-check", enum.StepWeb), newCheck("service-check", enum.StepServices)).Run(t.Context(), run)
	if err != nil || states(rep) != "web-check=skipped service-check=ran" {
		t.Fatalf("%v %s", err, states(rep))
	}
	if recs := w.records(t); len(recs) != 1 || recs[0].Target != "service-check" {
		t.Errorf("records %+v", recs)
	}
}

func TestAWarrantThatDoesNotPermitTheTierRefusesEveryCheckAndEachRefusalIsRecorded(t *testing.T) {
	// A record that names a warrant whose tier is below what the run was made at is
	// not one that warrant produced. Each check is refused for its tier, and none is called.
	w := newWorld(t, authz.TierPassive)
	a, b := newCheck("alpha", enum.StepWeb), newCheck("bravo", enum.StepServices)
	rep, err := w.registry(t, a, b).Run(t.Context(), sampleRun(t))
	if err != nil {
		t.Fatal(err)
	}
	if got := states(rep); got != "alpha=refused bravo=refused" {
		t.Fatalf("got %s", got)
	}
	if a.calls()+b.calls() != 0 {
		t.Error("a check above the warrant's tier was called")
	}
	recs := w.records(t)
	if len(recs) != 2 {
		t.Fatalf("%d records", len(recs))
	}
	for _, r := range recs {
		if r.Outcome != authz.OutcomeRefused || !strings.Contains(r.Reason, "above what the warrant permits") {
			t.Errorf("record %+v", r)
		}
	}
	if why := rep.Results[0].Why; !strings.Contains(why, "above what the warrant permits") {
		t.Errorf("the report says %q", why)
	}
}

func TestARevokedWarrantStopsTheChecksAfterOneRecordedRefusal(t *testing.T) {
	w := newWorld(t, authz.TierActiveSafe)
	if err := w.store.Revoke("w-1", base); err != nil {
		t.Fatal(err)
	}
	a, b, c := newCheck("alpha", enum.StepWeb), newCheck("bravo", enum.StepServices), newCheck("charlie", enum.StepLiveness)
	rep, err := w.registry(t, a, b, c).Run(t.Context(), sampleRun(t))
	if !errors.Is(err, ErrStopped) || !errors.Is(err, authz.ErrNotActive) {
		t.Fatalf("got %v", err)
	}
	if got := states(rep); got != "alpha=refused bravo=not-run charlie=not-run" {
		t.Errorf("got %s", got)
	}
	if recs := w.records(t); len(recs) != 1 || recs[0].Outcome != authz.OutcomeRefused || recs[0].Target != "alpha" {
		t.Errorf("records %+v", recs)
	}
	if a.calls()+b.calls()+c.calls() != 0 {
		t.Error("a check ran under a revoked warrant")
	}
}

func TestAWarrantThatHasEndedDoesNotRunNewChecks(t *testing.T) {
	w := newWorld(t, authz.TierActiveSafe)
	ck := newCheck("alpha", enum.StepWeb)
	late := func() time.Time { return base.Add(48 * time.Hour) }
	r, err := NewRegistry(Config{Decider: w.engine, Limits: testLimits(), Now: late}, ck)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := r.Run(t.Context(), sampleRun(t))
	if !errors.Is(err, authz.ErrNotActive) || rep.Results[0].State != CheckRefused || ck.calls() != 0 {
		t.Errorf("%v %s", err, states(rep))
	}
}

// withName adds a name the liveness step could not find, so the run still holds
// together as a record. The warrant's scope is a different matter.
func withName(t *testing.T, run enum.Run, name string) enum.Run {
	t.Helper()
	run = run.Clone()
	run.Liveness.Result.Hosts = append(run.Liveness.Result.Hosts, enum.Host{Name: name, Origin: enum.OriginWarrant,
		State: enum.StateNoSuchName, Why: "the resolver says the name has no address", CheckedAt: base})
	run.Liveness.Result.Lookups++
	run.Liveness.Audit.Lines[0].Asked++
	run.Liveness.Audit.Lines[0].Recorded++
	run.Services.Result.NotLive++
	run.Web.Result.NotLive++
	run.Records++
	if err := run.Validate(); err != nil {
		t.Fatal(err)
	}
	return run
}

func TestARecordThatHoldsANameTheWarrantDoesNotCoverIsNotReadByAnyCheck(t *testing.T) {
	// Names that look like the warrant's and are not, one at a time, planted in
	// a record that is otherwise fine. The engine refuses the first check, saying
	// which name, and no check is called.
	for _, foreign := range []string{"x.example.net", "example.com", "badexample.com", "a.example.com.evil.example.net", "192.0.2.77"} {
		w := newWorld(t, authz.TierActiveSafe)
		a, b := newCheck("alpha", enum.StepWeb), newCheck("bravo", enum.StepServices)
		rep, err := w.registry(t, a, b).Run(t.Context(), withName(t, sampleRun(t), foreign))
		if !errors.Is(err, authz.ErrOutOfScope) || !errors.Is(err, ErrStopped) {
			t.Errorf("%s: got %v", foreign, err)
			continue
		}
		if got := states(rep); got != "alpha=refused bravo=not-run" {
			t.Errorf("%s: got %s", foreign, got)
		}
		recs := w.records(t)
		if len(recs) != 1 || recs[0].Outcome != authz.OutcomeRefused || !strings.Contains(recs[0].Reason, foreign) {
			t.Errorf("%s: records %+v", foreign, recs)
		}
		if a.calls()+b.calls() != 0 {
			t.Errorf("%s: a check read a record the warrant does not cover", foreign)
		}
	}
}

func TestARecordForAWarrantThatIsNotKnownIsRefusedAndRecorded(t *testing.T) {
	w := newWorld(t, authz.TierActiveSafe)
	run := sampleRun(t)
	run.WarrantID = "no-such-warrant"
	ck := newCheck("alpha", enum.StepWeb)
	rep, err := w.registry(t, ck).Run(t.Context(), run)
	if !errors.Is(err, authz.ErrWarrantNotFound) || rep.Results[0].State != CheckRefused || ck.calls() != 0 {
		t.Errorf("%v %s", err, states(rep))
	}
	if recs := w.records(t); len(recs) != 1 || recs[0].WarrantID != "no-such-warrant" || recs[0].Outcome != authz.OutcomeRefused {
		t.Errorf("records %+v", recs)
	}
}

func TestNoCheckRunsWhenItsDecisionCannotBeRecorded(t *testing.T) {
	w := newWorld(t, authz.TierActiveSafe)
	e, err := authz.NewEngine(w.store, authz.NewAuditLog(failingSink{}), authz.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	a, b := newCheck("alpha", enum.StepWeb), newCheck("bravo", enum.StepServices)
	rep, err := newRegistry(t, e, a, b).Run(t.Context(), sampleRun(t))
	if !errors.Is(err, authz.ErrAuditWrite) || !errors.Is(err, ErrStopped) {
		t.Fatalf("got %v", err)
	}
	if got := states(rep); got != "alpha=refused bravo=not-run" || a.calls()+b.calls() != 0 {
		t.Errorf("%s: a check was called with no record of its decision", got)
	}
}

func TestACheckWithAHostileOutputStillLeavesItsOneRecordAndTheOthersRun(t *testing.T) {
	w := newWorld(t, authz.TierActiveSafe)
	bad := newCheck("bad", enum.StepWeb)
	bad.do = func(enum.Run) (Outcome, error) { panic("nope") }
	good := newCheck("good", enum.StepWeb)
	rep, err := w.registry(t, bad, good).Run(t.Context(), sampleRun(t))
	if err != nil || states(rep) != "bad=failed good=ran" {
		t.Fatalf("%v %s", err, states(rep))
	}
	recs := w.records(t)
	if len(recs) != 2 {
		t.Fatalf("records %+v", recs)
	}
	for _, r := range recs {
		if r.Outcome != authz.OutcomeAllowed {
			t.Errorf("a decision that allowed the check was recorded as %s", r.Outcome)
		}
	}
}

func TestADecisionNeverDependsOnWhatTheCheckLaterReturns(t *testing.T) {
	// The record is written before the check is called, so what the check returns
	// (nothing, an error, a mistake) cannot change it.
	w := newWorld(t, authz.TierActiveSafe)
	var recordsWhenCalled int
	ck := newCheck("alpha", enum.StepWeb)
	ck.do = func(enum.Run) (Outcome, error) {
		recordsWhenCalled = len(w.sink.Records())
		return Outcome{}, errors.New("failed")
	}
	if _, err := w.registry(t, ck).Run(t.Context(), sampleRun(t)); err != nil {
		t.Fatal(err)
	}
	if recordsWhenCalled != 1 {
		t.Errorf("the log held %d records when the check ran, want its own", recordsWhenCalled)
	}
}
