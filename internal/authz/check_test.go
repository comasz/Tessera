package authz

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func checkReq(check string, tier Tier, hosts ...string) CheckRequest {
	return CheckRequest{WarrantID: "w-1", RunID: "run-1", Check: check, Tier: tier, Hosts: hosts,
		Detail: "reads the web step"}
}

func TestACheckOverAStoredRunIsDecidedAndRecordedOnce(t *testing.T) {
	e, sink, _, now := sourceEngine(t, []string{"*.example.com", "example.com", "192.0.2.0/28"}, TierActiveSafe)
	req := checkReq("security-headers", TierActiveSafe, "www.example.com", "example.com", "192.0.2.7")
	if err := e.DecideCheck(req, now); err != nil {
		t.Fatal(err)
	}
	recs := sink.Records()
	if len(recs) != 1 {
		t.Fatalf("a check must leave exactly one record, got %d: %+v", len(recs), recs)
	}
	got := recs[0].Entry
	want := Entry{WarrantID: "w-1", RunID: "run-1", Action: "posture-check", Target: "security-headers",
		Tier: "active-safe", Outcome: OutcomeAllowed, Detail: "reads the web step"}
	if got != want {
		t.Errorf("record %+v, want %+v", got, want)
	}
	if err := VerifyChain(recs); err != nil {
		t.Fatal(err)
	}
}

func TestTheTierOfACheckIsHeldAgainstTheWarrantsAndIntrusiveIsNeverGranted(t *testing.T) {
	// Every warrant tier against every check tier, including the ones that are not
	// tiers. Intrusive is refused even by a warrant that permits it, because a check
	// over a record has no approval to show; and a warrant below the tier says so
	// with the tier reason, not the approval one.
	tiers := []Tier{TierPassive, TierActiveSafe, TierIntrusive}
	for _, warrant := range tiers {
		for _, check := range []Tier{0, TierPassive, TierActiveSafe, TierIntrusive, TierIntrusive + 1, -1} {
			e, sink, _, now := sourceEngine(t, []string{"example.com"}, warrant)
			err := e.DecideCheck(checkReq("c", check, "example.com"), now)
			var want error
			switch {
			case !check.Valid():
				want = ErrInvalidTier
			case check > warrant:
				want = ErrTierTooHigh
			case check == TierIntrusive:
				want = ErrNeedsApproval
			}
			if !errors.Is(err, want) || (want == nil && err != nil) {
				t.Errorf("warrant %s, check %s: got %v, want %v", warrant, check, err, want)
			}
			recs := sink.Records()
			if len(recs) != 1 {
				t.Fatalf("warrant %s, check %s: %d records", warrant, check, len(recs))
			}
			if (want == nil) != (recs[0].Entry.Outcome == OutcomeAllowed) || (want != nil && recs[0].Entry.Reason == "") {
				t.Errorf("warrant %s, check %s: record %+v does not say what was decided", warrant, check, recs[0].Entry)
			}
		}
	}
}

func TestACheckRunsOnlyInsideTheWarrantsWindowAndNeverAfterRevocation(t *testing.T) {
	e, sink, w, _ := sourceEngine(t, []string{"example.com"}, TierActiveSafe)
	req := checkReq("c", TierActiveSafe, "example.com")
	cases := []struct {
		name string
		at   time.Time
		want error
	}{
		{"one second before it opens", w.NotBefore.Add(-time.Second), ErrNotActive},
		{"the moment it opens", w.NotBefore, nil},
		{"inside", w.NotBefore.Add(time.Hour), nil},
		{"the last second", w.NotAfter.Add(-time.Second), nil},
		{"the moment it ends", w.NotAfter, ErrNotActive},
		{"long after", w.NotAfter.Add(1000 * time.Hour), ErrNotActive},
	}
	for _, c := range cases {
		if err := e.DecideCheck(req, c.at); !errors.Is(err, c.want) || (c.want == nil && err != nil) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
	if len(sink.Records()) != len(cases) {
		t.Errorf("every decision leaves a record: %d for %d decisions", len(sink.Records()), len(cases))
	}
	if err := e.store.Revoke("w-1", w.NotBefore.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := e.DecideCheck(req, w.NotBefore.Add(3*time.Hour)); !errors.Is(err, ErrNotActive) {
		t.Errorf("a revoked warrant ran a check: %v", err)
	}
	// Before the revocation took effect it still counts.
	if err := e.DecideCheck(req, w.NotBefore.Add(time.Hour)); err != nil {
		t.Errorf("a time before the revocation: %v", err)
	}
}

func TestACheckIsRefusedWholeWhenTheRecordHoldsANameTheWarrantDoesNotCover(t *testing.T) {
	scope := []string{"*.example.com", "app.example.org", "192.0.2.0/30"}
	cases := []struct {
		name  string
		hosts []string
		ok    bool
	}{
		{"none", nil, true},
		{"a wildcard member", []string{"a.example.com"}, true},
		{"the exact name", []string{"app.example.org"}, true},
		{"an address in a range", []string{"192.0.2.3"}, true},
		{"all of them", []string{"a.example.com", "app.example.org", "192.0.2.1"}, true},
		{"the apex of a wildcard", []string{"example.com"}, false},
		{"a sibling of the exact name", []string{"api.example.org"}, false},
		{"a name that only ends the same way", []string{"badexample.com"}, false},
		{"an address past the range", []string{"192.0.2.4"}, false},
		{"another network", []string{"198.51.100.1"}, false},
		{"one bad among good", []string{"a.example.com", "app.example.org", "other.example.net", "192.0.2.1"}, false},
		{"the bad one last", []string{"a.example.com", "x.example.net"}, false},
		{"an empty name", []string{""}, false},
		{"not a name at all", []string{"a.example.com/../x"}, false},
	}
	for _, c := range cases {
		e, sink, _, now := sourceEngine(t, scope, TierActiveSafe)
		err := e.DecideCheck(checkReq("c", TierActiveSafe, c.hosts...), now)
		if c.ok != (err == nil) || (!c.ok && !errors.Is(err, ErrOutOfScope)) {
			t.Errorf("%s: got %v, want ok=%v", c.name, err, c.ok)
		}
		recs := sink.Records()
		if len(recs) != 1 {
			t.Fatalf("%s: %d records", c.name, len(recs))
		}
		if !c.ok && !strings.Contains(recs[0].Entry.Reason, "outside the warrant's scope") {
			t.Errorf("%s: the record does not say why: %q", c.name, recs[0].Entry.Reason)
		}
	}
}

func TestTheRefusalForANameQuotesItAndStaysOnOneLine(t *testing.T) {
	e, sink, _, now := sourceEngine(t, []string{"example.com"}, TierActiveSafe)
	bad := "x.example.net\nSecond line\x1b[31m"
	err := e.DecideCheck(checkReq("c", TierActiveSafe, bad), now)
	if !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("got %v", err)
	}
	if strings.ContainsAny(err.Error(), "\n\x1b") {
		t.Errorf("a name with a line break or an escape reached the error as it was written: %q", err)
	}
	if r := sink.Records()[0].Entry.Reason; strings.ContainsAny(r, "\n\x1b") {
		t.Errorf("and the audit record: %q", r)
	}
}

func TestACheckForAnUnknownWarrantIsRefusedAndRecorded(t *testing.T) {
	e, sink, _, now := sourceEngine(t, []string{"example.com"}, TierActiveSafe)
	req := checkReq("c", TierActiveSafe, "example.com")
	req.WarrantID = "no-such-warrant"
	if err := e.DecideCheck(req, now); !errors.Is(err, ErrWarrantNotFound) {
		t.Fatalf("got %v", err)
	}
	recs := sink.Records()
	if len(recs) != 1 || recs[0].Entry.Outcome != OutcomeRefused || recs[0].Entry.WarrantID != "no-such-warrant" {
		t.Errorf("records %+v", recs)
	}
}

func TestACheckWhoseDecisionCannotBeRecordedDoesNotRun(t *testing.T) {
	st := NewMemoryStore(DefaultLimits())
	w := sampleWarrant("w-1")
	w.Tier = TierActiveSafe
	if err := st.Put(w); err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(st, NewAuditLog(failSink{}), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	err = e.DecideCheck(checkReq("c", TierActiveSafe, "a.example.com"), w.NotBefore.Add(time.Hour))
	if err == nil {
		t.Fatal("a check was allowed with no record of it")
	}
	if !errors.Is(err, ErrAuditWrite) {
		t.Errorf("the refusal should say the record could not be written: %v", err)
	}
}

func TestADecisionForACheckDoesNotCountAsAnotherKindOfAsk(t *testing.T) {
	// The run tally keeps counts per action. A check is its own action, so a run's
	// own accounting of lookups and contacts is not changed by checks read from it.
	e, _, _, now := sourceEngine(t, []string{"example.com"}, TierActiveSafe)
	if err := e.DecideCheck(checkReq("c", TierActiveSafe, "example.com"), now); err != nil {
		t.Fatal(err)
	}
	tally := e.audit.RunTally("w-1", "run-1")
	if tally.Total() != 1 || tally.Count(ActionCheck) != 1 || tally.Count("dns-resolve") != 0 || tally.Count("tcp-banner") != 0 {
		t.Errorf("tally %+v", tally)
	}
}

func TestCheckStoredAnswersTheGateQuestionsInTheOrderCheckDoes(t *testing.T) {
	// A warrant that has ended and a name out of scope and a tier too high all at
	// once: the first reason the gate gives for a request is the first here too, so
	// an operator reads the same story for a check as for a request.
	g, now := testGate(t, TierPassive)
	after := now.Add(100 * time.Hour)
	if err := g.CheckStored(TierActiveSafe, []string{"x.example.net"}, after); !errors.Is(err, ErrNotActive) {
		t.Errorf("window first: %v", err)
	}
	if err := g.CheckStored(TierActiveSafe, []string{"x.example.net"}, now); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("scope before tier: %v", err)
	}
	if err := g.CheckStored(TierActiveSafe, []string{"a.example.com"}, now); !errors.Is(err, ErrTierTooHigh) {
		t.Errorf("tier last: %v", err)
	}
	if err := g.CheckStored(0, []string{"x.example.net"}, after); !errors.Is(err, ErrInvalidTier) {
		t.Errorf("an invalid tier before everything: %v", err)
	}
}
