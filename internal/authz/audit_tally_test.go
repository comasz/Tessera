package authz

import (
	"errors"
	"strings"
	"sync"
	"testing"
)

// runEntry is an entry of the kind a request writes: a warrant, a run, an action
// and an outcome.
func runEntry(warrant, run, action, outcome string) Entry {
	return Entry{WarrantID: warrant, RunID: run, Action: action, Target: "www.example.com", Tier: "active-safe", Outcome: outcome}
}

func mustAppend(t *testing.T, l *AuditLog, es ...Entry) {
	t.Helper()
	for _, e := range es {
		if _, err := l.Append(e); err != nil {
			t.Fatal(err)
		}
	}
}

func TestARunThatWroteNothingHasAnEmptyTally(t *testing.T) {
	l := testLog(&MemorySink{})
	mustAppend(t, l, runEntry("w-1", "run-1", "tcp-banner", OutcomeAllowed))
	for _, tc := range [][2]string{{"w-1", "run-2"}, {"w-2", "run-1"}, {"", ""}} {
		got := l.RunTally(tc[0], tc[1])
		if got.Total() != 0 || len(got.Actions()) != 0 || got.Count("tcp-banner") != 0 {
			t.Errorf("tally of %q/%q = %+v, want nothing", tc[0], tc[1], got)
		}
	}
	var zero RunTally
	if zero.Total() != 0 || zero.Count("x") != 0 || zero.CountOutcome("x", OutcomeAllowed) != 0 || len(zero.Actions()) != 0 {
		t.Errorf("the zero tally counts something: %+v", zero)
	}
}

func TestATallyCountsByActionAndOutcome(t *testing.T) {
	l := testLog(&MemorySink{})
	mustAppend(t, l,
		runEntry("w-1", "run-1", "dns-resolve", OutcomeAllowed),
		runEntry("w-1", "run-1", "dns-resolve", OutcomeAllowed),
		runEntry("w-1", "run-1", "dns-resolve", OutcomeRefused),
		runEntry("w-1", "run-1", ActionDNSRecheck, OutcomeRefused),
		runEntry("w-1", "run-1", "tcp-banner", OutcomeAllowed),
	)
	got := l.RunTally("w-1", "run-1")
	if got.Total() != 5 {
		t.Errorf("total = %d, want 5", got.Total())
	}
	for _, tc := range []struct {
		action, outcome string
		any, one        int
	}{
		{"dns-resolve", OutcomeAllowed, 3, 2},
		{"dns-resolve", OutcomeRefused, 3, 1},
		{ActionDNSRecheck, OutcomeRefused, 1, 1},
		{ActionDNSRecheck, OutcomeAllowed, 1, 0},
		{"tcp-banner", OutcomeAllowed, 1, 1},
		{"http-get", OutcomeAllowed, 0, 0},
	} {
		if n := got.Count(tc.action); n != tc.any {
			t.Errorf("Count(%s) = %d, want %d", tc.action, n, tc.any)
		}
		if n := got.CountOutcome(tc.action, tc.outcome); n != tc.one {
			t.Errorf("CountOutcome(%s, %s) = %d, want %d", tc.action, tc.outcome, n, tc.one)
		}
	}
	if a := strings.Join(got.Actions(), ","); a != "dns-recheck,dns-resolve,tcp-banner" {
		t.Errorf("actions = %s, want them sorted and listed once", a)
	}
}

func TestTalliesOfTwoRunsAndTwoWarrantsStayApart(t *testing.T) {
	l := testLog(&MemorySink{})
	mustAppend(t, l,
		runEntry("w-1", "run-1", "tcp-banner", OutcomeAllowed),
		runEntry("w-1", "run-2", "tcp-banner", OutcomeAllowed),
		runEntry("w-1", "run-2", "tcp-banner", OutcomeAllowed),
		runEntry("w-2", "run-1", "tls-handshake", OutcomeAllowed),
	)
	if n := l.RunTally("w-1", "run-1").Total(); n != 1 {
		t.Errorf("w-1/run-1 = %d, want 1", n)
	}
	if n := l.RunTally("w-1", "run-2").Total(); n != 2 {
		t.Errorf("w-1/run-2 = %d, want 2", n)
	}
	// The same run id under another warrant is not the same run.
	if got := l.RunTally("w-2", "run-1"); got.Total() != 1 || got.Count("tcp-banner") != 0 {
		t.Errorf("w-2/run-1 = %+v, want one handshake", got)
	}
}

func TestAnEntryWithNoRunBelongsToNoRun(t *testing.T) {
	l := testLog(&MemorySink{})
	mustAppend(t, l, Entry{WarrantID: "w-1", Action: "warrant-created", Outcome: OutcomeAllowed})
	if n := l.RunTally("w-1", "").Total(); n != 0 {
		t.Errorf("the empty run counts %d records, want none: it is not a run", n)
	}
}

func TestARecordTheSinkDidNotTakeIsNotCounted(t *testing.T) {
	flaky := &flakySink{}
	l := testLog(flaky)
	mustAppend(t, l, runEntry("w-1", "run-1", "tcp-banner", OutcomeAllowed))

	flaky.fail = true
	_, err := l.Append(runEntry("w-1", "run-1", "tcp-banner", OutcomeAllowed))
	if !errors.Is(err, ErrAuditWrite) {
		t.Fatalf("a failed write gave %v, want an error that is ErrAuditWrite", err)
	}
	if n := l.RunTally("w-1", "run-1").Total(); n != 1 {
		t.Errorf("tally = %d after a record that was never stored, want 1", n)
	}

	// The next record is stored and counted, and the chain still verifies.
	flaky.fail = false
	mustAppend(t, l, runEntry("w-1", "run-1", "tcp-banner", OutcomeAllowed))
	if n := l.RunTally("w-1", "run-1").Total(); n != 2 {
		t.Errorf("tally = %d, want 2", n)
	}
	if err := VerifyChain(flaky.Records()); err != nil {
		t.Error(err)
	}
}

// flakySink takes records until told to fail.
type flakySink struct {
	MemorySink
	fail bool
}

func (s *flakySink) Write(r Record) error {
	if s.fail {
		return errors.New("disk full")
	}
	return s.MemorySink.Write(r)
}

func TestAWriteFailureKeepsItsCauseAndSaysSo(t *testing.T) {
	l := testLog(failSink{})
	_, err := l.Append(runEntry("w-1", "run-1", "tcp-banner", OutcomeAllowed))
	if !errors.Is(err, ErrAuditWrite) {
		t.Fatalf("err = %v, want ErrAuditWrite", err)
	}
	if !strings.Contains(err.Error(), "disk full") {
		t.Errorf("err = %q lost the sink's reason", err)
	}
}

func TestAResumedLogCountsTheRecordsItResumedFrom(t *testing.T) {
	first := &MemorySink{}
	l := testLog(first)
	mustAppend(t, l,
		runEntry("w-1", "run-1", "dns-resolve", OutcomeAllowed),
		runEntry("w-1", "run-1", "tcp-banner", OutcomeAllowed),
		runEntry("w-1", "run-2", "tcp-banner", OutcomeAllowed),
	)

	resumed, err := ResumeAuditLog(&MemorySink{}, first.Records())
	if err != nil {
		t.Fatal(err)
	}
	if n := resumed.RunTally("w-1", "run-1").Total(); n != 2 {
		t.Errorf("run-1 after a resume = %d, want 2: a run id that was used before is still used", n)
	}
	mustAppend(t, resumed, runEntry("w-1", "run-1", "tcp-banner", OutcomeAllowed))
	if got := resumed.RunTally("w-1", "run-1"); got.Total() != 3 || got.Count("tcp-banner") != 2 {
		t.Errorf("run-1 = %+v, want the old records and the new one", got)
	}
}

func TestATallyIsACopy(t *testing.T) {
	l := testLog(&MemorySink{})
	mustAppend(t, l, runEntry("w-1", "run-1", "tcp-banner", OutcomeAllowed))
	got := l.RunTally("w-1", "run-1")
	mustAppend(t, l, runEntry("w-1", "run-1", "tcp-banner", OutcomeAllowed))
	if got.Total() != 1 || got.Count("tcp-banner") != 1 {
		t.Errorf("an earlier tally moved to %+v when the log grew", got)
	}
	if l.RunTally("w-1", "run-1").Total() != 2 {
		t.Error("the log lost a record")
	}
	// Changing what a tally was built from cannot reach the log either.
	got.counts[tallyKey{"tcp-banner", OutcomeAllowed}] = 99
	if n := l.RunTally("w-1", "run-1").Count("tcp-banner"); n != 2 {
		t.Errorf("the log counts %d after a tally was edited, want 2", n)
	}
}

func TestTheTallyIsKeptUnderWhatTheLogStored(t *testing.T) {
	// Fields are bounded when they are stored. A run id longer than the bound is
	// stored cut, and is asked for cut: the two meet.
	long := strings.Repeat("r", maxFieldBytes+50)
	l := testLog(&MemorySink{})
	mustAppend(t, l, runEntry("w-1", long, "tcp-banner", OutcomeAllowed))
	if n := l.RunTally("w-1", long).Total(); n != 1 {
		t.Errorf("tally by the long run id = %d, want 1", n)
	}
}

func TestSinceIsWhatWasWrittenBetweenTwoTallies(t *testing.T) {
	l := testLog(&MemorySink{})
	mustAppend(t, l,
		runEntry("w-1", "run-1", "dns-resolve", OutcomeAllowed),
		runEntry("w-1", "run-1", "tcp-banner", OutcomeAllowed),
	)
	before := l.RunTally("w-1", "run-1")
	mustAppend(t, l,
		runEntry("w-1", "run-1", "tcp-banner", OutcomeAllowed),
		runEntry("w-1", "run-1", "tcp-banner", OutcomeRefused),
		runEntry("w-1", "run-1", "tls-handshake", OutcomeAllowed),
	)
	after := l.RunTally("w-1", "run-1")

	d := after.Since(before)
	if d.Total() != 3 {
		t.Errorf("since = %d records, want 3", d.Total())
	}
	if d.Count("dns-resolve") != 0 || d.Count("tcp-banner") != 2 || d.Count("tls-handshake") != 1 {
		t.Errorf("since = %+v", d)
	}
	if d.CountOutcome("tcp-banner", OutcomeRefused) != 1 {
		t.Errorf("since lost an outcome: %+v", d)
	}
	if got := strings.Join(d.Actions(), ","); got != "tcp-banner,tls-handshake" {
		t.Errorf("actions since = %s", got)
	}

	// Nothing written, nothing since; and from nothing it is everything.
	if n := after.Since(after).Total(); n != 0 {
		t.Errorf("since itself = %d, want 0", n)
	}
	if n := after.Since(RunTally{}).Total(); n != 5 {
		t.Errorf("since the zero tally = %d, want 5", n)
	}
	// Tallies taken in the wrong order give less, never a negative number.
	if n := before.Since(after).Total(); n != 0 {
		t.Errorf("since a later tally = %d, want 0", n)
	}
	// The tallies it was taken from are unchanged.
	if after.Total() != 5 || before.Total() != 2 {
		t.Errorf("Since changed its inputs: before %d, after %d", before.Total(), after.Total())
	}
}

func TestTheTallyIsRightWhenManyWritersAppendAtOnce(t *testing.T) {
	m := &MemorySink{}
	l := NewAuditLog(m)
	var wg sync.WaitGroup
	for range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = l.Append(runEntry("w-1", "run-1", "tcp-banner", OutcomeAllowed))
			_ = l.RunTally("w-1", "run-1")
		}()
	}
	wg.Wait()
	if n := l.RunTally("w-1", "run-1").Total(); n != 40 || len(m.Records()) != 40 {
		t.Errorf("tally %d, records %d, want 40 of each", n, len(m.Records()))
	}
}
