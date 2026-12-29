package transport_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/discovery"
	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/transport"
)

// These run the three enumeration steps as one run over the real layer, engine
// and audit log, and hold the run's own accounting to what the log really holds.
// Names resolve to documentation addresses, and a connection to one goes to a
// local server standing in for it, or is refused as a closed port is.

func runConfig(f *transport.ProbeFixture, concurrency int) enum.RunConfig {
	c := enum.RunConfigFrom(f.Settings().Enum, f.Settings().TCP)
	// The TLS offers have their own tests (see runConfigWithOffers): here the run is
	// the three steps these tests were written for.
	c.TLS.Offers = nil
	c.Liveness.Concurrency, c.Services.Concurrency, c.Web.Concurrency, c.TLS.Concurrency = concurrency, concurrency, concurrency, concurrency
	// Two ports a step, so a test of the whole run stays short.
	c.Services.Ports = []int{22, 443}
	c.Web.Endpoints = []enum.WebEndpoint{{Port: 443, Secure: true}, {Port: 80}}
	c.Now = func() time.Time { return time.Date(2026, 1, 10, 10, 0, 0, 0, time.UTC) }
	return c
}

// okPage is a web server that answers every request with a plain page.
var okPage = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Server", "example")
	_, _ = w.Write([]byte("hello"))
})

// aSite builds the site most tests here use: www.example.com serves SSH on 22,
// TLS and a page on 443 and a page on 80, api.example.com serves a page on 80
// only, quiet.example.com resolves and listens nowhere, and gone.example.com has
// no address.
func aSite(t *testing.T, o transport.ProbeOptions) *transport.ProbeFixture {
	t.Helper()
	dns := map[string]string{"www.example.com": "192.0.2.10", "api.example.com": "192.0.2.11", "quiet.example.com": "192.0.2.12"}
	f := transport.NewProbeFixture(t, []string{"www.example.com", "api.example.com", "quiet.example.com", "gone.example.com"}, dns, o)
	f.Serve("192.0.2.10:22", "SSH-2.0-synthetic\r\n")
	f.ServeWebTLS("192.0.2.10:443", true, okPage)
	f.ServeWeb("192.0.2.10:80", okPage)
	f.ServeWeb("192.0.2.11:80", okPage)
	return f
}

func fullPlan(t *testing.T) enum.Plan {
	t.Helper()
	return enum.NewPlan(scopeOf(t, "www.example.com", "api.example.com", "quiet.example.com", "gone.example.com"), nil)
}

func byAction(recs []authz.Record) map[string]int {
	out := map[string]int{}
	for _, r := range recs {
		out[r.Entry.Action+"/"+r.Entry.Outcome]++
	}
	return out
}

func TestAWholeRunIsOneRunInTheLogAndTheLogAgreesWithEveryStep(t *testing.T) {
	f := aSite(t, transport.ProbeOptions{})
	run, err := enum.Enumerate(t.Context(), f.Prober(), f.Audit(), fullPlan(t), runConfig(f, 1))
	if err != nil {
		t.Fatal(err)
	}
	if run.State != enum.RunComplete || run.ID != "run-1" || run.WarrantID != "w-1" || run.Tier != authz.TierActiveSafe {
		t.Fatalf("run = %s %s/%s at %s (%s)", run.State, run.WarrantID, run.ID, run.Tier, run.Why)
	}

	// What was found.
	live := run.Liveness.Result
	for name, state := range map[string]enum.State{"www.example.com": enum.StateLive, "api.example.com": enum.StateLive,
		"quiet.example.com": enum.StateNoAnswer, "gone.example.com": enum.StateNoSuchName} {
		if h := hostByName(t, live, name); h.State != state {
			t.Errorf("%s = %s (%s), want %s", name, h.State, h.Why, state)
		}
	}
	if len(run.Services.Result.Hosts) != 2 || len(run.Web.Result.Hosts) != 2 {
		t.Fatalf("services read %d names and web %d, want the 2 that answered", len(run.Services.Result.Hosts), len(run.Web.Result.Hosts))
	}
	www := servicesOf(t, run.Services.Result, "www.example.com")
	if p := servicePort(t, www, 22); p.State != enum.PortOpen || p.Service == nil || p.Service.Banner != "SSH-2.0-synthetic" {
		t.Errorf("www:22 = %+v", p)
	}
	if p := servicePort(t, www, 443); p.State != enum.PortOpen || p.Service == nil || p.Service.TLS == nil {
		t.Errorf("www:443 = %+v", p)
	}
	if run.Web.Result.Count(enum.WebAnswered) != 3 {
		t.Errorf("%d pages answered, want 3 (www on 443 and 80, api on 80)", run.Web.Result.Count(enum.WebAnswered))
	}

	// What it cost, per step, and what the log holds for each.
	for _, c := range []struct {
		name  string
		check enum.AuditCheck
		lines []enum.AuditLine
	}{
		{"liveness", run.Liveness.Audit, []enum.AuditLine{{Action: "dns-resolve", Asked: 4, Recorded: 4}, {Action: "tcp-banner", Asked: 5, Recorded: 5}}},
		{"services", run.Services.Audit, []enum.AuditLine{{Action: "tcp-banner", Asked: 4, Recorded: 4}, {Action: "tls-handshake", Asked: 1, Recorded: 1}}},
		{"web", run.Web.Audit, []enum.AuditLine{{Action: "http-get", Asked: 4, Recorded: 4}}},
	} {
		if fmt.Sprint(c.check.Lines) != fmt.Sprint(c.lines) || c.check.Rechecks != 0 || !c.check.Consistent() {
			t.Errorf("%s audit = %+v, want %+v", c.name, c.check, c.lines)
		}
	}
	got := byAction(f.Records())
	want := map[string]int{"dns-resolve/allowed": 4, "tcp-banner/allowed": 9, "tls-handshake/allowed": 1, "http-get/allowed": 4}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("the log holds %v, want %v", got, want)
	}
	if run.Records != 18 || run.Unattributed != 0 || !run.Consistent() {
		t.Errorf("records %d, unattributed %d, problems %v", run.Records, run.Unattributed, run.AuditProblems())
	}
	if n := f.Audit().RunTally("w-1", "run-1").Total(); n != run.Records {
		t.Errorf("the log tallies %d records for the run, the run says %d", n, run.Records)
	}
	_ = tally(t, f.Records()) // every record carries the warrant, the run and the tier

	// Every ask that was decided reached the dialer once: 5 + 4 + 1 + 4 connections,
	// and the lookups made none.
	if n := len(f.Dials()); n != 14 {
		t.Errorf("%d connections were made, want 14: %v", n, f.Dials())
	}
	// Nothing was sent to a server that spoke first, and no server was sent a byte
	// of anything but a request or a handshake.
	if f.Received("192.0.2.10:22") != 0 {
		t.Errorf("the SSH stand-in was sent %d bytes", f.Received("192.0.2.10:22"))
	}
}

func TestARunIsHeldToItsWarrantWhenTheNamesAreTheOnlyWayInAndOutIsRefused(t *testing.T) {
	// A candidate that claims to be in scope, a name one label off, and one the
	// warrant covers. Only the last is asked about, by any step, and the run's
	// accounting sees records for it alone.
	dns := map[string]string{"www.example.com": "192.0.2.10", "www.example.org": "192.0.2.99", "evilexample.com": "192.0.2.98"}
	f := transport.NewProbeFixture(t, []string{"www.example.com"}, dns, transport.ProbeOptions{})
	f.ServeWeb("192.0.2.10:80", okPage)
	f.ServeWeb("192.0.2.99:80", okPage)
	f.ServeWeb("192.0.2.98:80", okPage)
	plan := enum.NewPlan(scopeOf(t, "www.example.com"), []discovery.Candidate{
		{Name: "www.example.org", Source: discovery.SourceCT, InScope: true},
		{Name: "evilexample.com", Source: discovery.SourceCT, InScope: true},
		{Name: "www.example.com", Source: discovery.SourcePassiveDNS},
	})
	run, err := enum.Enumerate(t.Context(), f.Prober(), f.Audit(), plan, runConfig(f, 1))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range f.Lookups() {
		if l != "www.example.com" {
			t.Errorf("looked up %s, which the warrant does not cover", l)
		}
	}
	for _, d := range f.Dials() {
		if !strings.HasPrefix(d, "192.0.2.10:") {
			t.Errorf("connected to %s", d)
		}
	}
	if run.Liveness.Result.NotInScope != 2 || !run.Consistent() {
		t.Errorf("not in scope %d, problems %v", run.Liveness.Result.NotInScope, run.AuditProblems())
	}
	for _, r := range f.Records() {
		if r.Entry.Target != "www.example.com" {
			t.Errorf("a record about %s", r.Entry.Target)
		}
	}
}

func TestARunWhoseNamesPointAtPrivateSpaceAsksNothingFurtherAndSaysWhy(t *testing.T) {
	dns := map[string]string{"www.example.com": "10.0.0.5", "api.example.com": "169.254.169.254", "quiet.example.com": "192.0.2.12 10.0.0.9"}
	f := transport.NewProbeFixture(t, []string{"www.example.com", "api.example.com", "quiet.example.com"}, dns, transport.ProbeOptions{})
	plan := enum.NewPlan(scopeOf(t, "www.example.com", "api.example.com", "quiet.example.com"), nil)
	run, err := enum.Enumerate(t.Context(), f.Prober(), f.Audit(), plan, runConfig(f, 1))
	if err != nil {
		t.Fatal(err)
	}
	if n := run.Liveness.Result.Count(enum.StateRefused); n != 3 {
		t.Errorf("%d names refused, want 3", n)
	}
	if len(f.Dials()) != 0 {
		t.Errorf("connected to %v", f.Dials())
	}
	if run.Liveness.Audit.Rechecks != 3 || run.Services.Audit.Rechecks != 0 || !run.Consistent() {
		t.Errorf("rechecks %d, problems %v", run.Liveness.Audit.Rechecks, run.AuditProblems())
	}
	// Nothing was live, so the later steps ran over nothing and asked nothing.
	if run.Services.State != enum.StepDone || run.Web.State != enum.StepDone || run.Services.Audit.Lines[0].Asked != 0 {
		t.Errorf("later steps = %+v, %+v", run.Services.StepInfo, run.Web.StepInfo)
	}
	got := byAction(f.Records())
	if got["dns-resolve/allowed"] != 3 || got["dns-recheck/refused"] != 3 || len(got) != 2 {
		t.Errorf("records = %v", got)
	}
}

func TestAnAnswerThatChangesAfterTheLivenessStepIsJudgedAgainByEachLaterStep(t *testing.T) {
	f := transport.NewProbeFixture(t, []string{"www.example.com"}, map[string]string{"www.example.com": "192.0.2.10"}, transport.ProbeOptions{})
	f.Serve("192.0.2.10:443", "hello\r\n") // answers on the first liveness port
	// The lookup for the liveness check and its connection see the real address;
	// every lookup after that is the metadata address.
	f.AnswerBy(func(_ string, n int) string {
		if n <= 2 {
			return "192.0.2.10"
		}
		return "169.254.169.254"
	})
	plan := enum.NewPlan(scopeOf(t, "www.example.com"), nil)
	run, err := enum.Enumerate(t.Context(), f.Prober(), f.Audit(), plan, runConfig(f, 1))
	if err != nil {
		t.Fatal(err)
	}
	if n := run.Liveness.Result.Count(enum.StateLive); n != 1 {
		t.Fatalf("%d names live, want 1", n)
	}
	// The services step's connections and the web step's requests were refused on
	// the changed answer, each with its record and its recheck, and nothing was dialled.
	if n := len(f.Dials()); n != 1 {
		t.Errorf("%d connections, want only the liveness one: %v", n, f.Dials())
	}
	if run.Services.Result.Count(enum.PortRefused) != 1 || run.Web.Result.Count(enum.WebRefused) != 1 {
		t.Errorf("refused ports %d, refused pages %d, want 1 and 1 (a refusal about the name ends the name)",
			run.Services.Result.Count(enum.PortRefused), run.Web.Result.Count(enum.WebRefused))
	}
	if run.Services.Audit.Rechecks != 1 || run.Web.Audit.Rechecks != 1 || !run.Consistent() {
		t.Errorf("rechecks %d and %d, problems %v", run.Services.Audit.Rechecks, run.Web.Audit.Rechecks, run.AuditProblems())
	}
	if run.State != enum.RunComplete {
		t.Errorf("state = %s: a refusal about one name leaves the run going", run.State)
	}
}

func TestAWarrantRevokedInTheMiddleOfARunStopsTheStepAndSkipsTheRest(t *testing.T) {
	f := aSite(t, transport.ProbeOptions{})
	// The hook sees the connections that reach a server: two in the liveness step
	// (api on 80, www on 443), then www on 22 in the services step, which reads
	// api first (nothing listens there) and www last. The warrant is revoked right
	// after that one, so the next decision, www on 443, is refused. A third port
	// is listed so that the step has work left when it stops.
	var reached atomic.Int64
	f.OnDial(func(string) {
		if reached.Add(1) == 3 {
			f.Revoke()
		}
	})
	cfg := runConfig(f, 1)
	cfg.Services.Ports = []int{22, 443, 8443}
	run, err := enum.Enumerate(t.Context(), f.Prober(), f.Audit(), fullPlan(t), cfg)
	if !errors.Is(err, transport.ErrRefused) || !errors.Is(err, authz.ErrNotActive) || errors.Is(err, enum.ErrAuditMismatch) {
		t.Fatalf("err = %v, want a refusal because the warrant is not active, and no mismatch", err)
	}
	if run.State != enum.RunStopped || !strings.Contains(run.Why, "not active") {
		t.Errorf("state = %s (%s)", run.State, run.Why)
	}
	if run.Liveness.State != enum.StepDone || run.Services.State != enum.StepStopped || run.Web.State != enum.StepNotRun {
		t.Errorf("steps = %s %s %s", run.Liveness.State, run.Services.State, run.Web.State)
	}
	if run.Services.Result.Count(enum.PortNotChecked) == 0 {
		t.Errorf("a stopped step claims to have reached every port")
	}
	if !run.Consistent() {
		t.Errorf("the refusal that stopped the run has its record, so the run agrees with the log: %v", run.AuditProblems())
	}
	// Every connection attempt has an allowed decision before it, and the refusal
	// that stopped the run is the last record: nothing was attempted after it.
	recs := f.Records()
	opened := 0
	for _, r := range recs {
		if r.Entry.Action != "dns-resolve" && r.Entry.Outcome == authz.OutcomeAllowed {
			opened++
		}
	}
	if n := len(f.Dials()); n != opened {
		t.Errorf("%d connection attempts for %d allowed decisions that open one", n, opened)
	}
	if last := recs[len(recs)-1].Entry; last.Outcome != authz.OutcomeRefused || last.Action != "tcp-banner" || last.Target != "www.example.com" {
		t.Errorf("the last record is %+v, want the refused banner that stopped the run", last)
	}
	if got := byAction(recs); got["tcp-banner/refused"] != 1 {
		t.Errorf("records = %v, want one refused banner", got)
	}
}

func TestARunThatCannotWriteItsRecordStopsAndNothingGoesOutWithoutOne(t *testing.T) {
	stopAfter := 9
	f := aSite(t, transport.ProbeOptions{AuditStopsAfter: &stopAfter})
	run, err := enum.Enumerate(t.Context(), f.Prober(), f.Audit(), fullPlan(t), runConfig(f, 1))
	if !errors.Is(err, transport.ErrRefused) || !errors.Is(err, authz.ErrAuditWrite) {
		t.Fatalf("err = %v, want a refusal because the record could not be written", err)
	}
	if errors.Is(err, enum.ErrAuditMismatch) {
		t.Errorf("err = %v: an ask that could not be recorded was refused, which is what the log should show", err)
	}
	if run.State != enum.RunStopped || run.Records != 9 {
		t.Errorf("state %s with %d records, want stopped with 9", run.State, run.Records)
	}
	recs := f.Records()
	if len(recs) != 9 {
		t.Fatalf("the log holds %d records, want the 9 it could take", len(recs))
	}
	// Every connection that was made has a stored record of an allowed decision
	// before it: no connection without a record.
	dials := 0
	for _, r := range recs {
		if r.Entry.Action != "dns-resolve" && r.Entry.Outcome == authz.OutcomeAllowed {
			dials++
		}
	}
	if n := len(f.Dials()); n != dials {
		t.Errorf("%d connections for %d stored allowed decisions that open one", n, dials)
	}
	if !run.Consistent() {
		t.Errorf("problems: %v", run.AuditProblems())
	}
	// The ask that could not be recorded is the one the run counted as turned away.
	turned := 0
	for _, s := range []enum.AuditCheck{run.Liveness.Audit, run.Services.Audit, run.Web.Audit} {
		for _, l := range s.Lines {
			turned += l.TurnedAway
		}
	}
	if turned != 1 {
		t.Errorf("%d asks counted as turned away, want the 1 that could not be recorded", turned)
	}
}

func TestACancelledRunIsStillOneThatAgreesWithTheLog(t *testing.T) {
	f := aSite(t, transport.ProbeOptions{})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// The fourth connection that reaches a server is the services step's second,
	// www on 443. A third port is listed so that the step has work left.
	var reached atomic.Int64
	f.OnDial(func(string) {
		if reached.Add(1) == 4 {
			cancel()
		}
	})
	cfg := runConfig(f, 1)
	cfg.Services.Ports = []int{22, 443, 8443}
	run, err := enum.Enumerate(ctx, f.Prober(), f.Audit(), fullPlan(t), cfg)
	if !errors.Is(err, context.Canceled) || errors.Is(err, enum.ErrAuditMismatch) {
		t.Fatalf("err = %v, want the context's error and no mismatch", err)
	}
	if run.State != enum.RunCancelled || run.Liveness.State != enum.StepDone || run.Services.State != enum.StepStopped || run.Web.State != enum.StepNotRun {
		t.Errorf("run %s, steps %s %s %s", run.State, run.Liveness.State, run.Services.State, run.Web.State)
	}
	if !run.Consistent() || run.Records != len(f.Records()) {
		t.Errorf("records %d of %d, problems %v", run.Records, len(f.Records()), run.AuditProblems())
	}
}

func TestARunIdIsUsedOnceAndASecondRunHasItsOwnAccounting(t *testing.T) {
	f := aSite(t, transport.ProbeOptions{})
	plan := fullPlan(t)
	first, err := enum.Enumerate(t.Context(), f.Prober(), f.Audit(), plan, runConfig(f, 1))
	if err != nil {
		t.Fatal(err)
	}
	dials, records := len(f.Dials()), len(f.Records())

	// The same run id again: refused before anything is asked.
	if _, err := enum.Enumerate(t.Context(), f.Prober(), f.Audit(), plan, runConfig(f, 1)); !errors.Is(err, enum.ErrRunUsed) {
		t.Fatalf("err = %v, want ErrRunUsed", err)
	}
	if len(f.Dials()) != dials || len(f.Records()) != records {
		t.Errorf("the refused run made %d connections and %d records", len(f.Dials())-dials, len(f.Records())-records)
	}

	// Another run id is another run, with its own count, and the first is untouched.
	second, err := enum.Enumerate(t.Context(), f.ProberForRun("run-2"), f.Audit(), plan, runConfig(f, 1))
	if err != nil {
		t.Fatal(err)
	}
	if second.ID != "run-2" || second.Records != first.Records || !second.Consistent() {
		t.Errorf("second run = %s with %d records, problems %v", second.ID, second.Records, second.AuditProblems())
	}
	if a, b := f.Audit().RunTally("w-1", "run-1").Total(), f.Audit().RunTally("w-1", "run-2").Total(); a != first.Records || b != second.Records {
		t.Errorf("the log tallies %d and %d, want %d and %d", a, b, first.Records, second.Records)
	}
	if len(f.Records()) != first.Records+second.Records {
		t.Errorf("the log holds %d records, want %d", len(f.Records()), first.Records+second.Records)
	}
}

func TestManyNamesAtOnceKeepOneVerifiableChainAndAnExactAccounting(t *testing.T) {
	dns := map[string]string{}
	var scope []string
	for i := range 12 {
		name := fmt.Sprintf("h%02d.example.com", i)
		dns[name] = fmt.Sprintf("192.0.2.%d", 20+i)
		scope = append(scope, name)
	}
	f := transport.NewProbeFixture(t, scope, dns, transport.ProbeOptions{})
	for i := range 12 {
		f.ServeWeb(fmt.Sprintf("192.0.2.%d:80", 20+i), okPage)
	}
	run, err := enum.Enumerate(t.Context(), f.Prober(), f.Audit(), enum.NewPlan(scopeOf(t, scope...), nil), runConfig(f, 4))
	if err != nil {
		t.Fatal(err)
	}
	if !run.Consistent() || run.Records != len(f.Records()) {
		t.Errorf("records %d of %d, problems %v", run.Records, len(f.Records()), run.AuditProblems())
	}
	// 12 lookups, 24 liveness banners (443 refused, then 80), 24 service banners
	// (22 and 443 both refused) and 24 pages (443 refused, then 80 answered).
	got := byAction(f.Records())
	want := map[string]int{"dns-resolve/allowed": 12, "tcp-banner/allowed": 48, "http-get/allowed": 24}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("the log holds %v, want %v", got, want)
	}
}
