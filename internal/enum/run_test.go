package enum

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/discovery"
	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

// auditedProber stands in for the transport's prober and writes to a real audit
// log the way the transport does: one record for each call that reaches a
// decision, a second one when an answer is refused after it, and none for a call
// that is turned away first. A test breaks that contract by setting records, and
// the run's accounting has to notice.
type auditedProber struct {
	*fakeProber
	t    testing.TB
	log  *authz.AuditLog
	bind transport.Binding
	// records says what the log gets for a call that ended in err. Nil means what
	// the transport writes.
	records func(ctx context.Context, c call, err error) []authz.Entry
}

var doorActions = map[string]string{
	"resolve":   transport.ActionResolve,
	"banner":    transport.ActionBanner,
	"handshake": transport.ActionHandshake,
	"page":      transport.ActionGet,
	"offer":     transport.ActionOffer,
}

func (a *auditedProber) Binding() transport.Binding { return a.bind }

func (a *auditedProber) entry(c call, action, outcome, reason string) authz.Entry {
	return authz.Entry{
		WarrantID: a.bind.WarrantID, RunID: a.bind.RunID, Action: action, Target: c.host,
		Tier: a.bind.Tier.String(), Outcome: outcome, Reason: reason,
	}
}

// contract is what the transport writes for a call.
func (a *auditedProber) contract(ctx context.Context, c call, err error) []authz.Entry {
	action := doorActions[c.kind]
	switch {
	case err == nil:
		return []authz.Entry{a.entry(c, action, authz.OutcomeAllowed, "")}
	case ctx.Err() != nil, errors.Is(err, transport.ErrInvalidRequest), errors.Is(err, transport.ErrRateLimited),
		errors.Is(err, authz.ErrAuditWrite):
		return nil
	case errors.Is(err, authz.ErrAddressNotPermitted):
		return []authz.Entry{
			a.entry(c, action, authz.OutcomeAllowed, ""),
			a.entry(c, authz.ActionDNSRecheck, authz.OutcomeRefused, "the resolved addresses are not permitted"),
		}
	case errors.Is(err, transport.ErrRefused):
		return []authz.Entry{a.entry(c, action, authz.OutcomeRefused, "refused")}
	}
	return []authz.Entry{a.entry(c, action, authz.OutcomeAllowed, "")}
}

func (a *auditedProber) write(ctx context.Context, c call, err error) {
	fn := a.records
	if fn == nil {
		fn = a.contract
	}
	for _, e := range fn(ctx, c, err) {
		if _, werr := a.log.Append(e); werr != nil {
			a.t.Errorf("the test's audit log refused a record: %v", werr)
		}
	}
}

func (a *auditedProber) Resolve(ctx context.Context, host string) (*transport.Resolution, error) {
	r, err := a.fakeProber.Resolve(ctx, host)
	a.write(ctx, call{kind: "resolve", host: host}, err)
	return r, err
}

func (a *auditedProber) Banner(ctx context.Context, host string, port int) (*transport.Banner, error) {
	b, err := a.fakeProber.Banner(ctx, host, port)
	a.write(ctx, call{kind: "banner", host: host, port: port}, err)
	return b, err
}

func (a *auditedProber) Handshake(ctx context.Context, host string, port int, opts transport.HandshakeOptions) (*transport.Handshake, error) {
	h, err := a.fakeProber.Handshake(ctx, host, port, opts)
	a.write(ctx, call{kind: "handshake", host: host, port: port, opts: opts}, err)
	return h, err
}

func (a *auditedProber) Page(ctx context.Context, host string, port int, secure bool) (*transport.Page, error) {
	p, err := a.fakeProber.Page(ctx, host, port, secure)
	a.write(ctx, call{kind: "page", host: host, port: port, secure: secure}, err)
	return p, err
}

func (a *auditedProber) Offer(ctx context.Context, host string, port int, offer string) (*transport.OfferResult, error) {
	r, err := a.fakeProber.Offer(ctx, host, port, offer)
	a.write(ctx, call{kind: "offer", host: host, port: port, offer: offer}, err)
	return r, err
}

// runEnv is a prober, its audit log and a run's configuration.
type runEnv struct {
	t    testing.TB
	sink *authz.MemorySink
	log  *authz.AuditLog
	p    *auditedProber
}

func newRunEnv(t testing.TB) *runEnv {
	t.Helper()
	sink := &authz.MemorySink{}
	log := authz.NewAuditLog(sink)
	return &runEnv{t: t, sink: sink, log: log, p: &auditedProber{
		fakeProber: &fakeProber{}, t: t, log: log,
		bind: transport.Binding{WarrantID: "w-1", RunID: "run-1", Tier: authz.TierActiveSafe},
	}}
}

// aSite makes a.example.com a live server on 443 that serves its front page on
// 443 and 80, and leaves b.example.com resolving with nothing listening.
func (e *runEnv) aSite() *runEnv {
	e.p.banner = func(_ context.Context, host string, port int) (*transport.Banner, error) {
		if host == "a.example.com" && port == 443 {
			return &transport.Banner{Addr: docAddr, Port: 443}, nil
		}
		return nil, errConnRefused
	}
	e.p.page = func(_ context.Context, host string, port int, secure bool) (*transport.Page, error) {
		if host != "a.example.com" {
			return nil, errNoConnection
		}
		pg := ok(map[string][]string{"Server": {"example"}})
		pg.Port, pg.Secure = port, secure
		return pg, nil
	}
	return e
}

func (e *runEnv) enumerate(ctx context.Context, plan Plan, cfg RunConfig) (Run, error) {
	return Enumerate(ctx, e.p, e.log, plan, cfg)
}

func runCfg() RunConfig {
	return RunConfig{
		Liveness: config(443, 80), Services: serviceCfg(443), Web: webCfg(),
		Now: func() time.Time { return fixedNow },
	}
}

// sequence writes the calls the prober was asked for, in order.
func sequence(cs []call) string {
	out := make([]string, len(cs))
	for i, c := range cs {
		switch c.kind {
		case "resolve":
			out[i] = "resolve " + c.host
		case "page":
			scheme := "http"
			if c.secure {
				scheme = "https"
			}
			out[i] = fmt.Sprintf("page %s://%s:%d", scheme, c.host, c.port)
		case "offer":
			out[i] = fmt.Sprintf("offer %s:%d %s", c.host, c.port, c.offer)
		default:
			out[i] = fmt.Sprintf("%s %s:%d", c.kind, c.host, c.port)
		}
	}
	return strings.Join(out, "; ")
}

func lineOf(t *testing.T, ac AuditCheck, action string) AuditLine {
	t.Helper()
	for _, l := range ac.Lines {
		if l.Action == action {
			return l
		}
	}
	t.Fatalf("no audit line for %s in %+v", action, ac.Lines)
	return AuditLine{}
}

func problemsOf(r Run) string { return strings.Join(r.AuditProblems(), " | ") }

func TestARunTakesTheThreeStepsInOrderAndAccountsForEachAgainstTheLog(t *testing.T) {
	e := newRunEnv(t).aSite()
	plan := planOf("a.example.com", "b.example.com")
	run, err := e.enumerate(t.Context(), plan, runCfg())
	if err != nil {
		t.Fatal(err)
	}

	if run.State != RunComplete || run.Why != "" {
		t.Errorf("state = %s (%s), want complete", run.State, run.Why)
	}
	if run.ID != "run-1" || run.WarrantID != "w-1" || run.Tier != authz.TierActiveSafe {
		t.Errorf("run = %s under %s at %s", run.ID, run.WarrantID, run.Tier)
	}
	if !run.StartedAt.Equal(fixedNow) || !run.EndedAt.Equal(fixedNow) || run.StartedAt.Location() != time.UTC {
		t.Errorf("times = %v and %v, want the clock's, in UTC", run.StartedAt, run.EndedAt)
	}
	for _, s := range []StepInfo{run.Liveness.StepInfo, run.Services.StepInfo, run.Web.StepInfo} {
		if s.State != StepDone || s.Why != "" || !s.StartedAt.Equal(fixedNow) || !s.EndedAt.Equal(fixedNow) {
			t.Errorf("step %s = %+v, want done and timed", s.Name, s)
		}
	}
	if run.Liveness.Name != StepLiveness || run.Services.Name != StepServices || run.Web.Name != StepWeb {
		t.Errorf("step names = %s, %s, %s", run.Liveness.Name, run.Services.Name, run.Web.Name)
	}

	// One step after another, each over what the one before found: a.example.com
	// answered, b.example.com did not, and only a is asked about after liveness.
	want := "resolve a.example.com; banner a.example.com:443; " +
		"resolve b.example.com; banner b.example.com:443; banner b.example.com:80; " +
		"banner a.example.com:443; handshake a.example.com:443; " +
		"page https://a.example.com:443; page http://a.example.com:80"
	if got := sequence(e.p.all()); got != want {
		t.Errorf("calls =\n  %s\nwant\n  %s", got, want)
	}

	// The record agrees with the log, step by step and kind of ask by kind of ask.
	for _, c := range []struct {
		name  string
		check AuditCheck
		want  []AuditLine
	}{
		{"liveness", run.Liveness.Audit, []AuditLine{{"dns-resolve", 2, 2, 0}, {"tcp-banner", 3, 3, 0}}},
		{"services", run.Services.Audit, []AuditLine{{"tcp-banner", 1, 1, 0}, {"tls-handshake", 1, 1, 0}}},
		{"web", run.Web.Audit, []AuditLine{{"http-get", 2, 2, 0}}},
	} {
		if !reflect.DeepEqual(c.check.Lines, c.want) || c.check.Rechecks != 0 || !c.check.Consistent() {
			t.Errorf("%s audit = %+v, want lines %+v", c.name, c.check, c.want)
		}
	}
	if run.Records != 9 || run.Unattributed != 0 || !run.Consistent() || len(run.AuditProblems()) != 0 {
		t.Errorf("records %d, unattributed %d, problems %s", run.Records, run.Unattributed, problemsOf(run))
	}
	if n := len(e.sink.Records()); n != 9 {
		t.Errorf("the log holds %d records, want 9", n)
	}
	if err := authz.VerifyChain(e.sink.Records()); err != nil {
		t.Error(err)
	}
	if h := run.Liveness.Result.Count(StateLive); h != 1 || run.Services.Result.Count(PortOpen) != 1 || run.Web.Result.Count(WebAnswered) != 2 {
		t.Errorf("found %d live, %d open, %d answered", h, run.Services.Result.Count(PortOpen), run.Web.Result.Count(WebAnswered))
	}
}

func TestTheStepsOfARunFindWhatTheyFindOnTheirOwn(t *testing.T) {
	// Running the three steps one by one over the same site gives exactly what a
	// run keeps: the run adds a record around the steps and changes nothing in them.
	plan := planOf("a.example.com", "b.example.com")
	cfg := runCfg()
	run, err := newRunEnv(t).aSite().enumerate(t.Context(), plan, cfg)
	if err != nil {
		t.Fatal(err)
	}

	alone := newRunEnv(t).aSite()
	live, err := CheckLiveness(t.Context(), alone.p, plan, cfg.Liveness)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := DetectServices(t.Context(), alone.p, live, cfg.Services)
	if err != nil {
		t.Fatal(err)
	}
	web, err := ReadWeb(t.Context(), alone.p, live, cfg.Web)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(run.Liveness.Result, live) {
		t.Errorf("liveness = %+v, alone %+v", run.Liveness.Result, live)
	}
	if !reflect.DeepEqual(run.Services.Result, svc) {
		t.Errorf("services = %+v, alone %+v", run.Services.Result, svc)
	}
	if !reflect.DeepEqual(run.Web.Result, web) {
		t.Errorf("web = %+v, alone %+v", run.Web.Result, web)
	}
}

func TestOnlyNamesFoundLiveAreAskedAboutAfterLivenessAndAlwaysByName(t *testing.T) {
	e := newRunEnv(t).aSite()
	if _, err := e.enumerate(t.Context(), planOf("b.example.com", "a.example.com", "c.example.com"), runCfg()); err != nil {
		t.Fatal(err)
	}
	for _, c := range e.p.all() {
		if c.kind == "handshake" || c.kind == "page" {
			if c.host != "a.example.com" {
				t.Errorf("%s asked about %s, which did not answer", c.kind, c.host)
			}
		}
		if _, err := netip.ParseAddr(c.host); err == nil {
			t.Errorf("%s asked about the address %s: every ask is for a name", c.kind, c.host)
		}
	}
	// The liveness step reported an address for each name, and no step used it.
	for _, h := range e.p.kinds("resolve") {
		if h.host == docAddr.String() {
			t.Errorf("a lookup was made for the reported address")
		}
	}
}

func TestAStepThatIsOffAsksNothingAndSaysSo(t *testing.T) {
	e := newRunEnv(t).aSite()
	cfg := runCfg()
	cfg.Services.Ports = nil
	cfg.Web.Endpoints = nil
	run, err := e.enumerate(t.Context(), planOf("a.example.com"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if run.State != RunComplete || run.Liveness.State != StepDone {
		t.Fatalf("run %s, liveness %s", run.State, run.Liveness.State)
	}
	for _, s := range []StepInfo{run.Services.StepInfo, run.Web.StepInfo} {
		if s.State != StepOff || !strings.Contains(s.Why, "port list is empty") || !s.StartedAt.IsZero() || !s.EndedAt.IsZero() ||
			len(s.Audit.Lines) != 0 || !s.Audit.Consistent() {
			t.Errorf("step %s = %+v, want off and empty", s.Name, s)
		}
	}
	if len(e.p.kinds("handshake")) != 0 || len(e.p.kinds("page")) != 0 {
		t.Errorf("an off step asked: %s", sequence(e.p.all()))
	}
	if run.Services.Result.Hosts != nil || run.Web.Result.Hosts != nil {
		t.Error("an off step has a result")
	}

	// One step off does not turn the others off.
	e = newRunEnv(t).aSite()
	cfg = runCfg()
	cfg.Services.Ports = nil
	run, err = e.enumerate(t.Context(), planOf("a.example.com"), cfg)
	if err != nil || run.Services.State != StepOff || run.Web.State != StepDone || run.Web.Result.Count(WebAnswered) != 2 {
		t.Errorf("web after an off services step: %v, %+v", err, run.Web.StepInfo)
	}
}

func TestARunWithEveryStepOffAsksNothingAndIsStillARun(t *testing.T) {
	e := newRunEnv(t).aSite()
	cfg := runCfg()
	cfg.Liveness.Ports, cfg.Services.Ports, cfg.Web.Endpoints = nil, nil, nil
	run, err := e.enumerate(t.Context(), planOf("a.example.com"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if run.State != RunComplete || run.Liveness.State != StepOff || run.Services.State != StepOff || run.Web.State != StepOff {
		t.Errorf("run = %+v", run)
	}
	if len(e.p.all()) != 0 || len(e.sink.Records()) != 0 || run.Records != 0 || !run.Consistent() {
		t.Errorf("an empty run asked %d times and wrote %d records", len(e.p.all()), len(e.sink.Records()))
	}
	if !run.StartedAt.Equal(fixedNow) {
		t.Errorf("an empty run has no time")
	}
}

func TestTheServiceAndWebStepsCannotBeOnWhileLivenessIsOff(t *testing.T) {
	for name, edit := range map[string]func(*RunConfig){
		"services only": func(c *RunConfig) { c.Web.Endpoints = nil },
		"web only":      func(c *RunConfig) { c.Services.Ports = nil },
		"both":          func(*RunConfig) {},
	} {
		t.Run(name, func(t *testing.T) {
			e := newRunEnv(t).aSite()
			cfg := runCfg()
			cfg.Liveness.Ports = nil
			edit(&cfg)
			run, err := e.enumerate(t.Context(), planOf("a.example.com"), cfg)
			if err == nil || !strings.Contains(err.Error(), "enum.liveness_ports") {
				t.Fatalf("err = %v, want a refusal that names enum.liveness_ports", err)
			}
			if !reflect.DeepEqual(run, Run{}) || len(e.p.all()) != 0 || len(e.sink.Records()) != 0 {
				t.Errorf("something was asked or kept: %d calls, %d records, run %+v", len(e.p.all()), len(e.sink.Records()), run.State)
			}
		})
	}
}

func TestABadLimitInALateStepIsFoundBeforeTheFirstAsk(t *testing.T) {
	for name, edit := range map[string]func(*RunConfig){
		"liveness":      func(c *RunConfig) { c.Liveness.MaxHosts = 0 },
		"services":      func(c *RunConfig) { c.Services.MaxBannerChars = 0 },
		"web":           func(c *RunConfig) { c.Web.MaxHeaderChars = 0 },
		"web port":      func(c *RunConfig) { c.Web.Endpoints = []WebEndpoint{{Port: 0}} },
		"service ports": func(c *RunConfig) { c.Services.Ports = []int{443, 443} },
	} {
		t.Run(name, func(t *testing.T) {
			e := newRunEnv(t).aSite()
			cfg := runCfg()
			edit(&cfg)
			run, err := e.enumerate(t.Context(), planOf("a.example.com"), cfg)
			if err == nil {
				t.Fatal("a bad limit was accepted")
			}
			if len(e.p.all()) != 0 || len(e.sink.Records()) != 0 || !reflect.DeepEqual(run, Run{}) {
				t.Errorf("the run began before its limits were checked: %s", sequence(e.p.all()))
			}
		})
	}
}

func TestTheRecordTakesItsWarrantRunAndTierFromTheProber(t *testing.T) {
	e := newRunEnv(t).aSite()
	e.p.bind = transport.Binding{WarrantID: "w-7", RunID: "run-7", Tier: authz.TierIntrusive}
	run, err := e.enumerate(t.Context(), planOf("a.example.com"), runCfg())
	if err != nil {
		t.Fatal(err)
	}
	if run.WarrantID != "w-7" || run.ID != "run-7" || run.Tier != authz.TierIntrusive {
		t.Errorf("run = %s/%s at %s", run.WarrantID, run.ID, run.Tier)
	}
	if n := e.log.RunTally("w-7", "run-7").Total(); n != run.Records || n == 0 {
		t.Errorf("the log holds %d records for w-7/run-7, the run says %d", n, run.Records)
	}
	if n := e.log.RunTally("w-1", "run-1").Total(); n != 0 {
		t.Errorf("the log holds %d records for another run", n)
	}
}

func TestAProberBoundToNoWarrantOrNoRunIsRefusedBeforeAnything(t *testing.T) {
	for name, b := range map[string]transport.Binding{
		"no warrant":         {RunID: "run-1", Tier: authz.TierActiveSafe},
		"no run":             {WarrantID: "w-1", Tier: authz.TierActiveSafe},
		"a blank warrant":    {WarrantID: " \t", RunID: "run-1", Tier: authz.TierActiveSafe},
		"a blank run":        {WarrantID: "w-1", RunID: "\n", Tier: authz.TierActiveSafe},
		"nothing at all":     {},
		"neither is allowed": {WarrantID: " ", RunID: " "},
	} {
		t.Run(name, func(t *testing.T) {
			e := newRunEnv(t).aSite()
			e.p.bind = b
			if _, err := e.enumerate(t.Context(), planOf("a.example.com"), runCfg()); err == nil {
				t.Fatal("a prober bound to nothing was accepted")
			}
			if len(e.p.all()) != 0 {
				t.Errorf("asked: %s", sequence(e.p.all()))
			}
		})
	}
}

func TestARunIdIsUsedOnce(t *testing.T) {
	e := newRunEnv(t).aSite()
	plan := planOf("a.example.com")
	first, err := e.enumerate(t.Context(), plan, runCfg())
	if err != nil {
		t.Fatal(err)
	}
	asked := len(e.p.all())

	second, err := e.enumerate(t.Context(), plan, runCfg())
	if !errors.Is(err, ErrRunUsed) {
		t.Fatalf("a second run under the same id: err = %v, want ErrRunUsed", err)
	}
	if !strings.Contains(err.Error(), fmt.Sprint(first.Records)) {
		t.Errorf("err = %q, want the number of records it found", err)
	}
	if len(e.p.all()) != asked || !reflect.DeepEqual(second, Run{}) {
		t.Errorf("the second run asked %d more times", len(e.p.all())-asked)
	}

	// A run id some other writer used is as used as one a run used.
	e2 := newRunEnv(t).aSite()
	if _, err := e2.log.Append(authz.Entry{WarrantID: "w-1", RunID: "run-1", Action: "tcp-banner", Outcome: authz.OutcomeAllowed}); err != nil {
		t.Fatal(err)
	}
	if _, err := e2.enumerate(t.Context(), plan, runCfg()); !errors.Is(err, ErrRunUsed) || len(e2.p.all()) != 0 {
		t.Errorf("err = %v after %d asks, want ErrRunUsed and none", err, len(e2.p.all()))
	}

	// A new run id on the same log is a new run.
	e.p.bind.RunID = "run-2"
	if _, err := e.enumerate(t.Context(), plan, runCfg()); err != nil {
		t.Errorf("a new run id was refused: %v", err)
	}
}

func TestARunNeedsAProberAndALogToCheckItAgainst(t *testing.T) {
	e := newRunEnv(t)
	if _, err := Enumerate(t.Context(), nil, e.log, Plan{}, runCfg()); err == nil {
		t.Error("a run without a prober was accepted")
	}
	if _, err := Enumerate(t.Context(), e.p, nil, Plan{}, runCfg()); err == nil || len(e.p.all()) != 0 {
		t.Errorf("a run without a log to read was accepted (err %v, %d asks)", err, len(e.p.all()))
	}
}

func TestACancelDuringLivenessKeepsWhatItHasAndSkipsTheRest(t *testing.T) {
	e := newRunEnv(t).aSite()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.p.enter = func(c call) {
		if c.kind == "banner" {
			cancel()
		}
	}
	run, err := e.enumerate(ctx, planOf("a.example.com", "b.example.com", "c.example.com"), runCfg())
	if !errors.Is(err, context.Canceled) || errors.Is(err, ErrAuditMismatch) {
		t.Fatalf("err = %v, want the context's error and no mismatch", err)
	}
	if run.State != RunCancelled || run.Why == "" {
		t.Errorf("state = %s (%q)", run.State, run.Why)
	}
	if run.Liveness.State != StepStopped || run.Liveness.Why == "" {
		t.Errorf("liveness = %+v", run.Liveness.StepInfo)
	}
	for _, s := range []StepInfo{run.Services.StepInfo, run.Web.StepInfo} {
		if s.State != StepNotRun || !strings.Contains(s.Why, "earlier step") || !s.StartedAt.IsZero() {
			t.Errorf("step %s = %+v, want not run", s.Name, s)
		}
	}
	// What was found stays, and what was not reached says so.
	if h := byName(t, run.Liveness.Result, "a.example.com"); h.State != StateLive {
		t.Errorf("a = %+v, want live: it was found before the cancel", h)
	}
	if n := run.Liveness.Result.Count(StateNotChecked); n != 2 {
		t.Errorf("%d names not checked, want 2", n)
	}
	if len(e.p.kinds("handshake")) != 0 || len(e.p.kinds("page")) != 0 {
		t.Errorf("a later step asked after the cancel: %s", sequence(e.p.all()))
	}
	if !run.Consistent() || !run.EndedAt.Equal(fixedNow) {
		t.Errorf("problems: %s", problemsOf(run))
	}
}

func TestACancelDuringServicesKeepsTheLivenessResultAndSkipsTheWebStep(t *testing.T) {
	whole, err := newRunEnv(t).aSite().enumerate(t.Context(), planOf("a.example.com"), runCfg())
	if err != nil {
		t.Fatal(err)
	}

	e := newRunEnv(t).aSite()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.p.enter = func(c call) {
		if c.kind == "handshake" {
			cancel()
		}
	}
	// Two ports, so the cancel on the first handshake leaves one not reached.
	cfg := runCfg()
	cfg.Services = serviceCfg(443, 8443)
	run, err := e.enumerate(ctx, planOf("a.example.com"), cfg)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if run.State != RunCancelled || run.Liveness.State != StepDone || run.Services.State != StepStopped || run.Web.State != StepNotRun {
		t.Errorf("run %s, steps %s %s %s", run.State, run.Liveness.State, run.Services.State, run.Web.State)
	}
	if !reflect.DeepEqual(run.Liveness.Result, whole.Liveness.Result) {
		t.Errorf("the liveness result changed because a later step was cancelled")
	}
	if len(e.p.kinds("page")) != 0 {
		t.Error("the web step asked after the cancel")
	}
	if !run.Consistent() {
		t.Errorf("problems: %s", problemsOf(run))
	}
	if run.Services.Result.Hosts == nil {
		t.Error("the stopped step kept nothing")
	}
}

func TestARunThatIsCancelledBeforeItBeginsAsksNothing(t *testing.T) {
	e := newRunEnv(t).aSite()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	run, err := e.enumerate(ctx, planOf("a.example.com", "b.example.com"), runCfg())
	if !errors.Is(err, context.Canceled) || run.State != RunCancelled {
		t.Fatalf("state %s, err %v", run.State, err)
	}
	if len(e.p.all()) != 0 || len(e.sink.Records()) != 0 || !run.Consistent() {
		t.Errorf("asked %d times, %d records, problems %s", len(e.p.all()), len(e.sink.Records()), problemsOf(run))
	}
	if run.Liveness.State != StepStopped || run.Services.State != StepNotRun || run.Web.State != StepNotRun {
		t.Errorf("steps = %s %s %s", run.Liveness.State, run.Services.State, run.Web.State)
	}
}

func TestARefusalThatAppliesToTheWholeRunStopsItAndTheLaterStepsAreNotRun(t *testing.T) {
	e := newRunEnv(t).aSite()
	e.p.banner = func(_ context.Context, host string, port int) (*transport.Banner, error) {
		if host == "b.example.com" {
			return nil, refusal(authz.ErrNotActive)
		}
		return &transport.Banner{Addr: docAddr, Port: uint16(port)}, nil //nolint:gosec // test ports are small
	}
	run, err := e.enumerate(t.Context(), planOf("a.example.com", "b.example.com", "c.example.com"), runCfg())
	if !errors.Is(err, transport.ErrRefused) || !errors.Is(err, authz.ErrNotActive) || errors.Is(err, ErrAuditMismatch) {
		t.Fatalf("err = %v, want the refusal and its reason, and no mismatch", err)
	}
	if run.State != RunStopped || !strings.Contains(run.Why, "not active") {
		t.Errorf("state = %s (%q)", run.State, run.Why)
	}
	if run.Liveness.State != StepStopped || !strings.Contains(run.Liveness.Why, "not active") {
		t.Errorf("liveness = %+v", run.Liveness.StepInfo)
	}
	if run.Services.State != StepNotRun || run.Web.State != StepNotRun {
		t.Errorf("later steps = %s, %s", run.Services.State, run.Web.State)
	}
	if h := byName(t, run.Liveness.Result, "b.example.com"); h.State != StateRefused {
		t.Errorf("b = %+v", h)
	}
	if !run.Consistent() {
		t.Errorf("a refusal left the log and the run disagreeing: %s", problemsOf(run))
	}
	if l := lineOf(t, run.Liveness.Audit, "tcp-banner"); l.Asked != 2 || l.Recorded != 2 {
		t.Errorf("banner line = %+v: the refused ask has its record", l)
	}
}

func TestARefusalAboutOneNameLeavesTheRunGoingAndHasItsRecord(t *testing.T) {
	e := newRunEnv(t).aSite()
	e.p.resolve = func(_ context.Context, host string) (*transport.Resolution, error) {
		if host == "b.example.com" {
			return nil, refusal(authz.ErrOutOfScope)
		}
		return &transport.Resolution{Host: host, Addrs: []netip.Addr{docAddr}}, nil
	}
	run, err := e.enumerate(t.Context(), planOf("a.example.com", "b.example.com"), runCfg())
	if err != nil || run.State != RunComplete {
		t.Fatalf("err %v, state %s", err, run.State)
	}
	if h := byName(t, run.Liveness.Result, "b.example.com"); h.State != StateRefused {
		t.Errorf("b = %+v", h)
	}
	if l := lineOf(t, run.Liveness.Audit, "dns-resolve"); l.Asked != 2 || l.Recorded != 2 || l.TurnedAway != 0 {
		t.Errorf("resolve line = %+v", l)
	}
	if !run.Consistent() || run.Web.State != StepDone {
		t.Errorf("problems %s, web %s", problemsOf(run), run.Web.State)
	}
	if n := e.log.RunTally("w-1", "run-1").CountOutcome("dns-resolve", authz.OutcomeRefused); n != 1 {
		t.Errorf("%d refused lookups in the log, want 1", n)
	}
}

func TestAnAnswerTheWarrantDoesNotPermitIsTwoRecordsAndOneRecheck(t *testing.T) {
	e := newRunEnv(t).aSite()
	e.p.resolve = func(_ context.Context, host string) (*transport.Resolution, error) {
		if host == "b.example.com" {
			return nil, refusal(authz.ErrAddressNotPermitted)
		}
		return &transport.Resolution{Host: host, Addrs: []netip.Addr{docAddr}}, nil
	}
	run, err := e.enumerate(t.Context(), planOf("a.example.com", "b.example.com"), runCfg())
	if err != nil {
		t.Fatal(err)
	}
	if l := lineOf(t, run.Liveness.Audit, "dns-resolve"); l.Asked != 2 || l.Recorded != 2 {
		t.Errorf("resolve line = %+v: the lookup has one record, and the recheck is counted apart", l)
	}
	if run.Liveness.Audit.Rechecks != 1 || run.Services.Audit.Rechecks != 0 || !run.Consistent() {
		t.Errorf("rechecks = %d, problems %s", run.Liveness.Audit.Rechecks, problemsOf(run))
	}
	if run.Records != len(e.sink.Records()) || run.Records == 0 {
		t.Errorf("the run counts %d records and the log holds %d", run.Records, len(e.sink.Records()))
	}
	if got := e.log.RunTally("w-1", "run-1").Count(authz.ActionDNSRecheck); got != 1 {
		t.Errorf("the log holds %d rechecks, want 1", got)
	}
}

func TestACallTurnedAwayBeforeADecisionHasNoRecordAndThatIsNotAMismatch(t *testing.T) {
	for name, cause := range map[string]error{
		"the rate limit":             fmt.Errorf("slot: %w", transport.ErrRateLimited),
		"a request not built":        fmt.Errorf("%w: port 1 is not listed", transport.ErrInvalidRequest),
		"a record that was not kept": refusal(authz.ErrAuditWrite),
	} {
		t.Run(name, func(t *testing.T) {
			e := newRunEnv(t).aSite()
			base := e.p.banner
			e.p.banner = func(ctx context.Context, host string, port int) (*transport.Banner, error) {
				if host == "b.example.com" && port == 443 {
					return nil, cause
				}
				return base(ctx, host, port)
			}
			run, err := e.enumerate(t.Context(), planOf("a.example.com", "b.example.com"), runCfg())
			if errors.Is(err, ErrAuditMismatch) {
				t.Fatalf("err = %v: a call that was turned away is not a missing record", err)
			}
			l := lineOf(t, run.Liveness.Audit, "tcp-banner")
			if l.TurnedAway != 1 || l.Recorded != l.Asked-1 {
				t.Errorf("banner line = %+v, want one ask turned away and no record for it", l)
			}
			if !run.Consistent() {
				t.Errorf("problems: %s", problemsOf(run))
			}
		})
	}
}

func TestACallThatWentOutWithoutARecordIsAMismatch(t *testing.T) {
	e := newRunEnv(t).aSite()
	e.p.records = func(ctx context.Context, c call, err error) []authz.Entry {
		if c.kind == "banner" && c.host == "a.example.com" && c.port == 443 && err == nil {
			return nil // allowed, answered, and nothing in the log
		}
		return e.p.contract(ctx, c, err)
	}
	run, err := e.enumerate(t.Context(), planOf("a.example.com", "b.example.com"), runCfg())
	if !errors.Is(err, ErrAuditMismatch) {
		t.Fatalf("err = %v, want ErrAuditMismatch", err)
	}
	// The record still comes back whole: the results are facts, and the mismatch is another.
	if run.State != RunComplete || run.Liveness.Result.Count(StateLive) != 1 || run.Web.State != StepDone {
		t.Errorf("the run was not returned whole: %s", run.State)
	}
	if run.Consistent() {
		t.Fatal("the record says the log agrees")
	}
	p := problemsOf(run)
	for _, want := range []string{"liveness:", "services:", "tcp-banner", "without a record"} {
		if !strings.Contains(p, want) {
			t.Errorf("problems = %q, want it to say %q", p, want)
		}
	}
	if !strings.Contains(err.Error(), "liveness") {
		t.Errorf("err = %q, want it to name the first problem", err)
	}
	// The web step asked and was recorded: the problem stays with the steps that have it.
	if len(run.Web.Audit.Problems) != 0 {
		t.Errorf("web problems = %v", run.Web.Audit.Problems)
	}
}

func TestARecordTheStepNeverAskedForIsAMismatch(t *testing.T) {
	t.Run("two records for one ask", func(t *testing.T) {
		e := newRunEnv(t).aSite()
		e.p.records = func(ctx context.Context, c call, err error) []authz.Entry {
			out := e.p.contract(ctx, c, err)
			if c.kind == "resolve" && c.host == "b.example.com" {
				out = append(out, out...)
			}
			return out
		}
		run, err := e.enumerate(t.Context(), planOf("a.example.com", "b.example.com"), runCfg())
		if !errors.Is(err, ErrAuditMismatch) || !strings.Contains(problemsOf(run), "something else wrote") {
			t.Errorf("err = %v, problems = %s", err, problemsOf(run))
		}
	})
	t.Run("records under another run", func(t *testing.T) {
		// A prober that says it is bound to one run and writes under another is
		// caught by the log holding nothing for the run it named.
		e := newRunEnv(t).aSite()
		e.p.records = func(ctx context.Context, c call, err error) []authz.Entry {
			out := e.p.contract(ctx, c, err)
			for i := range out {
				out[i].RunID = "run-other"
			}
			return out
		}
		run, err := e.enumerate(t.Context(), planOf("a.example.com"), runCfg())
		if !errors.Is(err, ErrAuditMismatch) || run.Records != 0 {
			t.Fatalf("err = %v, records %d", err, run.Records)
		}
		for _, s := range []StepInfo{run.Liveness.StepInfo, run.Services.StepInfo, run.Web.StepInfo} {
			if s.Audit.Consistent() {
				t.Errorf("step %s agrees with a log that holds nothing for its run", s.Name)
			}
		}
		if n := e.log.RunTally("w-1", "run-other").Total(); n == 0 {
			t.Error("the test did not write under the other run")
		}
	})
	t.Run("a recheck for an ask that was not refused", func(t *testing.T) {
		e := newRunEnv(t).aSite()
		e.p.records = func(ctx context.Context, c call, err error) []authz.Entry {
			out := e.p.contract(ctx, c, err)
			if c.kind == "resolve" && c.host == "a.example.com" {
				out = append(out, e.p.entry(c, authz.ActionDNSRecheck, authz.OutcomeRefused, "x"))
			}
			return out
		}
		run, err := e.enumerate(t.Context(), planOf("a.example.com"), runCfg())
		if !errors.Is(err, ErrAuditMismatch) || !strings.Contains(problemsOf(run), "dns-recheck") {
			t.Errorf("err = %v, problems = %s", err, problemsOf(run))
		}
	})
	t.Run("another door's action", func(t *testing.T) {
		// The log gains a record with the label of a door this step does not use,
		// written as hostile text would be. The problem names it cleaned.
		hostile := "http-get\x1b[2J\n" + strings.Repeat("z", 2000)
		e := newRunEnv(t).aSite()
		e.p.records = func(ctx context.Context, c call, err error) []authz.Entry {
			out := e.p.contract(ctx, c, err)
			if c.kind == "resolve" && c.host == "a.example.com" {
				out = append(out, e.p.entry(c, hostile, authz.OutcomeAllowed, ""))
			}
			return out
		}
		run, err := e.enumerate(t.Context(), planOf("a.example.com"), runCfg())
		if !errors.Is(err, ErrAuditMismatch) {
			t.Fatalf("err = %v", err)
		}
		p := problemsOf(run)
		if !strings.Contains(p, "never asks for") {
			t.Errorf("problems = %s", p)
		}
		// The log keeps at most 512 bytes of an action. The problem keeps the
		// first 300 characters of it, cleaned, inside a sentence of its own.
		if strings.ContainsAny(p, "\x1b\n\r") || len(p) > 450 {
			t.Errorf("a record's action reached a problem uncleaned or unbounded: %d bytes", len(p))
		}
	})
}

func TestRecordsWrittenOutsideTheStepsAreUnattributed(t *testing.T) {
	// The log is tallied at the start of each step and at its end. A record that
	// lands before the first step, between two, or after the last is not any
	// step's, and the run says so.
	for _, at := range []int{2, 4, 6, 8} {
		t.Run(fmt.Sprintf("at tally %d", at), func(t *testing.T) {
			e := newRunEnv(t).aSite()
			tally := &hookTally{AuditTally: e.log}
			tally.hook = func(n int) {
				if n == at {
					if _, err := e.log.Append(authz.Entry{WarrantID: "w-1", RunID: "run-1", Action: "tcp-banner", Outcome: authz.OutcomeAllowed}); err != nil {
						t.Error(err)
					}
				}
			}
			run, err := Enumerate(t.Context(), e.p, tally, planOf("a.example.com", "b.example.com"), runCfg())
			if !errors.Is(err, ErrAuditMismatch) {
				t.Fatalf("err = %v, want ErrAuditMismatch (tallies taken: %d)", err, tally.n)
			}
			if run.Unattributed != 1 || run.Records != 10 {
				t.Errorf("unattributed %d of %d records, want 1 of 10", run.Unattributed, run.Records)
			}
			if p := problemsOf(run); !strings.Contains(p, "no step asked for") {
				t.Errorf("problems = %s", p)
			}
		})
	}
}

// hookTally calls a hook with the number of the tally being taken, before it
// answers, so a test can write to the log at a chosen moment of a run.
type hookTally struct {
	AuditTally
	n    int
	hook func(n int)
}

func (h *hookTally) RunTally(warrant, run string) authz.RunTally {
	h.n++
	if h.hook != nil {
		h.hook(h.n)
	}
	return h.AuditTally.RunTally(warrant, run)
}

func TestTheRunsOwnWordsHoldNothingATargetSaid(t *testing.T) {
	// What a refusal says about itself can hold anything a hostile server put in an
	// error. The run keeps it as text this package cleans and bounds, and the words
	// of an audit problem are made of numbers and fixed labels.
	const marker = "\x1b[2Jowned"
	hostile := errors.New("revoked " + marker + "\n" + strings.Repeat("y", 4000))
	e := newRunEnv(t).aSite()
	e.p.banner = func(_ context.Context, host string, port int) (*transport.Banner, error) {
		if host == "b.example.com" {
			return nil, refusal(hostile)
		}
		return &transport.Banner{Addr: docAddr, Port: uint16(port)}, nil //nolint:gosec // test ports are small
	}
	// And make the log disagree, so there are problems to read too.
	e.p.records = func(ctx context.Context, c call, err error) []authz.Entry {
		if c.kind == "banner" && c.host == "a.example.com" {
			return nil
		}
		return e.p.contract(ctx, c, err)
	}
	// A third name, so that the refusal on the second leaves a name not reached and
	// stops the run.
	run, err := e.enumerate(t.Context(), planOf("a.example.com", "b.example.com", "c.example.com"), runCfg())
	if !errors.Is(err, ErrAuditMismatch) || !errors.Is(err, transport.ErrRefused) {
		t.Fatalf("err = %v", err)
	}
	for name, s := range map[string]string{"run why": run.Why, "step why": run.Liveness.Why, "problems": problemsOf(run)} {
		if strings.ContainsAny(s, "\x1b\n\r\x00") || strings.Contains(s, "owned") && name == "problems" {
			t.Errorf("%s = %q: text a target chose reached it uncleaned", name, s)
		}
		if len([]rune(s)) > 1500 {
			t.Errorf("%s is %d characters long", name, len([]rune(s)))
		}
	}
	if len([]rune(run.Why)) > maxWhy+1 || len([]rune(run.Liveness.Why)) > maxWhy+1 {
		t.Errorf("why texts are %d and %d characters, want at most %d", len([]rune(run.Why)), len([]rune(run.Liveness.Why)), maxWhy+1)
	}
}

func TestTheLedgerHandsEveryCallOnUnchangedAndReturnsWhatCameBack(t *testing.T) {
	sentinel := errors.New("the prober said so")
	res := &transport.Resolution{Host: "x"}
	ban := &transport.Banner{Port: 7}
	hs := &transport.Handshake{Port: 8}
	pg := &transport.Page{Status: 204}
	of := &transport.OfferResult{Offer: "tls-1.1"}
	fp := &fakeProber{
		resolve:   func(context.Context, string) (*transport.Resolution, error) { return res, sentinel },
		banner:    func(context.Context, string, int) (*transport.Banner, error) { return ban, sentinel },
		handshake: func(context.Context, string, int) (*transport.Handshake, error) { return hs, sentinel },
		page:      func(context.Context, string, int, bool) (*transport.Page, error) { return pg, sentinel },
		offer:     func(context.Context, string, int, string) (*transport.OfferResult, error) { return of, sentinel },
	}
	l := &ledger{p: fp}
	type keyT struct{}
	ctx := context.WithValue(t.Context(), keyT{}, "mine")
	opts := transport.HandshakeOptions{}

	gotR, errR := l.Resolve(ctx, "r.example.com")
	gotB, errB := l.Banner(ctx, "b.example.com", 25)
	gotH, errH := l.Handshake(ctx, "h.example.com", 993, opts)
	gotP, errP := l.Page(ctx, "p.example.com", 8443, true)
	gotO, errO := l.Offer(ctx, "o.example.com", 8443, "tls-1.1")
	if gotR != res || gotB != ban || gotH != hs || gotP != pg || gotO != of {
		t.Error("an answer was replaced on its way through")
	}
	for i, err := range []error{errR, errB, errH, errP, errO} {
		if err != sentinel { //nolint:errorlint // identity is the point: the error must not be wrapped
			t.Errorf("error %d = %v, want the prober's own error, unwrapped", i, err)
		}
	}
	want := "resolve r.example.com; banner b.example.com:25; handshake h.example.com:993; page https://p.example.com:8443; offer o.example.com:8443 tls-1.1"
	if got := sequence(fp.all()); got != want {
		t.Errorf("the prober was asked\n  %s\nwant\n  %s", got, want)
	}
	c := l.counts()
	if c.asked != [doorCount]int{1, 1, 1, 1, 1} {
		t.Errorf("asked = %v", c.asked)
	}
}

func TestTheLedgerSortsAnEndingIntoWhatCanLeaveNoRecord(t *testing.T) {
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		name    string
		ctx     context.Context //nolint:containedctx // a table of contexts
		err     error
		away    bool
		refused bool
	}{
		{"success", t.Context(), nil, false, false},
		{"a success after the context ended", cancelled, nil, false, false},
		{"the rate limit", t.Context(), fmt.Errorf("x: %w", transport.ErrRateLimited), true, false},
		{"a request not built", t.Context(), fmt.Errorf("x: %w", transport.ErrInvalidRequest), true, false},
		{"a record not kept", t.Context(), refusal(authz.ErrAuditWrite), true, true},
		{"a cancelled context's error", t.Context(), context.Canceled, true, false},
		{"a deadline", t.Context(), fmt.Errorf("x: %w", context.DeadlineExceeded), true, false},
		{"any error once the context ended", cancelled, errors.New("anything"), true, false},
		{"a name that does not exist", t.Context(), transport.ErrNoSuchHost, false, false},
		{"a port nobody accepts on", t.Context(), errNoConnection, false, false},
		{"a refusal about the name", t.Context(), refusal(authz.ErrOutOfScope), false, true},
		{"a refusal about the answer", t.Context(), refusal(authz.ErrAddressNotPermitted), false, true},
		{"a plain failure", t.Context(), errors.New("i/o timeout"), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := &ledger{}
			l.answered(tc.ctx, doorBanner, tc.err)
			c := l.counts()
			if (c.turnedAway[doorBanner] == 1) != tc.away || (c.refused == 1) != tc.refused {
				t.Errorf("turned away %d, refused %d; want away=%v refused=%v", c.turnedAway[doorBanner], c.refused, tc.away, tc.refused)
			}
			if c.turnedAway[doorResolve]+c.turnedAway[doorHandshake]+c.turnedAway[doorPage] != 0 {
				t.Error("another door was counted")
			}
		})
	}
}

// tallyOf builds a tally of records with these actions and counts.
func tallyOf(t *testing.T, counts map[string]int) authz.RunTally {
	t.Helper()
	l := authz.NewAuditLog(&authz.MemorySink{})
	for action, n := range counts {
		for range n {
			if _, err := l.Append(authz.Entry{WarrantID: "w", RunID: "r", Action: action, Outcome: authz.OutcomeAllowed}); err != nil {
				t.Fatal(err)
			}
		}
	}
	return l.RunTally("w", "r")
}

func TestTheAccountingOfOneKindOfAskIsExactlyThisRange(t *testing.T) {
	// For every small count: the step and the log agree when the step's own count
	// is the door's, and the log gained no more records than asks and no fewer than
	// the asks that could not be turned away.
	specs := []doorSpec{{doorBanner, "tcp-banner"}}
	for asked := range 5 {
		for turned := 0; turned <= asked; turned++ {
			for recorded := range 7 {
				for _, own := range []int{asked, asked + 1, max(asked-1, 0)} {
					c := ledgerCounts{}
					c.asked[doorBanner], c.turnedAway[doorBanner] = asked, turned
					got := reconcile(specs, c, [doorCount]int{doorBanner: own}, tallyOf(t, map[string]int{"tcp-banner": recorded}))
					want := own == asked && recorded <= asked && recorded >= asked-turned
					if got.Consistent() != want {
						t.Errorf("asked %d, turned away %d, recorded %d, step counted %d: consistent = %v (%v), want %v",
							asked, turned, recorded, own, got.Consistent(), got.Problems, want)
					}
					if got.Lines[0] != (AuditLine{Action: "tcp-banner", Asked: asked, Recorded: recorded, TurnedAway: turned}) {
						t.Errorf("line = %+v", got.Lines[0])
					}
				}
			}
		}
	}
}

func TestRechecksBelongToRefusedAsks(t *testing.T) {
	specs := []doorSpec{{doorResolve, "dns-resolve"}}
	for refused := range 4 {
		for rechecks := range 5 {
			c := ledgerCounts{refused: refused}
			got := reconcile(specs, c, [doorCount]int{}, tallyOf(t, map[string]int{authz.ActionDNSRecheck: rechecks}))
			if want := rechecks <= refused; got.Consistent() != want || got.Rechecks != rechecks {
				t.Errorf("refused %d, rechecks %d: consistent = %v (%v), rechecks %d", refused, rechecks, got.Consistent(), got.Problems, got.Rechecks)
			}
		}
	}
}

func TestAStepOwnCountOfItsAsksIsHeldAgainstTheOneAtTheDoor(t *testing.T) {
	// The count the steps keep in their results is what other code will read. If
	// it differs from what the prober was asked, the record says so, and says it
	// for the door it is about.
	specs := []doorSpec{{doorResolve, "dns-resolve"}, {doorBanner, "tcp-banner"}}
	c := ledgerCounts{}
	c.asked[doorResolve], c.asked[doorBanner] = 3, 4
	got := reconcile(specs, c, [doorCount]int{doorResolve: 3, doorBanner: 5}, tallyOf(t, map[string]int{"dns-resolve": 3, "tcp-banner": 4}))
	if len(got.Problems) != 1 || !strings.Contains(got.Problems[0], "counted 5 asks for tcp-banner") {
		t.Errorf("problems = %v", got.Problems)
	}
}

func TestAnActionNoStepAsksForIsAProblemWhicheverStepSeesIt(t *testing.T) {
	got := reconcile([]doorSpec{{doorPage, "http-get"}}, ledgerCounts{}, [doorCount]int{}, tallyOf(t, map[string]int{"tls-handshake": 1, "zeta": 2}))
	if len(got.Problems) != 2 || !strings.Contains(got.Problems[0], `"tls-handshake"`) || !strings.Contains(got.Problems[1], `"zeta"`) {
		t.Errorf("problems = %v, want one for each action this step never asks for, in order", got.Problems)
	}
}

func TestTheProblemsOfARunNameTheStepTheyBelongTo(t *testing.T) {
	r := Run{
		Liveness: Step[Result]{StepInfo: StepInfo{Name: StepLiveness}},
		Services: Step[ServiceResult]{StepInfo: StepInfo{Name: StepServices, Audit: AuditCheck{Problems: []string{"one", "two"}}}},
		Web:      Step[WebResult]{StepInfo: StepInfo{Name: StepWeb, Audit: AuditCheck{Problems: []string{"three"}}}},
	}
	got := r.AuditProblems()
	if strings.Join(got, "|") != "services: one|services: two|web: three" || r.Consistent() {
		t.Errorf("problems = %v", got)
	}
	r.Unattributed = 2
	if got := r.AuditProblems(); len(got) != 4 || !strings.Contains(got[3], "2 records") {
		t.Errorf("problems = %v", got)
	}
	if !(Run{}).Consistent() {
		t.Error("a run with nothing in it disagrees with the log")
	}
}

func TestManyNamesAtOnceAreAccountedForExactly(t *testing.T) {
	e := newRunEnv(t)
	var names []string
	for i := range 24 {
		names = append(names, fmt.Sprintf("h%02d.example.com", i))
	}
	e.p.banner = func(_ context.Context, host string, port int) (*transport.Banner, error) {
		if port == 443 {
			return &transport.Banner{Addr: docAddr, Port: 443}, nil
		}
		return nil, errConnRefused
	}
	e.p.page = func(_ context.Context, _ string, port int, secure bool) (*transport.Page, error) {
		pg := ok(nil)
		pg.Port, pg.Secure = port, secure
		return pg, nil
	}
	cfg := runCfg()
	cfg.Liveness.Concurrency, cfg.Services.Concurrency, cfg.Web.Concurrency = 4, 4, 4
	run, err := e.enumerate(t.Context(), planOf(names...), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !run.Consistent() || run.Records != len(e.sink.Records()) {
		t.Errorf("records %d of %d, problems %s", run.Records, len(e.sink.Records()), problemsOf(run))
	}
	// 24 lookups and banners, then 24 banners and handshakes, then 48 pages.
	if run.Records != 24*2+24*2+48 {
		t.Errorf("records = %d, want %d", run.Records, 24*2+24*2+48)
	}
	if peak := e.p.peakOpen(); peak > 4 {
		t.Errorf("%d calls open at once, want at most 4", peak)
	}
	if err := authz.VerifyChain(e.sink.Records()); err != nil {
		t.Error(err)
	}
}

func TestTheRunLeavesThePlanAndTheConfigurationAsItFoundThem(t *testing.T) {
	e := newRunEnv(t).aSite()
	plan := planOf("a.example.com", "b.example.com")
	plan.Targets[0].Sources = []discovery.Source{discovery.SourceCT}
	cfg := runCfg()
	planBefore := Plan{Targets: append([]Target(nil), plan.Targets...)}
	planBefore.Targets[0].Sources = append([]discovery.Source(nil), plan.Targets[0].Sources...)
	ports := append([]int(nil), cfg.Liveness.Ports...)
	svcPorts := append([]int(nil), cfg.Services.Ports...)
	eps := append([]WebEndpoint(nil), cfg.Web.Endpoints...)

	if _, err := e.enumerate(t.Context(), plan, cfg); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(plan, planBefore) {
		t.Errorf("the plan changed: %+v", plan)
	}
	if !reflect.DeepEqual(cfg.Liveness.Ports, ports) || !reflect.DeepEqual(cfg.Services.Ports, svcPorts) || !reflect.DeepEqual(cfg.Web.Endpoints, eps) {
		t.Error("the configuration changed")
	}
	if cfg.Liveness.Now == nil || cfg.Now == nil {
		t.Error("the caller's clocks were replaced")
	}
}

func TestAPlanBuiltFromAScopeIsAskedAboutOnlyWhereTheScopeCovers(t *testing.T) {
	e := newRunEnv(t).aSite()
	scope := mustScope(t, "a.example.com")
	plan := NewPlan(scope, []discovery.Candidate{
		candidate("b.example.com", discovery.SourceCT),
		candidate("a.example.com", discovery.SourcePassiveDNS),
	})
	run, err := e.enumerate(t.Context(), plan, runCfg())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range e.p.all() {
		if c.host != "a.example.com" {
			t.Errorf("%s asked about %s, which the scope does not cover", c.kind, c.host)
		}
	}
	if run.Liveness.Result.NotInScope != 1 || !run.Consistent() {
		t.Errorf("not in scope %d, problems %s", run.Liveness.Result.NotInScope, problemsOf(run))
	}
}

func TestTheRunConfigurationComesFromTheSettingsAndSharesOneClock(t *testing.T) {
	s := settings.Default().Enum
	cfg := RunConfigFrom(s, settings.Default().TCP)
	if err := cfg.validate(); err != nil {
		t.Fatalf("the default settings give a run that is refused: %v", err)
	}
	if !reflect.DeepEqual(cfg.Liveness.Ports, s.LivenessPorts) || !reflect.DeepEqual(cfg.Services.Ports, s.ServicePorts) ||
		len(cfg.Web.Endpoints) != len(s.HTTPSPorts)+len(s.HTTPPorts) || cfg.Liveness.MaxHosts != s.MaxHosts {
		t.Errorf("config = %+v", cfg)
	}

	tick := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	own := time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)
	cfg.Now = func() time.Time { return tick }
	cfg.Web.Now = func() time.Time { return own }
	c := cfg.clocked()
	if !c.Liveness.Now().Equal(tick) || !c.Services.Now().Equal(tick) || !c.Web.Now().Equal(own) || !c.TLS.Now().Equal(tick) {
		t.Error("a step with no clock must take the run's, and a step with its own must keep it")
	}
	if cfg.Liveness.Now != nil {
		t.Error("clocked changed the configuration it was called on")
	}
	if got := (RunConfig{}).clocked(); got.Now == nil || got.Liveness.Now == nil || got.Services.Now == nil || got.Web.Now == nil || got.TLS.Now == nil {
		t.Error("the zero configuration has a step with no clock")
	}
}

func TestEveryDefaultStepIsOnAndTheStepsAreNamedForTheSettingsThatSwitchThemOff(t *testing.T) {
	def := settings.Default()
	cfg := RunConfigFrom(def.Enum, def.TCP)
	if !cfg.livenessOn() || !cfg.servicesOn() || !cfg.webOn() || !cfg.tlsOn() {
		t.Error("a default run has a step off")
	}
	off, offers := def.Enum, def.TCP
	off.LivenessPorts, off.ServicePorts, off.HTTPSPorts, off.HTTPPorts = nil, nil, nil, nil
	offers.TLSOffers = nil
	cfg = RunConfigFrom(off, offers)
	if cfg.livenessOn() || cfg.servicesOn() || cfg.webOn() || cfg.tlsOn() {
		t.Error("emptying the port lists and the list of offers left a step on")
	}
	if err := cfg.validate(); err != nil {
		t.Errorf("a configuration with every step off is refused: %v", err)
	}
}

func TestTheTimesOfARunAreKeptInUTCWhateverTheClockSays(t *testing.T) {
	zone := time.FixedZone("east", 5*60*60)
	local := time.Date(2026, 1, 10, 15, 0, 0, 0, zone) // 10:00 UTC
	e := newRunEnv(t).aSite()
	cfg := runCfg()
	cfg.Now = func() time.Time { return local }
	cfg.Liveness.Now, cfg.Services.Now, cfg.Web.Now = nil, nil, nil
	run, err := e.enumerate(t.Context(), planOf("a.example.com"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	for name, ts := range map[string]time.Time{
		"run start": run.StartedAt, "run end": run.EndedAt,
		"liveness start": run.Liveness.StartedAt, "liveness end": run.Liveness.EndedAt,
		"services start": run.Services.StartedAt, "services end": run.Services.EndedAt,
		"web start": run.Web.StartedAt, "web end": run.Web.EndedAt,
		"host checked": run.Liveness.Result.Hosts[0].CheckedAt,
	} {
		if ts.Location() != time.UTC || !ts.Equal(fixedNow) {
			t.Errorf("%s = %v, want 10:00 in UTC", name, ts)
		}
	}
}

func TestTheLedgerNotesAnAskTurnedAwayAtTheDoorItWasMadeAt(t *testing.T) {
	away := fmt.Errorf("slot: %w", transport.ErrRateLimited)
	fp := &fakeProber{
		resolve:   func(context.Context, string) (*transport.Resolution, error) { return nil, away },
		banner:    func(context.Context, string, int) (*transport.Banner, error) { return nil, away },
		handshake: func(context.Context, string, int) (*transport.Handshake, error) { return nil, away },
		page:      func(context.Context, string, int, bool) (*transport.Page, error) { return nil, away },
		offer:     func(context.Context, string, int, string) (*transport.OfferResult, error) { return nil, away },
	}
	l := &ledger{p: fp}
	ctx := t.Context()
	steps := []struct {
		name string
		ask  func()
		door door
	}{
		{"resolve", func() { _, _ = l.Resolve(ctx, "r.example.com") }, doorResolve},
		{"banner", func() { _, _ = l.Banner(ctx, "b.example.com", 25) }, doorBanner},
		{"handshake", func() { _, _ = l.Handshake(ctx, "h.example.com", 993, transport.HandshakeOptions{}) }, doorHandshake},
		{"page", func() { _, _ = l.Page(ctx, "p.example.com", 443, true) }, doorPage},
		{"offer", func() { _, _ = l.Offer(ctx, "o.example.com", 443, "tls-1.0") }, doorOffer},
	}
	var want ledgerCounts
	for _, st := range steps {
		st.ask()
		want.asked[st.door]++
		want.turnedAway[st.door]++
		if got := l.counts(); got != want {
			t.Fatalf("after the %s ask: asked %v, turned away %v; want %v and %v", st.name, got.asked, got.turnedAway, want.asked, want.turnedAway)
		}
	}
}
