package transport_test

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/discovery"
	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/transport"
)

// These run the liveness check over the real layer, engine and audit log. Names
// resolve to documentation addresses, and a connection to one of them is sent to
// a local server standing in for it (or refused, as a closed port is). They sit
// here, beside the layer's own tests, because the layer's test seam is not
// visible from the enum package.

func liveConfig(f *transport.ProbeFixture, concurrency int) enum.Config {
	c := enum.ConfigFrom(f.Settings().Enum)
	c.Concurrency = concurrency
	c.Now = func() time.Time { return time.Date(2026, 1, 10, 10, 0, 0, 0, time.UTC) }
	return c
}

func scopeOf(t *testing.T, entries ...string) *authz.Scope {
	t.Helper()
	s, err := authz.ParseScope(entries, authz.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// tally counts audit records by "action/outcome" and checks what every record
// has in common.
func tally(t *testing.T, recs []authz.Record) map[string]int {
	t.Helper()
	out := map[string]int{}
	for _, r := range recs {
		e := r.Entry
		if e.WarrantID != "w-1" || e.RunID != "run-1" || e.Tier != "active-safe" {
			t.Errorf("record = %+v: every record carries the warrant, the run and the tier", e)
		}
		out[e.Action+"/"+e.Outcome]++
	}
	return out
}

func hostByName(t *testing.T, r enum.Result, name string) enum.Host {
	t.Helper()
	for _, h := range r.Hosts {
		if h.Name == name {
			return h
		}
	}
	t.Fatalf("no host %s in %v", name, r.Hosts)
	return enum.Host{}
}

func TestALivenessRunMakesOneRecordPerLookupAndPerContact(t *testing.T) {
	dns := map[string]string{"www.example.com": "192.0.2.10", "api.example.com": "192.0.2.11", "quiet.example.com": "192.0.2.12"}
	f := transport.NewProbeFixture(t, []string{"www.example.com", "api.example.com", "quiet.example.com", "gone.example.com"}, dns, transport.ProbeOptions{})
	f.Serve("192.0.2.10:443", "SSH-2.0-hostile\x1b[2J\x00\r\n") // answers on the first port, and speaks
	f.Serve("192.0.2.11:80", "")                                // answers only on the second
	// quiet.example.com resolves, and nothing listens. gone.example.com has no answer.

	scope := scopeOf(t, "www.example.com", "api.example.com", "quiet.example.com", "gone.example.com")
	res, err := enum.CheckLiveness(t.Context(), f.Prober(), enum.NewPlan(scope, nil), liveConfig(f, 1))
	if err != nil {
		t.Fatal(err)
	}

	want := map[string]enum.State{"api.example.com": enum.StateLive, "gone.example.com": enum.StateNoSuchName,
		"quiet.example.com": enum.StateNoAnswer, "www.example.com": enum.StateLive}
	for name, state := range want {
		if h := hostByName(t, res, name); h.State != state {
			t.Errorf("%s = %s (%s), want %s", name, h.State, h.Why, state)
		}
	}
	if h := hostByName(t, res, "www.example.com"); h.Port != 443 || len(h.Tried) != 1 {
		t.Errorf("www = %+v", h)
	}
	if h := hostByName(t, res, "api.example.com"); h.Port != 80 || fmt.Sprint(h.Tried) != "[443 80]" {
		t.Errorf("api = %+v", h)
	}
	if h := hostByName(t, res, "quiet.example.com"); h.Port != 0 || fmt.Sprint(h.Tried) != "[443 80]" {
		t.Errorf("quiet = %+v", h)
	}

	// One record for each lookup (4 names) and each connection asked for (1 + 2 + 2).
	if res.Lookups != 4 || res.Contacts != 5 {
		t.Fatalf("lookups %d contacts %d", res.Lookups, res.Contacts)
	}
	got := tally(t, f.Records())
	if got["dns-resolve/allowed"] != 4 || got["tcp-banner/allowed"] != 5 || len(got) != 2 {
		t.Fatalf("records = %v", got)
	}
	// What reached the servers: one connection each where one was answered, and
	// not a byte sent to either.
	for _, addr := range []string{"192.0.2.10:443", "192.0.2.11:80"} {
		if f.Accepted(addr) != 1 || f.Received(addr) != 0 {
			t.Errorf("%s accepted %d connections and was sent %d bytes", addr, f.Accepted(addr), f.Received(addr))
		}
	}
	if len(f.Dials()) != 5 {
		t.Errorf("dials = %v", f.Dials())
	}
	// Nothing a server said is in the result.
	if dump := fmt.Sprintf("%#v", res); strings.Contains(dump, "hostile") {
		t.Errorf("a banner reached the result: %s", dump)
	}
}

func TestANameTheWarrantDoesNotCoverIsNeverLookedUpWhoeverListsIt(t *testing.T) {
	dns := map[string]string{"www.example.com": "192.0.2.10", "www.example.org": "192.0.2.99", "evilexample.com": "192.0.2.98"}
	f := transport.NewProbeFixture(t, []string{"www.example.com"}, dns, transport.ProbeOptions{})
	f.Serve("192.0.2.10:443", "")
	f.Serve("192.0.2.99:443", "")
	f.Serve("192.0.2.98:443", "")
	scope := scopeOf(t, "www.example.com")

	t.Run("the plan leaves them out", func(t *testing.T) {
		forged := discovery.Candidate{Name: "www.example.org", Source: discovery.SourceCT, InScope: true}
		near := discovery.Candidate{Name: "evilexample.com", Source: discovery.SourceCT, InScope: true}
		plan := enum.NewPlan(scope, []discovery.Candidate{forged, near})
		res, err := enum.CheckLiveness(t.Context(), f.Prober(), plan, liveConfig(f, 1))
		if err != nil || len(res.Hosts) != 1 || res.NotInScope != 2 {
			t.Fatalf("err %v result %+v", err, res)
		}
		for _, l := range f.Lookups() {
			if l != "www.example.com" {
				t.Errorf("looked up %s", l)
			}
		}
		if n := len(f.Records()); n != 2 {
			t.Errorf("records = %d, want a lookup and a contact for www.example.com only", n)
		}
	})

	t.Run("the engine refuses them when a list is built by hand", func(t *testing.T) {
		before := len(f.Records())
		lookups := len(f.Lookups())
		plan := enum.Plan{Targets: []enum.Target{{Name: "www.example.org"}, {Name: "evilexample.com"}}}
		res, err := enum.CheckLiveness(t.Context(), f.Prober(), plan, liveConfig(f, 1))
		if err != nil {
			t.Fatalf("a refusal about one name should not end the run: %v", err)
		}
		for _, h := range res.Hosts {
			if h.State != enum.StateRefused || len(h.Tried) != 0 || len(h.Addrs) != 0 {
				t.Errorf("%s = %+v", h.Name, h)
			}
		}
		recs := f.Records()[before:]
		if len(recs) != 2 {
			t.Fatalf("records = %+v", recs)
		}
		for _, r := range recs {
			if r.Entry.Outcome != authz.OutcomeRefused || r.Entry.Action != "dns-resolve" {
				t.Errorf("record = %+v", r.Entry)
			}
		}
		if len(f.Lookups()) != lookups {
			t.Errorf("a name the warrant does not cover was handed to the resolver: %v", f.Lookups()[lookups:])
		}
		for _, addr := range []string{"192.0.2.99:443", "192.0.2.98:443"} {
			if f.Accepted(addr) != 0 {
				t.Errorf("%s was connected to", addr)
			}
		}
		for _, d := range f.Dials() {
			if strings.HasPrefix(d, "192.0.2.99") || strings.HasPrefix(d, "192.0.2.98") {
				t.Errorf("dialled %s", d)
			}
		}
	})
}

func TestANameInScopePointingAtOtherSpaceIsRefusedNotCalledDeadAndNothingIsContacted(t *testing.T) {
	dns := map[string]string{
		"private.example.com":  "10.0.0.5",
		"metadata.example.com": "169.254.169.254",
		"loopback.example.com": "127.0.0.1",
		"nat64.example.com":    "64:ff9b::a9fe:a9fe", // the metadata address behind a gateway
		"mixed.example.com":    "192.0.2.20 10.0.0.6",
		"shared.example.com":   "100.64.0.1",
		"thisnet.example.com":  "0.0.0.0",
		"local6.example.com":   "fe80::1",
		"ok.example.com":       "192.0.2.30",
	}
	var scope []string
	for n := range dns {
		scope = append(scope, n)
	}
	sort.Strings(scope)
	f := transport.NewProbeFixture(t, scope, dns, transport.ProbeOptions{})
	for _, a := range []string{"192.0.2.20", "192.0.2.30"} {
		f.Serve(a+":443", "")
	}
	f.Serve("10.0.0.5:443", "") // a server there would be reached only by a dial the checks should have stopped

	res, err := enum.CheckLiveness(t.Context(), f.Prober(), enum.NewPlan(scopeOf(t, scope...), nil), liveConfig(f, 1))
	if err != nil {
		t.Fatalf("an answer the warrant does not permit refuses one name, not the run: %v", err)
	}
	for _, h := range res.Hosts {
		if h.Name == "ok.example.com" {
			if h.State != enum.StateLive {
				t.Errorf("the control name is %s (%s)", h.State, h.Why)
			}
			continue
		}
		if h.State != enum.StateRefused || len(h.Tried) != 0 || len(h.Addrs) != 0 || h.Port != 0 {
			t.Errorf("%s = %s %+v: refused, nothing reported, nothing contacted", h.Name, h.State, h)
		}
	}
	got := tally(t, f.Records())
	// Eight refused names: the lookup that was allowed and the answer that was not.
	// The control name: its lookup and one connection.
	if got["dns-resolve/allowed"] != 9 || got["dns-recheck/refused"] != 8 || got["tcp-banner/allowed"] != 1 || len(got) != 3 {
		t.Fatalf("records = %v", got)
	}
	if d := f.Dials(); len(d) != 1 || d[0] != "192.0.2.30:443" {
		t.Fatalf("dials = %v: only the control name may be connected to", d)
	}
	for _, addr := range []string{"192.0.2.20:443", "10.0.0.5:443"} {
		if f.Accepted(addr) != 0 {
			t.Errorf("%s was connected to", addr)
		}
	}
}

func TestAnAnswerThatChangesAfterTheLookupIsRefusedAtTheContact(t *testing.T) {
	f := transport.NewProbeFixture(t, []string{"www.example.com", "other.example.com"}, map[string]string{"www.example.com": "192.0.2.10"}, transport.ProbeOptions{})
	f.Serve("192.0.2.10:443", "")
	f.AnswerBy(func(host string, n int) string {
		if n == 1 {
			return "192.0.2.10" // the lookup the check asked for
		}
		return "10.0.0.9" // what the name says the next time it is asked
	})
	plan := enum.Plan{Targets: []enum.Target{{Name: "www.example.com"}}}
	res, err := enum.CheckLiveness(t.Context(), f.Prober(), plan, liveConfig(f, 1))
	if err != nil {
		t.Fatal(err)
	}
	if h := res.Hosts[0]; h.State != enum.StateRefused || fmt.Sprint(h.Tried) != "[443]" || len(h.Addrs) != 1 {
		t.Fatalf("host = %+v", h)
	}
	got := tally(t, f.Records())
	if got["dns-resolve/allowed"] != 1 || got["tcp-banner/allowed"] != 1 || got["dns-recheck/refused"] != 1 || len(got) != 3 {
		t.Fatalf("records = %v", got)
	}
	if len(f.Dials()) != 0 || f.Accepted("192.0.2.10:443") != 0 {
		t.Fatalf("dials = %v: the changed answer must be refused before a connection", f.Dials())
	}
}

func TestAWarrantRevokedDuringARunStopsTheRunAtTheNextDecision(t *testing.T) {
	dns := map[string]string{"a.example.com": "192.0.2.10", "b.example.com": "192.0.2.11", "c.example.com": "192.0.2.12"}
	f := transport.NewProbeFixture(t, []string{"a.example.com", "b.example.com", "c.example.com"}, dns, transport.ProbeOptions{})
	for _, a := range []string{"192.0.2.10:443", "192.0.2.11:443", "192.0.2.12:443"} {
		f.Serve(a, "")
	}
	f.OnDial(func(string) { f.Revoke() }) // the operator ends the warrant while the first connection is made

	scope := scopeOf(t, "a.example.com", "b.example.com", "c.example.com")
	res, err := enum.CheckLiveness(t.Context(), f.Prober(), enum.NewPlan(scope, nil), liveConfig(f, 1))
	if !errors.Is(err, authz.ErrNotActive) || !errors.Is(err, transport.ErrRefused) {
		t.Fatalf("err = %v, want the run to stop on the refusal and say why", err)
	}
	if h := hostByName(t, res, "a.example.com"); h.State != enum.StateLive {
		t.Errorf("a = %+v: it was reached while the warrant was active", h)
	}
	if h := hostByName(t, res, "b.example.com"); h.State != enum.StateRefused {
		t.Errorf("b = %+v", h)
	}
	if h := hostByName(t, res, "c.example.com"); h.State != enum.StateNotChecked || !strings.Contains(h.Why, "stopped") {
		t.Errorf("c = %+v: it should not have been asked about", h)
	}
	got := tally(t, f.Records())
	// a: a lookup and a contact. b: one refused lookup. c: nothing.
	if got["dns-resolve/allowed"] != 1 || got["tcp-banner/allowed"] != 1 || got["dns-resolve/refused"] != 1 || len(got) != 3 {
		t.Fatalf("records = %v", got)
	}
	if len(f.Dials()) != 1 {
		t.Errorf("dials = %v", f.Dials())
	}
}

func TestARunIsBoundedByTheLimitsAndEveryRecordIsAccountedFor(t *testing.T) {
	dns := map[string]string{}
	var scope []string
	for i := range 12 {
		n := fmt.Sprintf("h%02d.example.com", i)
		scope = append(scope, n)
		dns[n] = fmt.Sprintf("192.0.2.%d", 10+i)
	}
	f := transport.NewProbeFixture(t, scope, dns, transport.ProbeOptions{})
	for i := range 12 {
		if i%2 == 0 {
			f.Serve(fmt.Sprintf("192.0.2.%d:443", 10+i), "")
		}
	}
	cfg := liveConfig(f, 4)
	cfg.MaxHosts = 8
	res, err := enum.CheckLiveness(t.Context(), f.Prober(), enum.NewPlan(scopeOf(t, scope...), nil), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Hosts) != 8 || res.Cut != 4 {
		t.Fatalf("hosts %d cut %d", len(res.Hosts), res.Cut)
	}
	if res.Count(enum.StateLive) != 4 || res.Count(enum.StateNoAnswer) != 4 {
		t.Errorf("live %d no-answer %d", res.Count(enum.StateLive), res.Count(enum.StateNoAnswer))
	}
	// 8 lookups, 4 answered on the first port and 4 asked twice: 12 contacts. Four
	// workers wrote their records into one chain, which still verifies (Records
	// checks it), and the counts match the log exactly.
	recs := f.Records()
	if res.Lookups != 8 || res.Contacts != 12 || len(recs) != res.Lookups+res.Contacts {
		t.Fatalf("lookups %d contacts %d records %d", res.Lookups, res.Contacts, len(recs))
	}
	seen := map[string]bool{}
	for _, r := range recs {
		seen[r.Entry.Target] = true
	}
	if len(seen) != 8 {
		t.Errorf("records name %d hosts, want 8", len(seen))
	}
	for _, l := range f.Lookups() {
		if l > "h07.example.com" {
			t.Errorf("a name past the limit was looked up: %s", l)
		}
	}
}

func TestAScopeOfAWildcardAndARangeIsNotSweptAndAsksNothing(t *testing.T) {
	f := transport.NewProbeFixture(t, []string{"*.example.com", "192.0.2.0/24"}, map[string]string{"www.example.com": "192.0.2.10"}, transport.ProbeOptions{})
	f.Serve("192.0.2.10:443", "")
	scope := scopeOf(t, "*.example.com", "192.0.2.0/24")
	res, err := enum.CheckLiveness(t.Context(), f.Prober(), enum.NewPlan(scope, nil), liveConfig(f, 1))
	if err != nil || len(res.Hosts) != 0 {
		t.Fatalf("err %v result %+v", err, res)
	}
	if len(f.Records()) != 0 || len(f.Lookups()) != 0 || len(f.Dials()) != 0 {
		t.Fatalf("records %d lookups %v dials %v", len(f.Records()), f.Lookups(), f.Dials())
	}
}

func TestFromPassiveSourcesToLivenessOnlyTheCoveredNamesAreAsked(t *testing.T) {
	// The whole path after discovery: candidates from a source, merged against the
	// scope, then checked. Names the source made up never reach the transport.
	dns := map[string]string{"www.example.com": "192.0.2.10", "mail.example.com": "192.0.2.11"}
	f := transport.NewProbeFixture(t, []string{"*.example.com"}, dns, transport.ProbeOptions{})
	f.Serve("192.0.2.10:443", "")
	scope := scopeOf(t, "*.example.com")

	found := discovery.Result{Candidates: []discovery.Candidate{
		{Name: "www.example.com", Source: discovery.SourceCT},
		{Name: "mail.example.com", Source: discovery.SourcePassiveDNS},
		{Name: "www.example.org", Source: discovery.SourceCT},
		{Name: "x.y.example.com", Source: discovery.SourcePublicRecords}, // two labels under a single-label wildcard
	}}
	merged := discovery.Merge(scope, discovery.Limits{MaxRecords: 100, MaxCandidates: 100}, found)
	plan := enum.NewPlan(scope, merged.Candidates)
	res, err := enum.CheckLiveness(t.Context(), f.Prober(), plan, liveConfig(f, 1))
	if err != nil {
		t.Fatal(err)
	}
	if got := hostByName(t, res, "www.example.com"); got.State != enum.StateLive || len(got.Sources) != 1 || got.Sources[0] != discovery.SourceCT || got.Origin != enum.OriginDiscovered {
		t.Errorf("www = %+v", got)
	}
	if got := hostByName(t, res, "mail.example.com"); got.State != enum.StateNoAnswer {
		t.Errorf("mail = %+v", got)
	}
	if len(res.Hosts) != 2 || res.NotInScope != 2 {
		t.Errorf("hosts %d, not in scope %d", len(res.Hosts), res.NotInScope)
	}
	for _, l := range f.Lookups() {
		if l != "www.example.com" && l != "mail.example.com" {
			t.Errorf("looked up %s", l)
		}
	}
	// The candidates themselves are still unverified: the fact is in the result.
	for _, c := range merged.Candidates {
		if c.Status != discovery.StatusUnverified {
			t.Errorf("%s is %s", c.Name, c.Status)
		}
	}
}
