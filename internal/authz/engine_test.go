package authz

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func testEngine(t *testing.T, tier Tier) (*Engine, *MemorySink, time.Time) {
	t.Helper()
	st := NewMemoryStore(DefaultLimits())
	w := sampleWarrant("w-1")
	w.Tier = tier
	if err := st.Put(w); err != nil {
		t.Fatal(err)
	}
	sink := &MemorySink{}
	e, err := NewEngine(st, NewAuditLog(sink), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return e, sink, w.NotBefore.Add(time.Hour)
}

func TestDecideAllowsAndAudits(t *testing.T) {
	e, sink, now := testEngine(t, TierActiveSafe)
	err := e.Decide(Request{WarrantID: "w-1", Host: "www.example.com", Tier: TierPassive, Action: "http-get"}, now)
	if err != nil {
		t.Fatal(err)
	}
	r := sink.Records()
	if len(r) != 1 || r[0].Entry.Outcome != OutcomeAllowed || r[0].Entry.Target != "www.example.com" {
		t.Fatalf("unexpected audit %+v", r)
	}
}

func TestDecideRefusalsAreAudited(t *testing.T) {
	e, sink, now := testEngine(t, TierPassive)
	cases := []struct {
		name string
		req  Request
		want error
	}{
		{"unknown warrant", Request{WarrantID: "nope", Host: "a.example.com", Tier: TierPassive}, ErrWarrantNotFound},
		{"out of scope", Request{WarrantID: "w-1", Host: "other.example.net", Tier: TierPassive}, ErrOutOfScope},
		{"tier too high", Request{WarrantID: "w-1", Host: "a.example.com", Tier: TierActiveSafe}, ErrTierTooHigh},
	}
	for _, c := range cases {
		if err := e.Decide(c.req, now); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
	recs := sink.Records()
	if len(recs) != len(cases) {
		t.Fatalf("got %d records, want %d", len(recs), len(cases))
	}
	for _, r := range recs {
		if r.Entry.Outcome != OutcomeRefused || r.Entry.Reason == "" {
			t.Errorf("refusal not recorded properly: %+v", r)
		}
	}
	if err := VerifyChain(recs); err != nil {
		t.Fatal(err)
	}
}

func TestDecideRefusesAfterRevocation(t *testing.T) {
	e, _, now := testEngine(t, TierPassive)
	req := Request{WarrantID: "w-1", Host: "a.example.com", Tier: TierPassive}
	if err := e.Decide(req, now); err != nil {
		t.Fatal(err)
	}
	if err := e.store.Revoke("w-1", now); err != nil {
		t.Fatal(err)
	}
	if err := e.Decide(req, now.Add(time.Second)); !errors.Is(err, ErrNotActive) {
		t.Fatalf("want ErrNotActive, got %v", err)
	}
}

func TestDecideFailsClosedWhenAuditFails(t *testing.T) {
	st := NewMemoryStore(DefaultLimits())
	w := sampleWarrant("w-1")
	_ = st.Put(w)
	e, _ := NewEngine(st, NewAuditLog(failSink{}), DefaultLimits())
	err := e.Decide(Request{WarrantID: "w-1", Host: "a.example.com", Tier: TierPassive}, w.NotBefore.Add(time.Hour))
	if err == nil {
		t.Fatal("allowed an action that could not be audited")
	}
}

func TestNewEngineRequiresParts(t *testing.T) {
	if _, err := NewEngine(nil, nil, DefaultLimits()); err == nil {
		t.Fatal("expected error")
	}
}

func TestDecideRecordsDetail(t *testing.T) {
	e, sink, now := testEngine(t, TierActiveSafe)
	req := Request{WarrantID: "w-1", Host: "a.example.com", Tier: TierActiveSafe, Action: "http-get", Detail: "GET https://a.example.com/"}
	if err := e.Decide(req, now); err != nil {
		t.Fatal(err)
	}
	if got := sink.Records()[0].Entry.Detail; got != req.Detail {
		t.Fatalf("detail = %q", got)
	}
}

// resolvedEngine builds an engine whose warrant names one host range so the
// tests can tell "named" addresses from merely public ones.
func resolvedEngine(t *testing.T) (*Engine, *MemorySink, Warrant, time.Time) {
	t.Helper()
	st := NewMemoryStore(DefaultLimits())
	w := sampleWarrant("w-1")
	w.Scope = []string{"app.example.com", "10.0.0.0/30"}
	w.Tier = TierActiveSafe
	if err := st.Put(w); err != nil {
		t.Fatal(err)
	}
	sink := &MemorySink{}
	e, err := NewEngine(st, NewAuditLog(sink), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return e, sink, w, w.NotBefore.Add(time.Hour)
}

func TestCheckResolvedAllowsWithoutAnotherRecord(t *testing.T) {
	e, sink, _, now := resolvedEngine(t)
	for _, as := range [][]string{
		{"192.0.2.10"}, {"2001:db8::1"}, {"10.0.0.2"}, {"192.0.2.10", "10.0.0.1"},
		{"64:ff9b::c000:20a"}, {"2002:c000:20a::1"}, // wrapped, and the address inside is public
	} {
		req := Request{WarrantID: "w-1", Host: "app.example.com", Tier: TierActiveSafe}
		if err := e.CheckResolved(req, addrs(t, as...), now); err != nil {
			t.Errorf("%v: %v", as, err)
		}
	}
	// The request was recorded by Decide; an allowed re-check must add nothing,
	// or one request would no longer mean one record.
	if n := len(sink.Records()); n != 0 {
		t.Fatalf("an allowed re-check wrote %d records", n)
	}
}

func TestCheckResolvedRefusalsAreAudited(t *testing.T) {
	e, sink, w, now := resolvedEngine(t)
	cases := []struct {
		name  string
		host  string
		addrs []string
		now   time.Time
		want  error
	}{
		{"loopback", "app.example.com", []string{"127.0.0.1"}, now, ErrAddressNotPermitted},
		{"cloud metadata", "app.example.com", []string{"169.254.169.254"}, now, ErrAddressNotPermitted},
		{"private not named", "app.example.com", []string{"192.168.1.1"}, now, ErrAddressNotPermitted},
		{"cloud metadata behind NAT64", "app.example.com", []string{"64:ff9b::a9fe:a9fe"}, now, ErrAddressNotPermitted},
		{"loopback behind 6to4", "app.example.com", []string{"2002:7f00:1::1"}, now, ErrAddressNotPermitted},
		{"benchmarking space", "app.example.com", []string{"198.18.0.1"}, now, ErrAddressNotPermitted},
		{"one bad address spoils the answer", "app.example.com", []string{"192.0.2.10", "127.0.0.1"}, now, ErrAddressNotPermitted},
		{"empty answer", "app.example.com", nil, now, ErrAddressNotPermitted},
		{"host out of scope even if address is named", "evil.example.net", []string{"10.0.0.1"}, now, ErrOutOfScope},
		{"warrant ended since the decision", "app.example.com", []string{"192.0.2.10"}, w.NotAfter.Add(time.Second), ErrNotActive},
	}
	for _, c := range cases {
		req := Request{WarrantID: "w-1", RunID: "run-1", Host: c.host, Tier: TierActiveSafe, Detail: "GET https://" + c.host + "/"}
		err := e.CheckResolved(req, addrs(t, c.addrs...), c.now)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
	unknown := Request{WarrantID: "nope", Host: "app.example.com", Tier: TierActiveSafe}
	if err := e.CheckResolved(unknown, addrs(t, "192.0.2.10"), now); !errors.Is(err, ErrWarrantNotFound) {
		t.Errorf("unknown warrant: got %v", err)
	}

	recs := sink.Records()
	if len(recs) != len(cases)+1 {
		t.Fatalf("got %d records, want %d", len(recs), len(cases)+1)
	}
	for i, r := range recs {
		if r.Entry.Action != ActionDNSRecheck || r.Entry.Outcome != OutcomeRefused || r.Entry.Reason == "" {
			t.Errorf("record %d is not a recorded refusal: %+v", i, r.Entry)
		}
	}
	if recs[0].Entry.WarrantID != "w-1" || recs[0].Entry.RunID != "run-1" || recs[0].Entry.Detail != "GET https://app.example.com/" {
		t.Errorf("record lost its context: %+v", recs[0].Entry)
	}
	if err := VerifyChain(recs); err != nil {
		t.Fatal(err)
	}
}

func TestCheckResolvedStillRefusesWhenTheRefusalCannotBeRecorded(t *testing.T) {
	st := NewMemoryStore(DefaultLimits())
	w := sampleWarrant("w-1")
	if err := st.Put(w); err != nil {
		t.Fatal(err)
	}
	e, _ := NewEngine(st, NewAuditLog(failSink{}), DefaultLimits())
	req := Request{WarrantID: "w-1", Host: "a.example.com", Tier: TierPassive}
	err := e.CheckResolved(req, addrs(t, "127.0.0.1"), w.NotBefore.Add(time.Hour))
	if !errors.Is(err, ErrAddressNotPermitted) {
		t.Fatalf("a failed audit write must not turn a refusal into an allow: %v", err)
	}
	if !strings.Contains(err.Error(), "could not be recorded") {
		t.Fatalf("the operator is not told the refusal went unrecorded: %v", err)
	}
}

// natEngine is resolvedEngine with a NAT64 prefix declared, or none.
func natEngine(t *testing.T, scope []string, prefixes ...string) (*Engine, *MemorySink, time.Time) {
	t.Helper()
	st := NewMemoryStore(DefaultLimits())
	w := sampleWarrant("w-1")
	w.Scope = scope
	w.Tier = TierActiveSafe
	if err := st.Put(w); err != nil {
		t.Fatal(err)
	}
	sink := &MemorySink{}
	e, err := NewEngine(st, NewAuditLog(sink), DefaultLimits(), WithNAT64Prefixes(mustNAT64(t, prefixes...)))
	if err != nil {
		t.Fatal(err)
	}
	return e, sink, w.NotBefore.Add(time.Hour)
}

func TestTheEngineJudgesDeclaredPrefixesWhenItRechecksAnAnswer(t *testing.T) {
	e, sink, now := natEngine(t, []string{"app.example.com"}, "2001:db8:64::/96")
	req := Request{WarrantID: "w-1", RunID: "run-1", Host: "app.example.com", Tier: TierActiveSafe, Detail: "GET https://app.example.com/"}

	// A public address behind the gateway is fine, and writes nothing.
	if err := e.CheckResolved(req, addrs(t, "192.0.2.10", "2001:db8:64::c000:20a"), now); err != nil {
		t.Fatal(err)
	}
	if n := len(sink.Records()); n != 0 {
		t.Fatalf("an allowed re-check wrote %d records", n)
	}

	// The cloud metadata address behind it is refused, and recorded with the
	// reason and the prefix.
	err := e.CheckResolved(req, addrs(t, "192.0.2.10", "2001:db8:64::a9fe:a9fe"), now)
	if !errors.Is(err, ErrAddressNotPermitted) {
		t.Fatalf("got %v", err)
	}
	recs := sink.Records()
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	r := recs[0].Entry
	if r.Action != ActionDNSRecheck || r.Outcome != OutcomeRefused || r.WarrantID != "w-1" {
		t.Fatalf("not a recorded refusal: %+v", r)
	}
	for _, want := range []string{"2001:db8:64::a9fe:a9fe", "NAT64", "2001:db8:64::/96", "169.254.169.254", "link-local"} {
		if !strings.Contains(r.Reason, want) {
			t.Errorf("the audit reason %q lacks %q", r.Reason, want)
		}
	}
}

// The same answer on an engine that was never told about the prefix is
// permitted: the declaration is what makes the difference, so an engine built
// without it must be noticed by whoever wires it (the transport does).
func TestAnEngineWithoutTheDeclarationTreatsThePrefixAsOrdinary(t *testing.T) {
	e, _, now := natEngine(t, []string{"app.example.com"})
	req := Request{WarrantID: "w-1", Host: "app.example.com", Tier: TierActiveSafe}
	if err := e.CheckResolved(req, addrs(t, "2001:db8:64::a9fe:a9fe"), now); err != nil {
		t.Fatalf("got %v", err)
	}
}

func TestTheEngineAppliesTheBroaderRangeRuleToDeclaredPrefixes(t *testing.T) {
	e, sink, now := natEngine(t, []string{"app.example.com", "2001:db8::/32"}, "2001:db8:64::/96")
	req := Request{WarrantID: "w-1", Host: "app.example.com", Tier: TierActiveSafe}
	if err := e.CheckResolved(req, addrs(t, "2001:db8:64::a00:1"), now); !errors.Is(err, ErrAddressNotPermitted) {
		t.Fatalf("the whole allocation vouched for a private address behind the gateway: %v", err)
	}
	if err := e.CheckResolved(req, addrs(t, "2001:db8::10", "2001:db8:64::c000:20a"), now); err != nil {
		t.Fatal(err)
	}
	if n := len(sink.Records()); n != 1 {
		t.Fatalf("got %d records, want 1", n)
	}
}

func TestTheEngineReportsItsPrefixes(t *testing.T) {
	e, _, _ := natEngine(t, []string{"app.example.com"}, "2001:db8:64::/96", "2001:db8:122::/48")
	got := e.NAT64Prefixes()
	if !got.Equal(mustNAT64(t, "2001:db8:122::/48", "2001:db8:64::/96")) {
		t.Fatalf("got %v", got)
	}
	// What the caller gets back cannot be used to change the engine's list.
	got.Prefixes()[0] = netip.MustParsePrefix("2001:db8::/32")
	if g := e.NAT64Prefixes().String(); g != "2001:db8:64::/96, 2001:db8:122::/48" {
		t.Fatalf("a caller changed the engine's prefixes: %s", g)
	}

	plain, _ := NewEngine(NewMemoryStore(DefaultLimits()), NewAuditLog(&MemorySink{}), DefaultLimits())
	if n := plain.NAT64Prefixes(); len(n.Prefixes()) != 0 || !n.Equal(NAT64Prefixes{}) {
		t.Fatalf("an engine built without the option declares %v", n)
	}
}
