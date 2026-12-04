package authz

import (
	"errors"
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
