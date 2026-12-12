package authz

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// sourceEngine builds an engine whose one warrant, w-1, has the given scope and
// tier, with the given NAT64 prefixes declared.
func sourceEngine(t *testing.T, scope []string, tier Tier, prefixes ...string) (*Engine, *MemorySink, Warrant, time.Time) {
	t.Helper()
	st := NewMemoryStore(DefaultLimits())
	w := sampleWarrant("w-1")
	w.Scope = scope
	w.Tier = tier
	if err := st.Put(w); err != nil {
		t.Fatal(err)
	}
	sink := &MemorySink{}
	e, err := NewEngine(st, NewAuditLog(sink), DefaultLimits(), WithNAT64Prefixes(mustNAT64(t, prefixes...)))
	if err != nil {
		t.Fatal(err)
	}
	return e, sink, w, w.NotBefore.Add(time.Hour)
}

func lookup(subject string) Request {
	return Request{WarrantID: "w-1", RunID: "run-1", Host: subject, Action: "passive-lookup",
		Detail: "source certificate-transparency"}
}

func TestALookupAtASourceIsDecidedAtThePassiveTierAndRecorded(t *testing.T) {
	// Whatever the warrant permits, a lookup is passive, and the record says so.
	for _, tier := range []Tier{TierPassive, TierActiveSafe, TierIntrusive} {
		e, sink, _, now := sourceEngine(t, []string{"example.com"}, tier)
		if err := e.DecideSource(lookup("example.com"), "ct.example.net", now); err != nil {
			t.Fatalf("warrant at %s: %v", tier, err)
		}
		recs := sink.Records()
		if len(recs) != 1 {
			t.Fatalf("records: %+v", recs)
		}
		got := recs[0].Entry
		if got.Outcome != OutcomeAllowed || got.Tier != "passive" || got.Target != "example.com" ||
			got.Action != "passive-lookup" || got.WarrantID != "w-1" || got.RunID != "run-1" ||
			got.Detail != "source certificate-transparency" {
			t.Errorf("warrant at %s: record %+v", tier, got)
		}
	}
}

func TestALookupCannotBeMadeAtAHigherTierOrWithAnApproval(t *testing.T) {
	e, sink, w, now := sourceEngine(t, []string{"example.com"}, TierPassive)
	req := lookup("example.com")
	req.Tier = TierIntrusive
	req.Approval = &Approval{RunID: "run-1", ApprovedBy: "op", At: w.NotBefore.Add(time.Minute)}
	// The warrant only permits passive. If the tier on the request were honoured
	// this would be refused as too high; it is not, and it is not recorded as
	// anything but passive either.
	if err := e.DecideSource(req, "ct.example.net", now); err != nil {
		t.Fatalf("the lookup is passive whatever the request says: %v", err)
	}
	if got := sink.Records()[0].Entry.Tier; got != "passive" {
		t.Fatalf("recorded at tier %q", got)
	}
}

func TestALookupIsRefusedWhenTheWarrantDoesNotAllowIt(t *testing.T) {
	e, sink, w, now := sourceEngine(t, []string{"example.com", "*.example.org", "192.0.2.0/24"}, TierPassive)
	cases := []struct {
		name    string
		req     Request
		source  string
		at      time.Time
		want    error
		reasonH string // text the recorded reason must contain
	}{
		{"subject outside the scope", lookup("example.net"), "ct.example.net", now, ErrOutOfScope, ""},
		{"a name under the subject is not the subject", lookup("www.example.com"), "ct.example.net", now, ErrOutOfScope, ""},
		{"the wildcard apex is not covered", lookup("example.org"), "ct.example.net", now, ErrOutOfScope, ""},
		{"unknown warrant", Request{WarrantID: "nope", Host: "example.com"}, "ct.example.net", now, ErrWarrantNotFound, ""},
		{"before the window", lookup("example.com"), "ct.example.net", w.NotBefore.Add(-time.Second), ErrNotActive, ""},
		{"after the window", lookup("example.com"), "ct.example.net", w.NotAfter, ErrNotActive, ""},
		{"the source is a name the scope lists", lookup("example.com"), "example.com", now, ErrSourceInScope, "example.com"},
		{"the source is in a different case", lookup("example.com"), "EXAMPLE.com", now, ErrSourceInScope, ""},
		{"the source has a trailing dot", lookup("example.com"), "example.com.", now, ErrSourceInScope, ""},
		{"the source is under a wildcard", lookup("example.com"), "ct.example.org", now, ErrSourceInScope, "ct.example.org"},
		{"the source is an address", lookup("example.com"), "198.51.100.7", now, ErrBadSourceHost, ""},
		{"the source is an address the scope covers", lookup("example.com"), "192.0.2.9", now, ErrBadSourceHost, ""},
		{"the source is empty", lookup("example.com"), "", now, ErrBadSourceHost, ""},
		{"the source has a path", lookup("example.com"), "ct.example.net/x", now, ErrBadSourceHost, ""},
		{"the source has a port", lookup("example.com"), "ct.example.net:8443", now, ErrBadSourceHost, ""},
		{"the source has userinfo", lookup("example.com"), "a@ct.example.net", now, ErrBadSourceHost, ""},
	}
	for _, c := range cases {
		err := e.DecideSource(c.req, c.source, c.at)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
		if c.reasonH != "" && (err == nil || !strings.Contains(err.Error(), c.reasonH)) {
			t.Errorf("%s: the refusal does not say which source: %v", c.name, err)
		}
	}
	recs := sink.Records()
	if len(recs) != len(cases) {
		t.Fatalf("got %d records for %d refusals", len(recs), len(cases))
	}
	for i, r := range recs {
		if r.Entry.Outcome != OutcomeRefused || r.Entry.Reason == "" {
			t.Errorf("%s: not recorded as a refusal: %+v", cases[i].name, r.Entry)
		}
		if r.Entry.Tier != "passive" {
			t.Errorf("%s: recorded at tier %q", cases[i].name, r.Entry.Tier)
		}
	}
	if err := VerifyChain(recs); err != nil {
		t.Fatal(err)
	}
}

func TestALookupIsRefusedAfterRevocation(t *testing.T) {
	e, _, _, now := sourceEngine(t, []string{"example.com"}, TierPassive)
	if err := e.DecideSource(lookup("example.com"), "ct.example.net", now); err != nil {
		t.Fatal(err)
	}
	if err := e.store.Revoke("w-1", now); err != nil {
		t.Fatal(err)
	}
	if err := e.DecideSource(lookup("example.com"), "ct.example.net", now.Add(time.Second)); !errors.Is(err, ErrNotActive) {
		t.Fatalf("a revoked warrant still allowed a lookup: %v", err)
	}
}

func TestALookupIsRefusedWhenItCannotBeRecorded(t *testing.T) {
	st := NewMemoryStore(DefaultLimits())
	w := sampleWarrant("w-1")
	w.Scope = []string{"example.com"}
	if err := st.Put(w); err != nil {
		t.Fatal(err)
	}
	e, _ := NewEngine(st, NewAuditLog(failSink{}), DefaultLimits())
	err := e.DecideSource(lookup("example.com"), "ct.example.net", w.NotBefore.Add(time.Hour))
	if err == nil || !strings.Contains(err.Error(), "could not be recorded") {
		t.Fatalf("a lookup was allowed without a record: %v", err)
	}
}

func TestASourceAtAPublicAddressIsAllowedWithoutAnotherRecord(t *testing.T) {
	e, sink, _, now := sourceEngine(t, []string{"example.com", "10.0.0.0/30", "198.51.100.0/24"}, TierPassive)
	for _, as := range [][]string{
		{"192.0.2.10"}, {"203.0.113.9"}, {"2001:db8::1"}, {"192.0.2.10", "2001:db8::1"},
		{"::ffff:192.0.2.10"},
		{"64:ff9b::c000:20a"}, {"2002:c000:20a::1"}, // wrapped, and the address inside is public and not covered
	} {
		if err := e.CheckSourceAnswer(lookup("example.com"), "ct.example.net", addrs(t, as...), now); err != nil {
			t.Errorf("%v: %v", as, err)
		}
	}
	if n := len(sink.Records()); n != 0 {
		t.Fatalf("an allowed answer wrote %d records: one lookup must stay one record", n)
	}
}

func TestASourceAtAnAddressItMustNotUseIsRefused(t *testing.T) {
	// The scope names 10.0.0.0/30 and 192.0.2.0/24. Naming an address makes it
	// the target, not an acceptable place for a source to be.
	e, sink, w, now := sourceEngine(t, []string{"example.com", "10.0.0.0/30", "192.0.2.0/24", "2001:db8:aa::/48"}, TierPassive)
	cases := []struct {
		name   string
		source string
		addrs  []string
		at     time.Time
		want   error
		also   error
	}{
		{"loopback", "ct.example.net", []string{"127.0.0.1"}, now, ErrAddressNotPermitted, nil},
		{"IPv6 loopback", "ct.example.net", []string{"::1"}, now, ErrAddressNotPermitted, nil},
		{"private", "ct.example.net", []string{"192.168.1.1"}, now, ErrAddressNotPermitted, nil},
		{"cloud metadata", "ct.example.net", []string{"169.254.169.254"}, now, ErrAddressNotPermitted, nil},
		{"private and the scope names it", "ct.example.net", []string{"10.0.0.2"}, now, ErrAddressNotPermitted, nil},
		{"loopback behind NAT64", "ct.example.net", []string{"64:ff9b::7f00:1"}, now, ErrAddressNotPermitted, nil},
		{"link-local IPv6", "ct.example.net", []string{"fe80::1"}, now, ErrAddressNotPermitted, nil},
		{"unassigned IPv6 space", "ct.example.net", []string{"4000::1"}, now, ErrAddressNotPermitted, nil},
		{"a zone", "ct.example.net", []string{"2001:db8::1%eth0"}, now, ErrAddressNotPermitted, nil},
		{"one bad address spoils the answer", "ct.example.net", []string{"198.51.100.10", "127.0.0.1"}, now, ErrAddressNotPermitted, nil},
		{"the bad address first", "ct.example.net", []string{"10.0.0.1", "198.51.100.10"}, now, ErrAddressNotPermitted, nil},
		{"empty answer", "ct.example.net", nil, now, ErrAddressNotPermitted, nil},
		// Public, but the warrant covers it: asking there would contact the target.
		{"a public address the scope covers", "ct.example.net", []string{"192.0.2.10"}, now, ErrAddressNotPermitted, ErrSourceInScope},
		{"a covered address among others", "ct.example.net", []string{"198.51.100.10", "192.0.2.10"}, now, ErrAddressNotPermitted, ErrSourceInScope},
		{"a covered IPv6 address", "ct.example.net", []string{"2001:db8:aa::5"}, now, ErrAddressNotPermitted, ErrSourceInScope},
		{"a covered address, written mapped", "ct.example.net", []string{"::ffff:192.0.2.10"}, now, ErrAddressNotPermitted, ErrSourceInScope},
		{"a covered address behind NAT64", "ct.example.net", []string{"64:ff9b::c000:20a"}, now, ErrAddressNotPermitted, ErrSourceInScope},
		{"a covered address behind 6to4", "ct.example.net", []string{"2002:c000:20a::1"}, now, ErrAddressNotPermitted, ErrSourceInScope},
		// The source itself, the subject, the warrant.
		{"the source is in scope", "example.com", []string{"198.51.100.10"}, now, ErrSourceInScope, nil},
		{"the source is not a host name", "198.51.100.10", []string{"198.51.100.10"}, now, ErrBadSourceHost, nil},
		{"the subject is not covered", "ct.example.net", []string{"198.51.100.10"}, now, ErrOutOfScope, nil},
		{"the warrant ended since the decision", "ct.example.net", []string{"198.51.100.10"}, w.NotAfter.Add(time.Second), ErrNotActive, nil},
	}
	for _, c := range cases {
		req := lookup("example.com")
		if c.name == "the subject is not covered" {
			req = lookup("example.net")
		}
		err := e.CheckSourceAnswer(req, c.source, addrs(t, c.addrs...), c.at)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
		if c.also != nil && !errors.Is(err, c.also) {
			t.Errorf("%s: got %v, want it to wrap %v too", c.name, err, c.also)
		}
	}
	unknown := Request{WarrantID: "nope", Host: "example.com"}
	if err := e.CheckSourceAnswer(unknown, "ct.example.net", addrs(t, "198.51.100.10"), now); !errors.Is(err, ErrWarrantNotFound) {
		t.Errorf("unknown warrant: got %v", err)
	}

	recs := sink.Records()
	if len(recs) != len(cases)+1 {
		t.Fatalf("got %d records, want %d", len(recs), len(cases)+1)
	}
	for i, r := range recs {
		if r.Entry.Action != ActionDNSRecheck || r.Entry.Outcome != OutcomeRefused || r.Entry.Reason == "" || r.Entry.Tier != "passive" {
			t.Errorf("record %d is not a recorded passive refusal: %+v", i, r.Entry)
		}
	}
	// The record is about the server that was asked, and keeps the context.
	first := recs[0].Entry
	if first.Target != "ct.example.net" || first.WarrantID != "w-1" || first.RunID != "run-1" ||
		first.Detail != "source certificate-transparency" {
		t.Errorf("record lost its context: %+v", first)
	}
	if err := VerifyChain(recs); err != nil {
		t.Fatal(err)
	}
}

func TestADeclaredPrefixIsJudgedForASourceToo(t *testing.T) {
	e, sink, _, now := sourceEngine(t, []string{"example.com", "10.0.0.0/30", "192.0.2.0/24"}, TierPassive, "2001:db8:64::/96")
	req := lookup("example.com")
	// 192.0.2.10 inside the declared prefix: public, but the warrant covers it.
	if err := e.CheckSourceAnswer(req, "ct.example.net", addrs(t, "2001:db8:64::c000:20a"), now); !errors.Is(err, ErrSourceInScope) {
		t.Errorf("an address the warrant covers, behind a declared prefix: %v", err)
	}
	// 10.0.0.1 inside it: not public.
	if err := e.CheckSourceAnswer(req, "ct.example.net", addrs(t, "2001:db8:64::a00:1"), now); !errors.Is(err, ErrAddressNotPermitted) {
		t.Errorf("a private address behind a declared prefix: %v", err)
	}
	// 198.51.100.7 inside it: public and not covered.
	if err := e.CheckSourceAnswer(req, "ct.example.net", addrs(t, "2001:db8:64::c633:6407"), now); err != nil {
		t.Errorf("a public address behind a declared prefix: %v", err)
	}
	if n := len(sink.Records()); n != 2 {
		t.Errorf("records = %d, want the two refusals", n)
	}

	// An engine that was never told the prefix sees ordinary global space, which
	// is why the transport insists the two agree.
	plain, _, _, now := sourceEngine(t, []string{"example.com", "192.0.2.0/24"}, TierPassive)
	if err := plain.CheckSourceAnswer(req, "ct.example.net", addrs(t, "2001:db8:64::c000:20a"), now); err != nil {
		t.Errorf("without the declaration the address is an ordinary one: %v", err)
	}
}

func TestASourceRefusalIsStillARefusalWhenItCannotBeRecorded(t *testing.T) {
	st := NewMemoryStore(DefaultLimits())
	w := sampleWarrant("w-1")
	w.Scope = []string{"example.com"}
	if err := st.Put(w); err != nil {
		t.Fatal(err)
	}
	e, _ := NewEngine(st, NewAuditLog(failSink{}), DefaultLimits())
	err := e.CheckSourceAnswer(lookup("example.com"), "ct.example.net", addrs(t, "127.0.0.1"), w.NotBefore.Add(time.Hour))
	if !errors.Is(err, ErrAddressNotPermitted) {
		t.Fatalf("a failed audit write must not turn a refusal into an allow: %v", err)
	}
	if !strings.Contains(err.Error(), "could not be recorded") {
		t.Fatalf("the operator is not told the refusal went unrecorded: %v", err)
	}
}

func TestTheRefusalForASourceSaysWhatWasWrong(t *testing.T) {
	e, _, _, now := sourceEngine(t, []string{"example.com", "192.0.2.0/24"}, TierPassive)
	for _, c := range []struct {
		addr string
		want []string
	}{
		{"169.254.169.254", []string{"ct.example.net", "169.254.169.254", "link-local", "public address"}},
		{"192.0.2.10", []string{"ct.example.net", "192.0.2.10", "the warrant covers", "contact the target"}},
		{"64:ff9b::a9fe:a9fe", []string{"NAT64", "link-local"}},
	} {
		err := e.CheckSourceAnswer(lookup("example.com"), "ct.example.net", addrs(t, c.addr), now)
		if err == nil {
			t.Fatalf("%s: allowed", c.addr)
		}
		for _, w := range c.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: %q is missing %q", c.addr, err, w)
			}
		}
	}
}

func TestEmbeddedAddrReadsOnlyWhatAGatewayProduces(t *testing.T) {
	nat := mustNAT64(t, "2001:db8:64::/96", "2001:db8:6464::/48")
	for in, want := range map[string]string{
		"64:ff9b::c000:20a":      "192.0.2.10",
		"2002:c000:20a::1":       "192.0.2.10",
		"2001:db8:64::c633:6407": "198.51.100.7",
		"::ffff:192.0.2.10":      "", // a mapped address is IPv4, not a gateway form
		"192.0.2.10":             "",
		"2001:db8::1":            "",
		// Under a declared /48 the IPv4 address skips bits 64-71, which must be zero.
		"2001:db8:6464:c000:2:a00::": "192.0.2.10",
		"2001:db8:6464:c000:2:a01::": "", // a stray bit after the address: not what a gateway produces
	} {
		got, ok := embeddedAddr(netip.MustParseAddr(in), nat)
		switch {
		case want == "" && ok:
			t.Errorf("%s: read %s out of an address that is not a gateway form", in, got)
		case want != "" && (!ok || got.String() != want):
			t.Errorf("%s: got %v %v, want %s", in, got, ok, want)
		}
	}
}
