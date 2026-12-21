package transport

// Tests for Prober.Resolve, the way a scanner asks which addresses a name in
// scope has. A lookup is an operation like a probe: it takes its slot under the
// rate limits, the engine decides and records it before the name is looked up,
// and the whole answer is judged against the warrant before anything is
// reported. It opens no connection, so no test here has a server to reach.

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
)

func addrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParseAddr(s)
	}
	return out
}

func sameAddrs(got, want []netip.Addr) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func TestAnInScopeNameIsReportedWithTheAddressesItResolvesTo(t *testing.T) {
	e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe,
		// Out of order, a repeat, and the same address written as IPv4-in-IPv6.
		withDNS(map[string]string{"app.example.com": "192.0.2.10 2001:db8::5 192.0.2.9 ::ffff:192.0.2.9 192.0.2.10"}))
	srv := e.listenRaw(silent)

	res, err := e.prober(authz.TierActiveSafe).Resolve(t.Context(), "app.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if res.Host != "app.example.com" || res.Truncated {
		t.Fatalf("got %+v", res)
	}
	if want := addrs("192.0.2.9", "192.0.2.10", "2001:db8::5"); !sameAddrs(res.Addrs, want) {
		t.Fatalf("addresses %v, want %v (sorted, once each, IPv4 before IPv6, unmapped)", res.Addrs, want)
	}
	if calls := e.resolver.Calls(); len(calls) != 1 || calls[0] != "app.example.com" {
		t.Fatalf("lookups: %v", calls)
	}
	recs := e.records()
	if len(recs) != 1 {
		t.Fatalf("records: %+v", recs)
	}
	got := recs[0].Entry
	if got.Outcome != authz.OutcomeAllowed || got.Action != "dns-resolve" || got.Target != "app.example.com" ||
		got.WarrantID != "w-1" || got.RunID != "run-1" || got.Tier != "active-safe" || !strings.Contains(got.Detail, "look up") {
		t.Fatalf("record: %+v", got)
	}
	// A lookup contacts nobody: no connection is made to the addresses it found.
	if srv.accepted.Load() != 0 {
		t.Fatal("a lookup opened a connection")
	}
}

func TestTheNameIsReportedAsGivenButJudgedLikeAnyOther(t *testing.T) {
	e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe,
		withDNS(map[string]string{"app.example.com": "192.0.2.10"}))
	for _, host := range []string{"App.Example.COM", "app.example.com."} {
		res, err := e.prober(authz.TierActiveSafe).Resolve(t.Context(), host)
		if err != nil {
			t.Fatalf("%q: %v", host, err)
		}
		if res.Host != host || !sameAddrs(res.Addrs, addrs("192.0.2.10")) {
			t.Fatalf("%q: got %+v", host, res)
		}
	}
	// A name that only looks like it is in scope is not.
	for _, host := range []string{"xapp.example.com", "app.example.com.example.net", "example.com"} {
		_, err := e.prober(authz.TierActiveSafe).Resolve(t.Context(), host)
		wantRefused(t, err, authz.ErrOutOfScope)
	}
}

func TestAnOutOfScopeNameIsNeverLookedUp(t *testing.T) {
	e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe,
		withDNS(map[string]string{"other.example.net": "192.0.2.10", "example.com": "192.0.2.11"}))
	for _, host := range []string{"other.example.net", "example.com", "a.b.app.example.com"} {
		res, err := e.prober(authz.TierActiveSafe).Resolve(t.Context(), host)
		wantRefused(t, err, authz.ErrOutOfScope)
		if res != nil {
			t.Fatalf("%s: a refused lookup returned %+v", host, res)
		}
	}
	// Asking is already telling: a name that is not the operator's must not reach
	// a resolver, and so must not be sent to whatever name servers it leads to.
	if calls := e.resolver.Calls(); len(calls) != 0 {
		t.Fatalf("looked up %v before the engine had decided", calls)
	}
	recs := e.records()
	if len(recs) != 3 {
		t.Fatalf("records: %+v", recs)
	}
	for _, r := range recs {
		if r.Entry.Outcome != authz.OutcomeRefused || r.Entry.Action != "dns-resolve" || r.Entry.WarrantID != "w-1" {
			t.Fatalf("record: %+v", r.Entry)
		}
	}
}

func TestOnlyTheReportIsCutAtTheLimitNotTheCheck(t *testing.T) {
	var answer []string
	for i := 1; i <= 20; i++ {
		answer = append(answer, fmt.Sprintf("192.0.2.%d", i))
	}
	limit := func(s *settings.Settings) { s.Network.MaxResolvedAddresses = 5 }

	t.Run("the report is cut and says so", func(t *testing.T) {
		e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe, withSettings(limit),
			withDNS(map[string]string{"app.example.com": strings.Join(answer, " ")}))
		res, err := e.prober(authz.TierActiveSafe).Resolve(t.Context(), "app.example.com")
		if err != nil {
			t.Fatal(err)
		}
		if !res.Truncated || !sameAddrs(res.Addrs, addrs("192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5")) {
			t.Fatalf("got %+v", res)
		}
	})
	t.Run("an answer of exactly the limit is not cut", func(t *testing.T) {
		e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe, withSettings(limit),
			withDNS(map[string]string{"app.example.com": strings.Join(answer[:5], " ")}))
		res, err := e.prober(authz.TierActiveSafe).Resolve(t.Context(), "app.example.com")
		if err != nil || res.Truncated || len(res.Addrs) != 5 {
			t.Fatalf("got %+v, %v", res, err)
		}
	})
	t.Run("repeats do not count towards the limit", func(t *testing.T) {
		e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe, withSettings(limit),
			withDNS(map[string]string{"app.example.com": strings.Repeat("192.0.2.1 192.0.2.2 ", 10)}))
		res, err := e.prober(authz.TierActiveSafe).Resolve(t.Context(), "app.example.com")
		if err != nil || res.Truncated || len(res.Addrs) != 2 {
			t.Fatalf("got %+v, %v", res, err)
		}
	})
	t.Run("an address past the limit is still judged", func(t *testing.T) {
		// IPv6 sorts after IPv4, so this address would be cut from the report. It
		// is in the answer all the same, and the answer is refused as a whole.
		e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe, withSettings(limit),
			withDNS(map[string]string{"app.example.com": strings.Join(answer, " ") + " ::1"}))
		res, err := e.prober(authz.TierActiveSafe).Resolve(t.Context(), "app.example.com")
		wantRefused(t, err, authz.ErrAddressNotPermitted)
		if res != nil {
			t.Fatalf("a refused answer reported %+v", res)
		}
	})
}

func TestAnAnswerWithAnAddressTheWarrantDoesNotPermitIsRefusedWhole(t *testing.T) {
	for name, answer := range map[string]string{
		"loopback":                      "127.0.0.1",
		"this network":                  "0.0.0.0",
		"private":                       "10.0.0.5",
		"private, 172 block":            "172.16.9.9",
		"private, 192.168 block":        "192.168.1.1",
		"shared address space":          "100.64.0.1",
		"the metadata address":          "169.254.169.254",
		"multicast":                     "224.0.0.1",
		"broadcast":                     "255.255.255.255",
		"IPv6 loopback":                 "::1",
		"IPv6 unique local":             "fd00::1",
		"IPv6 link local":               "fe80::1",
		"IPv4-mapped loopback":          "::ffff:127.0.0.1",
		"the metadata address by NAT64": "64:ff9b::a9fe:a9fe",
		"private by NAT64":              "64:ff9b::a00:5",
		"loopback by 6to4":              "2002:7f00:1::1",
		"a public and a private one":    "192.0.2.10 10.0.0.5",
		"a private one among many":      "192.0.2.1 192.0.2.2 192.0.2.3 10.0.0.5 192.0.2.4",
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe,
				withDNS(map[string]string{"app.example.com": answer}))
			srv := e.listenRaw(silent)

			res, err := e.prober(authz.TierActiveSafe).Resolve(t.Context(), "app.example.com")
			wantRefused(t, err, authz.ErrAddressNotPermitted)
			if res != nil {
				t.Fatalf("a refused answer reported %+v", res)
			}
			// The decision that allowed the lookup, then the refusal of its answer.
			recs := e.records()
			if len(recs) != 2 || recs[0].Entry.Outcome != authz.OutcomeAllowed || recs[0].Entry.Action != "dns-resolve" ||
				recs[1].Entry.Action != authz.ActionDNSRecheck || recs[1].Entry.Outcome != authz.OutcomeRefused ||
				recs[1].Entry.WarrantID != "w-1" || recs[1].Entry.Target != "app.example.com" {
				t.Fatalf("records: %+v", recs)
			}
			if srv.accepted.Load() != 0 {
				t.Fatal("a lookup opened a connection")
			}
		})
	}
}

func TestAnAddressTheWarrantNamesIsPermittedEvenIfItIsNotPublic(t *testing.T) {
	e := newEnv(t, []string{"app.example.com", "10.0.0.5"}, authz.TierActiveSafe,
		withDNS(map[string]string{"app.example.com": "10.0.0.5"}))
	res, err := e.prober(authz.TierActiveSafe).Resolve(t.Context(), "app.example.com")
	if err != nil || !sameAddrs(res.Addrs, addrs("10.0.0.5")) {
		t.Fatalf("got %+v, %v", res, err)
	}
	// Naming one private address names that address, not the next one.
	e = newEnv(t, []string{"app.example.com", "10.0.0.5"}, authz.TierActiveSafe,
		withDNS(map[string]string{"app.example.com": "10.0.0.5 10.0.0.6"}))
	_, err = e.prober(authz.TierActiveSafe).Resolve(t.Context(), "app.example.com")
	wantRefused(t, err, authz.ErrAddressNotPermitted)
}

func TestAnAddressIsJudgedNotLookedUp(t *testing.T) {
	e := newEnv(t, []string{"192.0.2.0/24", "10.0.0.5"}, authz.TierActiveSafe)
	p := e.prober(authz.TierActiveSafe)

	res, err := p.Resolve(t.Context(), "192.0.2.7")
	if err != nil || res.Host != "192.0.2.7" || !sameAddrs(res.Addrs, addrs("192.0.2.7")) {
		t.Fatalf("got %+v, %v", res, err)
	}
	res, err = p.Resolve(t.Context(), "10.0.0.5") // not public, but the warrant names it
	if err != nil || !sameAddrs(res.Addrs, addrs("10.0.0.5")) {
		t.Fatalf("got %+v, %v", res, err)
	}
	// Outside the warrant's range, and outside it even when the address is a
	// public one a name might have led to.
	for _, host := range []string{"127.0.0.1", "10.0.0.6", "198.51.100.1", "2001:db8::1"} {
		_, err = p.Resolve(t.Context(), host)
		wantRefused(t, err, authz.ErrOutOfScope)
	}
	if calls := e.resolver.Calls(); len(calls) != 0 {
		t.Fatalf("an address was sent to a resolver: %v", calls)
	}
	recs := e.records()
	if len(recs) != 6 {
		t.Fatalf("%d records, want one for each of the six attempts: %+v", len(recs), recs)
	}
	if d := recs[0].Entry.Detail; !strings.Contains(d, "needs no lookup") {
		t.Fatalf("the record for an address says %q, which suggests a lookup was made", d)
	}
}

func TestANameThatDoesNotExistIsNotARefusal(t *testing.T) {
	e := newEnv(t, []string{"*.example.com"}, authz.TierActiveSafe)
	res, err := e.prober(authz.TierActiveSafe).Resolve(t.Context(), "gone.example.com")
	if !errors.Is(err, ErrNoSuchHost) || errors.Is(err, ErrRefused) || res != nil {
		t.Fatalf("got %+v, %v, want ErrNoSuchHost and no refusal", res, err)
	}
	if !strings.Contains(err.Error(), "gone.example.com") {
		t.Fatalf("the error does not say which name: %v", err)
	}
	// The lookup was allowed and happened; there is nothing to re-check.
	recs := e.records()
	if len(recs) != 1 || recs[0].Entry.Outcome != authz.OutcomeAllowed {
		t.Fatalf("records: %+v", recs)
	}
}

func TestOnlyADefiniteAnswerOfNoSuchNameIsReportedAsOne(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"no such host":             {&net.DNSError{Err: "no such host", IsNotFound: true}, true},
		"no such host, wrapped":    {fmt.Errorf("resolver: %w", &net.DNSError{Err: "no such host", IsNotFound: true}), true},
		"a timeout":                {&net.DNSError{Err: "i/o timeout", IsTimeout: true}, false},
		"a server failure":         {&net.DNSError{Err: "server misbehaving", IsTemporary: true}, false},
		"an error that is not DNS": {errors.New("no such host"), false},
		"the context ending":       {context.Canceled, false},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe)
			e.resolver.fn = func(string, int) ([]netip.Addr, error) { return nil, tc.err }
			_, err := e.prober(authz.TierActiveSafe).Resolve(t.Context(), "app.example.com")
			if err == nil {
				t.Fatal("no error")
			}
			if got := errors.Is(err, ErrNoSuchHost); got != tc.want {
				t.Fatalf("ErrNoSuchHost = %v for %v, want %v", got, err, tc.want)
			}
			if errors.Is(err, ErrRefused) {
				t.Fatalf("a failed lookup is not a refusal: %v", err)
			}
		})
	}
}

func TestAnEmptyAnswerIsRefusedNotTakenForANameThatDoesNotExist(t *testing.T) {
	// The system resolver reports a name with no address as an error. A resolver
	// that answers with nothing and no error is not one the layer can rely on, and
	// the engine refuses an empty answer, as it does when connecting.
	e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe)
	e.resolver.fn = func(string, int) ([]netip.Addr, error) { return nil, nil }
	res, err := e.prober(authz.TierActiveSafe).Resolve(t.Context(), "app.example.com")
	wantRefused(t, err, authz.ErrAddressNotPermitted)
	if errors.Is(err, ErrNoSuchHost) || res != nil {
		t.Fatalf("got %+v, %v", res, err)
	}
	if recs := e.records(); len(recs) != 2 || recs[1].Entry.Action != authz.ActionDNSRecheck {
		t.Fatalf("records: %+v", recs)
	}
}

func TestAHostThatIsNotAPlainNameOrAddressIsNotLookedUp(t *testing.T) {
	for _, host := range notPlainHosts {
		e := newEnv(t, []string{"127.0.0.1", "*.example.com", "app.example.com"}, authz.TierActiveSafe,
			withDNS(map[string]string{"127.1": "127.0.0.1", "0x7f.1": "127.0.0.1"}))
		res, err := e.prober(authz.TierActiveSafe).Resolve(t.Context(), host)
		if !errors.Is(err, ErrInvalidRequest) || res != nil {
			t.Errorf("host %q: got %+v, %v, want an invalid-request error", host, res, err)
		}
		if len(e.resolver.Calls()) != 0 || len(e.records()) != 0 {
			t.Errorf("host %q: reached a resolver or the audit log", host)
		}
	}
}

func TestALookupWhoseContextHasEndedIsNotRecordedOrMade(t *testing.T) {
	e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe,
		withDNS(map[string]string{"app.example.com": "192.0.2.10"}))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := e.prober(authz.TierActiveSafe).Resolve(ctx, "app.example.com"); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if len(e.resolver.Calls()) != 0 || len(e.records()) != 0 {
		t.Fatal("a lookup whose context had ended was made or recorded")
	}
}

func TestALookupThatCannotBeRecordedIsNotMade(t *testing.T) {
	sink := &failingSink{after: 0}
	e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe, withSink(sink),
		withDNS(map[string]string{"app.example.com": "192.0.2.10"}))
	_, err := e.prober(authz.TierActiveSafe).Resolve(t.Context(), "app.example.com")
	wantRefused(t, err)
	if len(e.resolver.Calls()) != 0 {
		t.Fatal("a name was looked up although no record of it could be written")
	}
}

func TestALookupThatNeverAnswersEndsAtTheDialTimeout(t *testing.T) {
	e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe,
		withSettings(func(s *settings.Settings) { s.Timeouts.Dial = settings.Duration(50 * time.Millisecond) }))
	e.resolver.block = true
	start := time.Now()
	res, err := e.prober(authz.TierActiveSafe).Resolve(t.Context(), "app.example.com")
	if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrRefused) || errors.Is(err, ErrNoSuchHost) || res != nil {
		t.Fatalf("got %+v, %v", res, err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("took %v, the lookup was not held to the dial timeout", took)
	}
}

func TestACancelledLookupStopsAtOnce(t *testing.T) {
	e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe)
	e.resolver.block = true
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, err := e.prober(authz.TierActiveSafe).Resolve(ctx, "app.example.com")
		done <- err
	}()
	for deadline := time.Now().Add(5 * time.Second); len(e.resolver.Calls()) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the lookup never started")
		}
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a cancelled lookup kept waiting")
	}
}

// Rate limits.

func TestLookupsArePacedPerHost(t *testing.T) {
	e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe,
		withSettings(func(s *settings.Settings) { s.RateLimit = addrRates(100, 1, 100, 1) }),
		withDNS(map[string]string{"app.example.com": "192.0.2.10"}))
	p := e.prober(authz.TierActiveSafe)
	for range 3 {
		if _, err := p.Resolve(t.Context(), "app.example.com"); err != nil {
			t.Fatal(err)
		}
	}
	if got := longSleeps(e.clock); len(got) != 2 || !nearSecond(got[0]) || !nearSecond(got[1]) {
		t.Fatalf("slept %v, want two 1s waits from the host limit", got)
	}
}

func TestLookupsShareTheHostLimitWithTheProbesOfTheSameHost(t *testing.T) {
	e := newEnv(t, []string{"app.example.com", "127.0.0.1"}, authz.TierActiveSafe,
		withSettings(func(s *settings.Settings) { s.RateLimit = addrRates(100, 1, 100, 1) }),
		withDNS(map[string]string{"app.example.com": "127.0.0.1"}))
	srv := e.listenRaw(speaks("hi\n"))
	p := e.prober(authz.TierActiveSafe)
	if _, err := p.Resolve(t.Context(), "app.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Banner(t.Context(), "app.example.com", srv.port); err != nil {
		t.Fatal(err)
	}
	if got := longSleeps(e.clock); len(got) != 1 || !nearSecond(got[0]) {
		t.Fatalf("slept %v, want the banner to wait out the lookup's slot", got)
	}
}

func TestALookupTakesNoSlotUnderTheAddressLimit(t *testing.T) {
	// Three names for one machine. The address limit is for connections, and a
	// lookup makes none, so it must not be held back by it.
	e := newEnv(t, []string{"a.example.com", "b.example.com", "c.example.com"}, authz.TierActiveSafe,
		withSettings(func(s *settings.Settings) { s.RateLimit = addrRates(100, 100, 0.01, 1) }),
		withDNS(map[string]string{"a.example.com": "192.0.2.10", "b.example.com": "192.0.2.10", "c.example.com": "192.0.2.10"}))
	p := e.prober(authz.TierActiveSafe)
	for _, h := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		if _, err := p.Resolve(t.Context(), h); err != nil {
			t.Fatal(err)
		}
	}
	if got := longSleeps(e.clock); len(got) != 0 {
		t.Fatalf("slept %v: a lookup waited on the address limit", got)
	}
}

func TestAHeldBackLookupAsksNobodyAndIsNotRecorded(t *testing.T) {
	e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe,
		withSettings(func(s *settings.Settings) { s.RateLimit = addrRates(100, 0.01, 100, 1) }),
		withDNS(map[string]string{"app.example.com": "192.0.2.10"}))
	p := e.prober(authz.TierActiveSafe)
	if _, err := p.Resolve(t.Context(), "app.example.com"); err != nil {
		t.Fatal(err)
	}
	before := len(e.records())

	// One lookup per 100 seconds, and the whole operation has 15.
	res, err := p.Resolve(t.Context(), "app.example.com")
	if !errors.Is(err, ErrRateLimited) || errors.Is(err, ErrRefused) || res != nil {
		t.Fatalf("got %+v, %v, want ErrRateLimited and no refusal", res, err)
	}
	if len(e.resolver.Calls()) != 1 || len(e.records()) != before {
		t.Fatal("a held-back lookup was made or recorded as allowed")
	}
}

func TestTheDecisionForALookupIsMadeAfterTheWait(t *testing.T) {
	// A warrant that ends while a lookup queues for its slot must stop it.
	e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe,
		withSettings(func(s *settings.Settings) { s.RateLimit = addrRates(100, 1, 100, 1) }),
		withDNS(map[string]string{"app.example.com": "192.0.2.10"}))
	var mu sync.Mutex
	now := testNow
	e.layer.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	e.clock.onSleep = func() {
		mu.Lock()
		now = windowEnd.Add(time.Minute)
		mu.Unlock()
	}
	p := e.prober(authz.TierActiveSafe)
	if _, err := p.Resolve(t.Context(), "app.example.com"); err != nil {
		t.Fatal(err)
	}
	_, err := p.Resolve(t.Context(), "app.example.com") // waits, and the window closes meanwhile
	wantRefused(t, err, authz.ErrNotActive)
	if len(e.resolver.Calls()) != 1 {
		t.Fatal("a lookup decided before its wait was made after the window closed")
	}
}

func TestLookupsAreSafeForConcurrentUse(t *testing.T) {
	e := newEnv(t, []string{"*.example.com"}, authz.TierActiveSafe,
		withSettings(func(s *settings.Settings) { s.RateLimit = addrRates(1000, 1000, 1000, 100) }),
		withDNS(map[string]string{"a.example.com": "192.0.2.1 192.0.2.2", "b.example.com": "10.0.0.1"}))
	p := e.prober(authz.TierActiveSafe)
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			host, ok := "a.example.com", true
			if i%2 == 1 {
				host, ok = "b.example.com", false
			}
			res, err := p.Resolve(t.Context(), host)
			if ok && (err != nil || len(res.Addrs) != 2) {
				t.Errorf("%s: got %+v, %v", host, res, err)
			}
			if !ok && !errors.Is(err, authz.ErrAddressNotPermitted) {
				t.Errorf("%s: got %+v, %v", host, res, err)
			}
		}()
	}
	wg.Wait()
	if recs := e.records(); len(recs) != 30 { // 20 decisions and 10 refused answers
		t.Fatalf("%d records, want 30", len(recs))
	}
}

// What a lookup is, as the scanner sees it.

func TestAResolutionHoldsOnlyAddressesAndTheNameAsked(t *testing.T) {
	// The report is built from the name the caller gave and the checked
	// addresses, never from text the resolver or the network sent.
	e := newEnv(t, []string{"app.example.com"}, authz.TierActiveSafe,
		withDNS(map[string]string{"app.example.com": "192.0.2.10"}))
	res, err := e.prober(authz.TierActiveSafe).Resolve(t.Context(), "app.example.com")
	if err != nil {
		t.Fatal(err)
	}
	res.Addrs[0] = netip.MustParseAddr("10.0.0.1") // a caller changing its copy
	again, err := e.prober(authz.TierActiveSafe).Resolve(t.Context(), "app.example.com")
	if err != nil || !sameAddrs(again.Addrs, addrs("192.0.2.10")) {
		t.Fatalf("a second lookup was affected by the first caller's copy: %+v, %v", again, err)
	}
}

func TestEveryLookupIsRecordedOnceAndContactsNothing(t *testing.T) {
	e := newEnv(t, []string{"app.example.com", "gone.example.com", "192.0.2.0/24", "rebind.example.com"}, authz.TierActiveSafe,
		withDNS(map[string]string{
			"app.example.com":    "192.0.2.10",
			"other.example.net":  "192.0.2.10",
			"rebind.example.com": "169.254.169.254",
		}))
	srv := e.listenRaw(silent)
	p := e.prober(authz.TierActiveSafe)
	ctx := t.Context()

	steps := []struct {
		name     string
		run      func()
		records  int
		lookups  int
		outcomes []string
	}{
		{"a name in scope", func() { _, _ = p.Resolve(ctx, "app.example.com") }, 1, 1, []string{"allowed"}},
		{"an address in scope", func() { _, _ = p.Resolve(ctx, "192.0.2.9") }, 1, 0, []string{"allowed"}},
		{"a name that does not exist", func() { _, _ = p.Resolve(ctx, "gone.example.com") }, 1, 1, []string{"allowed"}},
		{"a name whose answer is refused", func() { _, _ = p.Resolve(ctx, "rebind.example.com") }, 2, 1, []string{"allowed", "refused"}},
		{"a name outside the scope", func() { _, _ = p.Resolve(ctx, "other.example.net") }, 1, 0, []string{"refused"}},
		{"a host that is not a plain name", func() { _, _ = p.Resolve(ctx, "127.1") }, 0, 0, nil},
		{"a lookup whose context has ended", func() {
			done, cancel := context.WithCancel(ctx)
			cancel()
			_, _ = p.Resolve(done, "app.example.com")
		}, 0, 0, nil},
	}
	for _, st := range steps {
		beforeRecs, beforeLookups := len(e.sink.Records()), len(e.resolver.Calls())
		st.run()
		added := e.records()[beforeRecs:]
		if len(added) != st.records {
			t.Fatalf("%s: %d record(s) added, want %d: %+v", st.name, len(added), st.records, added)
		}
		if got := len(e.resolver.Calls()) - beforeLookups; got != st.lookups {
			t.Fatalf("%s: %d name lookup(s), want %d", st.name, got, st.lookups)
		}
		for i, r := range added {
			if r.Entry.Outcome != st.outcomes[i] || r.Entry.WarrantID != "w-1" || r.Entry.RunID != "run-1" || r.Entry.Tier == "" {
				t.Fatalf("%s: record %d is %+v", st.name, i, r.Entry)
			}
		}
	}
	if srv.accepted.Load() != 0 {
		t.Fatal("a lookup opened a connection")
	}
}

// tidyAddrs.

func TestTidyAddrsSortsRemovesRepeatsAndCuts(t *testing.T) {
	in := addrs("2001:db8::2", "192.0.2.3", "::ffff:192.0.2.1", "192.0.2.1", "2001:db8::1", "192.0.2.2")
	copyOfIn := append([]netip.Addr(nil), in...)

	out, cut := tidyAddrs(in, 10)
	if cut || !sameAddrs(out, addrs("192.0.2.1", "192.0.2.2", "192.0.2.3", "2001:db8::1", "2001:db8::2")) {
		t.Fatalf("got %v, %v", out, cut)
	}
	out, cut = tidyAddrs(in, 4)
	if !cut || !sameAddrs(out, addrs("192.0.2.1", "192.0.2.2", "192.0.2.3", "2001:db8::1")) {
		t.Fatalf("got %v, %v", out, cut)
	}
	out, cut = tidyAddrs(in, 5)
	if cut || len(out) != 5 {
		t.Fatalf("got %v, %v: five distinct addresses fit a limit of five", out, cut)
	}
	if !sameAddrs(in, copyOfIn) {
		t.Fatalf("the answer that was passed in was changed: %v", in)
	}
	if out, cut = tidyAddrs(nil, 3); cut || len(out) != 0 {
		t.Fatalf("got %v, %v", out, cut)
	}
}

func checkTidy(t *testing.T, in []netip.Addr, limit int) {
	t.Helper()
	snapshot := append([]netip.Addr(nil), in...)
	out, cut := tidyAddrs(in, limit)
	if !sameAddrs(in, snapshot) {
		t.Fatalf("the input was changed")
	}
	distinct := map[netip.Addr]bool{}
	for _, a := range in {
		distinct[a.Unmap()] = true
	}
	if len(out) > limit {
		t.Fatalf("%d addresses, limit %d", len(out), limit)
	}
	if cut != (len(distinct) > limit) {
		t.Fatalf("cut = %v with %d distinct addresses and limit %d", cut, len(distinct), limit)
	}
	if !cut && len(out) != len(distinct) {
		t.Fatalf("lost addresses without saying so: %v of %d", out, len(distinct))
	}
	for i, a := range out {
		if !distinct[a] || a.Is4In6() {
			t.Fatalf("%v is not an unmapped address of the input", a)
		}
		if i > 0 && out[i-1].Compare(a) >= 0 {
			t.Fatalf("not strictly ascending: %v", out)
		}
	}
}

func TestTidyAddrsKeepsItsPromisesForRandomAnswers(t *testing.T) {
	rng := rand.New(rand.NewSource(7)) //nolint:gosec // a fixed seed for a repeatable test, nothing secret
	pool := addrs("192.0.2.1", "192.0.2.2", "192.0.2.3", "198.51.100.1", "2001:db8::1", "2001:db8::2",
		"::ffff:192.0.2.1", "::ffff:192.0.2.2", "64:ff9b::c000:201")
	for range 500 {
		in := make([]netip.Addr, rng.Intn(25))
		for i := range in {
			in[i] = pool[rng.Intn(len(pool))]
		}
		checkTidy(t, in, 1+rng.Intn(8))
	}
}

func FuzzTidyAddrs(f *testing.F) {
	f.Add([]byte{192, 0, 2, 1, 192, 0, 2, 1}, 3)
	f.Add([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 192, 0, 2, 1}, 1)
	f.Fuzz(func(t *testing.T, raw []byte, limit int) {
		if limit < 1 || limit > 300 {
			t.Skip()
		}
		var in []netip.Addr
		for len(raw) >= 4 && len(in) < 600 {
			if raw[0]&1 == 1 && len(raw) >= 16 {
				var b [16]byte
				copy(b[:], raw[:16])
				in = append(in, netip.AddrFrom16(b))
				raw = raw[16:]
				continue
			}
			var b [4]byte
			copy(b[:], raw[:4])
			in = append(in, netip.AddrFrom4(b))
			raw = raw[4:]
		}
		checkTidy(t, in, limit)
	})
}
