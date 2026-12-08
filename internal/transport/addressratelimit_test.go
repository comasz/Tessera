package transport

import (
	"context"
	"errors"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
)

// addrRates builds rate settings with an address rate of its own.
func addrRates(global, host, addr float64, burst int) settings.RateLimitSettings {
	return settings.RateLimitSettings{GlobalPerSecond: global, PerHostPerSecond: host, PerAddressPerSecond: addr, Burst: burst}
}

// longSleeps returns the waits of a tenth of a second or more. The global
// ceiling in these tests is fast enough that its own waits are shorter, so what
// is left comes from the address limit.
func longSleeps(fc *fakeClock) []time.Duration {
	var out []time.Duration
	for _, d := range fc.slept() {
		if d >= 100*time.Millisecond {
			out = append(out, d)
		}
	}
	return out
}

// nearSecond reports whether d is a second, less the few milliseconds the
// global ceiling's own waits let the address bucket refill meanwhile.
func nearSecond(d time.Duration) bool { return d > 950*time.Millisecond && d <= time.Second }

func mustWaitAddr(t *testing.T, l *limiter, addr string) {
	t.Helper()
	if err := l.waitAddress(context.Background(), netip.MustParseAddr(addr)); err != nil {
		t.Fatalf("waitAddress(%s): %v", addr, err)
	}
}

func TestAddressBurstThenPacedAtThePerAddressRate(t *testing.T) {
	l, fc := testLimiter(t, addrRates(100, 100, 2, 2))
	for range 2 {
		mustWaitAddr(t, l, "192.0.2.1")
	}
	if got := fc.slept(); len(got) != 0 {
		t.Fatalf("slept %v inside the burst", got)
	}
	mustWaitAddr(t, l, "192.0.2.1")
	mustWaitAddr(t, l, "192.0.2.1")
	if got := fc.slept(); len(got) != 2 || got[0] != 500*time.Millisecond || got[1] != 500*time.Millisecond {
		t.Fatalf("slept %v, want a half second per token at 2 per second", got)
	}
}

func TestAddressesAreLimitedSeparately(t *testing.T) {
	l, fc := testLimiter(t, addrRates(100, 100, 1, 1))
	mustWaitAddr(t, l, "192.0.2.1")
	mustWaitAddr(t, l, "192.0.2.2")
	mustWaitAddr(t, l, "2001:db8::1")
	if got := fc.slept(); len(got) != 0 {
		t.Fatalf("slept %v: one address's budget slowed another", got)
	}
}

func TestAddressRateIsIndependentOfTheHostRate(t *testing.T) {
	// Fast per host, slow per address: ten names at one address are slowed by
	// the address, although each name is nowhere near its own limit.
	l, fc := testLimiter(t, addrRates(100, 100, 1, 1))
	for i := range 3 {
		mustWait(t, l, "h"+strconv.Itoa(i)+".example.com")
		mustWaitAddr(t, l, "192.0.2.1")
	}
	if got := longSleeps(fc); len(got) != 2 || !nearSecond(got[0]) || !nearSecond(got[1]) {
		t.Fatalf("slept %v, want two 1s waits from the address budget", got)
	}
	// The other way round: a fast address does not lift the host ceiling.
	l, fc = testLimiter(t, addrRates(100, 1, 100, 1))
	mustWait(t, l, "a.example.com")
	mustWait(t, l, "a.example.com")
	if got := longSleeps(fc); len(got) != 1 {
		t.Fatalf("slept %v, want the host ceiling to apply", got)
	}
}

func TestSpellingsOfOneAddressShareABucket(t *testing.T) {
	l, fc := testLimiter(t, addrRates(100, 100, 1, 1))
	mustWaitAddr(t, l, "192.0.2.7")
	mustWaitAddr(t, l, "::ffff:192.0.2.7")
	mustWaitAddr(t, l, "2001:db8::7")
	mustWaitAddr(t, l, "2001:db8::7%eth0")
	if got := fc.slept(); len(got) != 2 {
		t.Fatalf("slept %v, want one wait for the mapped spelling and one for the zoned one", got)
	}
}

func TestAHostWrittenAsAnAddressSharesTheAddressSpellingRules(t *testing.T) {
	if hostKey("::ffff:192.0.2.7") != addrKey(netip.MustParseAddr("192.0.2.7")) {
		t.Fatal("a host key and an address key for the same machine differ")
	}
}

func TestAddressWaitTakesNoGlobalSlot(t *testing.T) {
	// The request has taken its global slot already; taking another for the
	// connection would charge it twice.
	l, fc := testLimiter(t, addrRates(1, 1, 100, 1))
	for i := range 5 {
		mustWaitAddr(t, l, "192.0.2."+strconv.Itoa(i+1))
	}
	mustWait(t, l, "a.example.com")
	if got := fc.slept(); len(got) != 0 {
		t.Fatalf("slept %v: address waits ate into the global budget", got)
	}
}

func TestAnAddressWaitPastTheDeadlineIsRefusedAndGivesItsPlaceBack(t *testing.T) {
	l, fc := testLimiter(t, addrRates(100, 100, 0.01, 1))
	mustWaitAddr(t, l, "192.0.2.1")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	err := l.waitAddress(ctx, netip.MustParseAddr("192.0.2.1"))
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("err = %v, want ErrRateLimited", err)
	}
	if len(fc.slept()) != 0 {
		t.Fatal("a refused wait slept")
	}
	// The refused attempt must not have deepened the debt: one token (100s) is
	// still all that is owed.
	mustWaitAddr(t, l, "192.0.2.1")
	if got := fc.slept(); len(got) != 1 || got[0] != 100*time.Second {
		t.Fatalf("slept %v, want one 100s wait: the refused attempt kept its slot", got)
	}
}

func TestACancelledAddressWaitGivesItsPlaceBack(t *testing.T) {
	l, fc := testLimiter(t, addrRates(100, 100, 1, 1))
	mustWaitAddr(t, l, "192.0.2.1")
	fc.sleepErr = context.Canceled
	if err := l.waitAddress(context.Background(), netip.MustParseAddr("192.0.2.1")); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	fc.sleepErr = nil
	mustWaitAddr(t, l, "192.0.2.1")
	if got := fc.slept(); len(got) != 1 || got[0] != time.Second {
		t.Fatalf("slept %v, want a single 1s wait", got)
	}
}

func TestIdleAddressBucketsAreSweptOut(t *testing.T) {
	// A hostile name can answer with many addresses the warrant covers (a wide
	// CIDR). The table of buckets must not grow with them.
	l, fc := testLimiter(t, addrRates(1e6, 1e6, 10, 1))
	for i := range 3 * pruneFloor {
		a := netip.AddrFrom4([4]byte{192, 0, byte(i >> 8), byte(i)}).String()
		mustWaitAddr(t, l, a)
		fc.advance(time.Second)
	}
	l.mu.Lock()
	n := len(l.addrs.m)
	l.mu.Unlock()
	if n > pruneFloor+1 {
		t.Fatalf("%d address buckets kept, want at most %d", n, pruneFloor+1)
	}
	// A bucket still in debt is kept.
	l2, _ := testLimiter(t, addrRates(1e6, 1e6, 1, 1))
	mustWaitAddr(t, l2, "192.0.2.1")
	for i := range 2 * pruneFloor {
		mustWaitAddr(t, l2, netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}).String())
	}
	l2.mu.Lock()
	b, ok := l2.addrs.m["192.0.2.1"]
	l2.mu.Unlock()
	if !ok || b.tokens >= 1 {
		t.Fatal("an address bucket still in use was swept away")
	}
}

func TestAddressLimiterIsSafeForConcurrentUse(t *testing.T) {
	l, _ := testLimiter(t, addrRates(1e6, 1e6, 1e6, 5))
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a := netip.MustParseAddr("192.0.2." + strconv.Itoa(i%4+1))
			for range 50 {
				if err := l.waitAddress(context.Background(), a); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestLimiterRefusesAnUnusableAddressRate(t *testing.T) {
	for name, v := range map[string]float64{"zero": 0, "negative": -1, "infinite": posInf(), "NaN": nan()} {
		if _, err := newLimiter(addrRates(1, 1, v, 1), realClock()); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestNewTakesTheAddressRateFromTheSettings(t *testing.T) {
	e := newEnv(t, []string{"example.com"}, authz.TierActiveSafe)
	s := settings.Default()
	s.RateLimit = addrRates(7, 3, 5, 4)
	l, err := New(Config{Engine: e.engine, Settings: s})
	if err != nil {
		t.Fatal(err)
	}
	if l.limiter.addrs.rate != 5 || l.limiter.hosts.rate != 3 {
		t.Fatalf("address rate %v and host rate %v, want 5 and 3", l.limiter.addrs.rate, l.limiter.hosts.rate)
	}
	s.RateLimit.PerAddressPerSecond = 0
	if _, err := New(Config{Engine: e.engine, Settings: s}); err == nil {
		t.Fatal("a layer was built with no address rate")
	}
}

// addrEnv is an environment where several names lead to one local server.
func addrEnv(t *testing.T, rl settings.RateLimitSettings) *env {
	t.Helper()
	return newEnv(t, []string{"*.example.com", "127.0.0.1"}, authz.TierActiveSafe,
		withSettings(func(s *settings.Settings) { s.RateLimit = rl }),
		withDNS(map[string]string{
			"a.example.com": "127.0.0.1",
			"b.example.com": "127.0.0.1",
			"c.example.com": "127.0.0.1",
		}))
}

func TestManyNamesAtOneAddressShareItsBudget(t *testing.T) {
	e := addrEnv(t, addrRates(100, 100, 1, 1))
	tg := e.serve(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	c := e.client(authz.TierActiveSafe)
	for _, name := range []string{"a", "b", "c"} {
		if _, err := c.Get(context.Background(), tg.at(name+".example.com", "/")); err != nil {
			t.Fatal(err)
		}
	}
	if got := longSleeps(e.clock); len(got) != 2 || !nearSecond(got[0]) || !nearSecond(got[1]) {
		t.Fatalf("slept %v, want two 1s waits: three names, one address, one connection per second", got)
	}
	if tg.Hits() != 3 {
		t.Fatalf("hits = %d, want 3", tg.Hits())
	}
}

func TestNamesAtOneAddressAreNotSlowedByAFastAddressRate(t *testing.T) {
	e := addrEnv(t, addrRates(100, 100, 100, 3))
	tg := e.serve(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	c := e.client(authz.TierActiveSafe)
	for _, name := range []string{"a", "b", "c"} {
		if _, err := c.Get(context.Background(), tg.at(name+".example.com", "/")); err != nil {
			t.Fatal(err)
		}
	}
	if got := longSleeps(e.clock); len(got) != 0 {
		t.Fatalf("slept %v, want none", got)
	}
}

func TestAnAddressLiteralIsNotChargedTwice(t *testing.T) {
	// A URL with an address in it takes a host slot and an address slot for the
	// same machine. The two must not add up to a wait of twice the rate.
	e := addrEnv(t, addrRates(100, 1, 1, 1))
	tg := e.serve(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	c := e.client(authz.TierActiveSafe)
	for range 3 {
		if _, err := c.Get(context.Background(), tg.ip("/")); err != nil {
			t.Fatal(err)
		}
	}
	if got := longSleeps(e.clock); len(got) != 2 || !nearSecond(got[0]) || !nearSecond(got[1]) {
		t.Fatalf("slept %v, want two 1s waits", got)
	}
}

func TestEveryRedirectHopTakesAnAddressSlot(t *testing.T) {
	// The redirect goes to another name at the same address.
	e := addrEnv(t, addrRates(100, 100, 1, 1))
	var tg *target
	tg = e.serve(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, tg.at("b.example.com", "/end"), http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("end"))
	})
	if _, err := e.client(authz.TierActiveSafe).Get(context.Background(), tg.at("a.example.com", "/start")); err != nil {
		t.Fatal(err)
	}
	if got := longSleeps(e.clock); len(got) != 1 || !nearSecond(got[0]) {
		t.Fatalf("slept %v: the hop to another name at the same address must wait", got)
	}
}

func TestAddressWaitPastTheTimeLeftSendsNothing(t *testing.T) {
	e := addrEnv(t, addrRates(100, 100, 0.01, 1))
	tg := e.serve(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	c := e.client(authz.TierActiveSafe)
	if _, err := c.Get(context.Background(), tg.at("a.example.com", "/")); err != nil {
		t.Fatal(err)
	}
	// The dial's own budget (5s by default) is far shorter than the 100s wait.
	_, err := c.Get(context.Background(), tg.at("b.example.com", "/"))
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("err = %v, want ErrRateLimited", err)
	}
	if errors.Is(err, ErrRefused) {
		t.Fatal("a held-back connection is not a refusal by the engine")
	}
	if tg.Hits() != 1 {
		t.Fatalf("hits = %d: the held-back connection reached the target", tg.Hits())
	}
	if len(longSleeps(e.clock)) != 0 {
		t.Fatal("a wait that cannot finish in time was slept anyway")
	}
}

func TestTheWarrantIsCheckedAgainAfterTheAddressWait(t *testing.T) {
	// The request is decided and the address checked before the address wait.
	// A warrant that ends, or is revoked, while the connection queues must stop
	// it at the socket-level check that follows the wait.
	ends := func(e *env, now *time.Time) { *now = windowEnd.Add(time.Minute) }
	revoked := func(e *env, _ *time.Time) {
		if err := e.store.Revoke("w-1", testNow); err != nil {
			e.t.Error(err)
		}
	}
	for name, change := range map[string]func(*env, *time.Time){"window closes": ends, "warrant revoked": revoked} {
		t.Run(name, func(t *testing.T) {
			e := addrEnv(t, addrRates(100, 100, 1, 1))
			var mu sync.Mutex
			now := testNow
			e.layer.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
			e.clock.onSleep = func() {
				// Only the wait for the address, not the global ceiling's.
				if len(longSleeps(e.clock)) == 0 {
					return
				}
				mu.Lock()
				defer mu.Unlock()
				change(e, &now)
			}
			tg := e.serve(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
			c := e.client(authz.TierActiveSafe)
			if _, err := c.Get(context.Background(), tg.at("a.example.com", "/")); err != nil {
				t.Fatal(err)
			}
			_, err := c.Get(context.Background(), tg.at("b.example.com", "/")) // queues on the address
			if !errors.Is(err, ErrRefused) || !errors.Is(err, authz.ErrNotActive) {
				t.Fatalf("err = %v, want a refusal because the warrant is no longer active", err)
			}
			if tg.Hits() != 1 {
				t.Fatalf("hits = %d: a connection that queued past the end of the warrant went out", tg.Hits())
			}
			recs := e.records()
			if last := recs[len(recs)-1].Entry; last.Action != authz.ActionDNSRecheck || last.Outcome != authz.OutcomeRefused {
				t.Fatalf("last record %+v, want the refused address check", last)
			}
		})
	}
}

func posInf() float64 { return math.Inf(1) }
func nan() float64    { return math.NaN() }

func TestAHeldBackAddressDoesNotStopTheNextOneInTheAnswer(t *testing.T) {
	// The first address in the answer has used its budget (and would keep the
	// dial waiting far past its timeout); the second has not. The held-back one
	// is skipped, never dialed, and the connection goes to the other.
	e := newEnv(t, []string{"app.example.com", "192.0.2.10", "127.0.0.1"}, authz.TierActiveSafe,
		withSettings(func(s *settings.Settings) { s.RateLimit = addrRates(100, 100, 0.01, 1) }),
		withDNS(map[string]string{"app.example.com": "192.0.2.10 127.0.0.1"}))
	if err := e.layer.limiter.waitAddress(context.Background(), netip.MustParseAddr("192.0.2.10")); err != nil {
		t.Fatal(err)
	}
	tg := e.serve(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	if _, err := e.client(authz.TierActiveSafe).Get(context.Background(), tg.at("app.example.com", "/")); err != nil {
		t.Fatal(err)
	}
	if tg.Hits() != 1 {
		t.Fatalf("hits = %d, want 1", tg.Hits())
	}
}
