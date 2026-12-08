package transport

import (
	"context"
	"errors"
	"math"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
)

// fakeClock is time the tests move by hand. Its sleep returns at once after
// moving time forward, so a test about waiting never waits.
type fakeClock struct {
	mu     sync.Mutex
	t      time.Time
	sleeps []time.Duration
	// sleepErr, when set, is returned by sleep without moving time.
	sleepErr error
	// onSleep, when set, runs after each sleep.
	onSleep func()
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Date(2026, 1, 10, 10, 0, 0, 0, time.UTC)} }

func (f *fakeClock) clock() clock { return clock{now: f.now, sleep: f.sleep} }

func (f *fakeClock) now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.t
}

func (f *fakeClock) advance(d time.Duration) {
	f.mu.Lock()
	f.t = f.t.Add(d)
	f.mu.Unlock()
}

func (f *fakeClock) sleep(_ context.Context, d time.Duration) error {
	f.mu.Lock()
	if f.sleepErr != nil {
		err := f.sleepErr
		f.mu.Unlock()
		return err
	}
	f.sleeps = append(f.sleeps, d)
	f.t = f.t.Add(d)
	hook := f.onSleep
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	return nil
}

func (f *fakeClock) slept() []time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]time.Duration(nil), f.sleeps...)
}

func rates(global, host float64, burst int) settings.RateLimitSettings {
	return settings.RateLimitSettings{GlobalPerSecond: global, PerHostPerSecond: host, PerAddressPerSecond: host, Burst: burst}
}

func testLimiter(t *testing.T, rl settings.RateLimitSettings) (*limiter, *fakeClock) {
	t.Helper()
	fc := newFakeClock()
	l, err := newLimiter(rl, fc.clock())
	if err != nil {
		t.Fatal(err)
	}
	return l, fc
}

func mustWait(t *testing.T, l *limiter, host string) {
	t.Helper()
	if err := l.wait(context.Background(), host); err != nil {
		t.Fatalf("wait(%s): %v", host, err)
	}
}

func TestBurstGoesOutAtOnceThenPacedAtThePerHostRate(t *testing.T) {
	l, fc := testLimiter(t, rates(100, 2, 2))
	for range 2 {
		mustWait(t, l, "example.com")
	}
	if got := fc.slept(); len(got) != 0 {
		t.Fatalf("the burst should not wait, slept %v", got)
	}
	for range 4 {
		mustWait(t, l, "example.com")
	}
	// Two requests per second means half a second between sends.
	slept := fc.slept()
	if len(slept) != 4 {
		t.Fatalf("slept %d times, want 4", len(slept))
	}
	for i, d := range slept {
		if d != 500*time.Millisecond {
			t.Errorf("wait %d = %v, want 500ms", i, d)
		}
	}
}

func TestHostsAreLimitedSeparately(t *testing.T) {
	// A global ceiling so high that only the per-host limit can matter.
	l, fc := testLimiter(t, rates(1e9, 1, 1))
	mustWait(t, l, "a.example.com")
	mustWait(t, l, "b.example.com")
	mustWait(t, l, "192.0.2.1")
	for _, d := range fc.slept() {
		if d > time.Millisecond {
			t.Fatalf("different hosts must not wait on each other, slept %v", fc.slept())
		}
	}
	n := len(fc.slept())
	mustWait(t, l, "a.example.com")
	got := fc.slept()
	if len(got) != n+1 || got[n] < 999*time.Millisecond || got[n] > time.Second {
		t.Fatalf("a second request to one host should wait about 1s, slept %v", got)
	}
}

func TestGlobalCeilingAppliesAcrossHosts(t *testing.T) {
	// Ten requests a second overall, however many hosts they go to.
	l, fc := testLimiter(t, rates(10, 5, 1))
	for i := range 6 {
		mustWait(t, l, "h"+strconv.Itoa(i)+".example.com")
	}
	slept := fc.slept()
	if len(slept) != 5 {
		t.Fatalf("slept %d times, want 5", len(slept))
	}
	for _, d := range slept {
		if d != 100*time.Millisecond {
			t.Errorf("wait = %v, want 100ms", d)
		}
	}
}

func TestTheSlowerOfTheTwoLimitsWins(t *testing.T) {
	l, fc := testLimiter(t, rates(1, 1, 1)) // global 1/s, per host 1/s
	mustWait(t, l, "example.com")
	mustWait(t, l, "example.net")
	// The second request to a new host still waits for the global bucket.
	if got := fc.slept(); len(got) != 1 || got[0] != time.Second {
		t.Fatalf("slept %v, want one 1s wait", got)
	}
}

// longWaits counts the waits of a tenth of a second or more, which can only
// come from the per-host limits in these tests.
func longWaits(fc *fakeClock) int {
	n := 0
	for _, d := range fc.slept() {
		if d >= 100*time.Millisecond {
			n++
		}
	}
	return n
}

func TestSpellingsOfOneHostShareABucket(t *testing.T) {
	for _, spelling := range []string{"EXAMPLE.com", "example.com.", "Example.Com."} {
		l, fc := testLimiter(t, rates(1e9, 1, 1))
		mustWait(t, l, "example.com")
		mustWait(t, l, spelling)
		if longWaits(fc) != 1 {
			t.Errorf("%q got its own bucket", spelling)
		}
	}
	l, fc := testLimiter(t, rates(1e9, 1, 1))
	mustWait(t, l, "192.0.2.7")
	mustWait(t, l, "::ffff:192.0.2.7") // the same address, written as IPv6
	mustWait(t, l, "2001:db8::1")
	mustWait(t, l, "2001:DB8:0:0:0:0:0:1")
	if longWaits(fc) != 2 {
		t.Errorf("%d long waits, want 2: address spellings must share a bucket", longWaits(fc))
	}
}

func TestTokensComeBackWithTime(t *testing.T) {
	l, fc := testLimiter(t, rates(100, 1, 2))
	mustWait(t, l, "example.com")
	mustWait(t, l, "example.com")
	fc.advance(10 * time.Second) // far more than needed, but the burst is a cap
	mustWait(t, l, "example.com")
	mustWait(t, l, "example.com")
	if len(fc.slept()) != 0 {
		t.Fatalf("a rested bucket should allow its burst, slept %v", fc.slept())
	}
	mustWait(t, l, "example.com")
	if len(fc.slept()) != 1 {
		t.Fatal("the burst is a cap: time away must not bank more than that")
	}
}

func TestAWaitPastTheDeadlineIsRefusedAndGivesItsPlaceBack(t *testing.T) {
	l, fc := testLimiter(t, rates(100, 0.1, 1)) // one request per ten seconds
	mustWait(t, l, "example.com")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err := l.wait(ctx, "example.com")
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("err = %v, want ErrRateLimited", err)
	}
	if len(fc.slept()) != 0 {
		t.Fatal("a request that cannot be sent in time must not sleep")
	}
	// The refused request took nothing: the next one waits the same ten
	// seconds, not twenty.
	mustWait(t, l, "example.com")
	if got := fc.slept(); len(got) != 1 || got[0] != 10*time.Second {
		t.Fatalf("slept %v, want one 10s wait", got)
	}
}

func TestACancelledWaitGivesItsPlaceBack(t *testing.T) {
	l, fc := testLimiter(t, rates(100, 1, 1))
	mustWait(t, l, "example.com")
	fc.sleepErr = context.Canceled
	if err := l.wait(context.Background(), "example.com"); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	fc.sleepErr = nil
	mustWait(t, l, "example.com")
	if got := fc.slept(); len(got) != 1 || got[0] != time.Second {
		t.Fatalf("slept %v, want one 1s wait after the cancelled one", got)
	}
}

func TestTinyRatesDoNotOverflow(t *testing.T) {
	l, _ := testLimiter(t, rates(1e-300, 1e-300, 1))
	mustWait(t, l, "example.com")
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	if err := l.wait(ctx, "example.com"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("err = %v, want ErrRateLimited", err)
	}
}

func TestAHugeWaitIsClampedNotWrappedAround(t *testing.T) {
	// Converting a float that is too large for a Duration is not defined: on
	// some CPUs it comes out negative, which would mean "send at once".
	b := bucket{tokens: 0}
	if d := b.take(time.Time{}, 1e-300, 1); d != maxDelay {
		t.Fatalf("wait = %v, want the clamp %v", d, maxDelay)
	}
	if d := (&bucket{tokens: 0}).take(time.Time{}, 1e-18, 1); d <= 0 {
		t.Fatalf("wait = %v, want a positive wait", d)
	}
}

func TestIdleHostBucketsAreSweptOut(t *testing.T) {
	l, fc := testLimiter(t, rates(1e6, 10, 1))
	for i := range 3 * pruneFloor {
		mustWait(t, l, "h"+strconv.Itoa(i)+".example.com")
		fc.advance(time.Second) // long enough for each bucket to refill
	}
	l.mu.Lock()
	n := len(l.hosts.m)
	l.mu.Unlock()
	if n > pruneFloor+1 {
		t.Fatalf("%d host buckets kept, want at most %d: hostile redirects must not grow memory without bound", n, pruneFloor+1)
	}
	// A bucket still in debt is not swept: it keeps what it owes.
	l2, _ := testLimiter(t, rates(1e6, 1, 1))
	mustWait(t, l2, "busy.example.com")
	for i := range 2 * pruneFloor {
		mustWait(t, l2, "h"+strconv.Itoa(i)+".example.com")
	}
	l2.mu.Lock()
	b, ok := l2.hosts.m["busy.example.com"]
	l2.mu.Unlock()
	if !ok || b.tokens >= 1 {
		t.Fatal("a bucket still in use was swept away")
	}
}

func TestLimiterRefusesUnusableSettings(t *testing.T) {
	for name, rl := range map[string]settings.RateLimitSettings{
		"zero global":   rates(0, 1, 1),
		"zero per host": rates(1, 0, 1),
		"negative":      rates(-1, 1, 1),
		"NaN":           rates(math.NaN(), 1, 1),
		"infinite":      rates(1, math.Inf(1), 1),
		"zero burst":    rates(1, 1, 0),
	} {
		if _, err := newLimiter(rl, realClock()); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestLimiterIsSafeForConcurrentUse(t *testing.T) {
	l, _ := testLimiter(t, rates(1000, 100, 5))
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				_ = l.wait(context.Background(), "h"+strconv.Itoa(i%4)+".example.com")
			}
		}()
	}
	wg.Wait()
}

func TestRealClockSleepsAndStopsWithItsContext(t *testing.T) {
	clk := realClock()
	start := time.Now()
	if err := clk.sleep(context.Background(), 20*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) < 15*time.Millisecond {
		t.Fatal("sleep returned early")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := clk.sleep(ctx, time.Hour); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

// The tests below go through the whole layer.

// slowEnv is an environment whose layer uses a fake clock and the given limit.
func slowEnv(t *testing.T, rl settings.RateLimitSettings) (*env, *fakeClock) {
	t.Helper()
	e := newEnv(t, []string{"example.com", "*.example.com", "127.0.0.1"}, authz.TierActiveSafe,
		withSettings(func(s *settings.Settings) { s.RateLimit = rl }),
		withDNS(map[string]string{"example.com": "127.0.0.1"}))
	return e, e.clock
}

func TestClientPacesRequestsToOneHost(t *testing.T) {
	e, fc := slowEnv(t, rates(100, 1, 1))
	tg := e.serve(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	c := e.client(authz.TierActiveSafe)
	for range 3 {
		if _, err := c.Get(context.Background(), tg.at("example.com", "/")); err != nil {
			t.Fatal(err)
		}
	}
	if got := fc.slept(); len(got) != 2 || got[0] != time.Second || got[1] != time.Second {
		t.Fatalf("slept %v, want two 1s waits", got)
	}
	if tg.Hits() != 3 {
		t.Fatalf("hits = %d, want 3", tg.Hits())
	}
}

func TestEveryRedirectHopTakesASlot(t *testing.T) {
	e, fc := slowEnv(t, rates(100, 1, 1))
	var tg *target
	tg = e.serve(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, tg.at("example.com", "/end"), http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("end"))
	})
	if _, err := e.client(authz.TierActiveSafe).Get(context.Background(), tg.at("example.com", "/start")); err != nil {
		t.Fatal(err)
	}
	if got := fc.slept(); len(got) != 1 || got[0] != time.Second {
		t.Fatalf("slept %v: the redirect hop is a second request to the same host and must wait", got)
	}
}

func TestRateLimitedRequestSendsNothingAndIsNotRecorded(t *testing.T) {
	e, _ := slowEnv(t, rates(100, 0.01, 1)) // one request per 100 seconds
	tg := e.serve(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	c := e.client(authz.TierActiveSafe)
	if _, err := c.Get(context.Background(), tg.at("example.com", "/")); err != nil {
		t.Fatal(err)
	}
	before := len(e.records())

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := c.Get(ctx, tg.at("example.com", "/"))
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("err = %v, want ErrRateLimited", err)
	}
	if errors.Is(err, ErrRefused) {
		t.Fatal("a rate-limited request was not refused by the engine")
	}
	if tg.Hits() != 1 {
		t.Fatalf("hits = %d: the held-back request reached the target", tg.Hits())
	}
	if n := len(e.records()); n != before {
		t.Fatalf("%d audit records, want %d: nothing was attempted, so nothing is recorded as allowed", n, before)
	}
}

func TestTheDecisionIsMadeAfterTheWait(t *testing.T) {
	// A warrant that ends while a request waits for its slot must stop it. The
	// decision uses the layer's clock, which the test moves past the window
	// during the wait.
	e, fc := slowEnv(t, rates(100, 1, 1))
	var mu sync.Mutex
	now := testNow
	e.layer.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	fc.onSleep = func() {
		mu.Lock()
		now = windowEnd.Add(time.Minute)
		mu.Unlock()
	}
	tg := e.serve(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	c := e.client(authz.TierActiveSafe)
	if _, err := c.Get(context.Background(), tg.at("example.com", "/")); err != nil {
		t.Fatal(err)
	}
	_, err := c.Get(context.Background(), tg.at("example.com", "/")) // waits, and the window closes meanwhile
	if !errors.Is(err, ErrRefused) || !errors.Is(err, authz.ErrNotActive) {
		t.Fatalf("err = %v, want a refusal because the warrant is no longer active", err)
	}
	if tg.Hits() != 1 {
		t.Fatalf("hits = %d: a request decided before its wait went out after the window closed", tg.Hits())
	}
}

func TestNewBuildsTheLimiterFromTheSettings(t *testing.T) {
	e := newEnv(t, []string{"example.com"}, authz.TierActiveSafe)
	s := settings.Default()
	s.RateLimit = rates(7, 3, 4)
	l, err := New(Config{Engine: e.engine, Settings: s})
	if err != nil {
		t.Fatal(err)
	}
	if l.limiter == nil || l.limiter.globalRate != 7 || l.limiter.hosts.rate != 3 || l.limiter.burst != 4 {
		t.Fatalf("limiter = %+v, want rates 7, 3 and burst 4 from the settings", l.limiter)
	}
}

func TestNewRefusesSettingsWithoutARateLimit(t *testing.T) {
	e := newEnv(t, []string{"example.com"}, authz.TierActiveSafe)
	s := settings.Default()
	s.RateLimit = settings.RateLimitSettings{}
	if _, err := New(Config{Engine: e.engine, Settings: s}); err == nil {
		t.Fatal("a layer was built without a rate limit")
	}
}
