package transport

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/comasz/tessera/internal/settings"
)

// ErrRateLimited marks a request that was not made because the rate limit in
// the settings would hold it back for longer than the time it has left. Nothing
// was sent.
var ErrRateLimited = errors.New("held back by the rate limit: nothing was sent to the target")

// maxDelay caps a computed wait so absurdly small rates cannot overflow a
// time.Duration. A wait this long never fits inside a request's deadline.
const maxDelay = time.Duration(math.MaxInt64 / 2)

// pruneFloor is how many per-host buckets may exist before idle ones are
// swept out.
const pruneFloor = 256

// clock is the limiter's view of time. Production uses the real one; tests
// swap in one they can move by hand, so no test ever sleeps.
type clock struct {
	now   func() time.Time
	sleep func(ctx context.Context, d time.Duration) error
}

func realClock() clock {
	return clock{
		now: time.Now,
		sleep: func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-t.C:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	}
}

// bucket is a token bucket that may go into debt: a request takes its token at
// once and waits until the debt is paid off, so waiters leave in order and the
// rate is never exceeded.
type bucket struct {
	tokens float64
	last   time.Time
}

// refill brings the bucket up to date.
func (b *bucket) refill(now time.Time, rate, burst float64) {
	if el := now.Sub(b.last).Seconds(); el > 0 {
		b.tokens = math.Min(burst, b.tokens+el*rate)
		b.last = now
	}
}

// take removes one token and reports how long the caller must wait before it
// may send.
func (b *bucket) take(now time.Time, rate, burst float64) time.Duration {
	b.refill(now, rate, burst)
	b.tokens--
	if b.tokens >= 0 {
		return 0
	}
	secs := -b.tokens / rate
	if secs >= maxDelay.Seconds() {
		return maxDelay
	}
	return time.Duration(secs * float64(time.Second))
}

// refund gives back a token taken for a request that was never sent.
func (b *bucket) refund(burst float64) {
	b.tokens = math.Min(burst, b.tokens+1)
}

// idle reports whether the bucket is full again, which makes it
// indistinguishable from a new one and so safe to forget.
func (b *bucket) idle(now time.Time, rate, burst float64) bool {
	return b.tokens+math.Max(0, now.Sub(b.last).Seconds())*rate >= burst
}

// table is a set of buckets that share one rate, one per key. Keys come from
// the network (a redirect can name any host, a DNS answer any address), so idle
// buckets are swept out as the table grows: a full bucket is the same as no
// bucket.
type table struct {
	rate    float64
	m       map[string]*bucket
	pruneAt int
}

func newTable(rate float64) *table {
	return &table{rate: rate, m: map[string]*bucket{}, pruneAt: pruneFloor}
}

// get returns the bucket for a key, creating a full one if it is new.
func (t *table) get(key string, now time.Time, burst float64) *bucket {
	if b, ok := t.m[key]; ok {
		return b
	}
	if len(t.m) >= t.pruneAt {
		for k, b := range t.m {
			if b.idle(now, t.rate, burst) {
				delete(t.m, k)
			}
		}
		t.pruneAt = max(pruneFloor, 2*len(t.m))
	}
	b := &bucket{tokens: burst, last: now}
	t.m[key] = b
	return b
}

// limiter enforces the rate limits from the settings: one global ceiling over
// every target, one ceiling per host, and one per IP address. A request has to
// fit under the global and host ceilings (wait), and a connection to an address
// under that address's own (waitAddress).
type limiter struct {
	clk        clock
	globalRate float64
	burst      float64

	mu     sync.Mutex
	global bucket
	hosts  *table
	addrs  *table
}

func newLimiter(rl settings.RateLimitSettings, clk clock) (*limiter, error) {
	for name, v := range map[string]float64{
		"global_per_second":      rl.GlobalPerSecond,
		"per_host_per_second":    rl.PerHostPerSecond,
		"per_address_per_second": rl.PerAddressPerSecond,
	} {
		if !(v > 0) || math.IsInf(v, 0) {
			return nil, fmt.Errorf("rate_limit.%s must be a number greater than 0", name)
		}
	}
	if rl.Burst < 1 {
		return nil, errors.New("rate_limit.burst must be at least 1")
	}
	burst := float64(rl.Burst)
	return &limiter{
		clk:        clk,
		globalRate: rl.GlobalPerSecond,
		burst:      burst,
		global:     bucket{tokens: burst, last: clk.now()},
		hosts:      newTable(rl.PerHostPerSecond),
		addrs:      newTable(rl.PerAddressPerSecond),
	}, nil
}

// wait blocks until a request to host may be sent, or returns an error and
// sends nothing: ctx ended, or the wait would outlast ctx's deadline. A request
// that does not go out gives its place back, so a caller that gives up does not
// slow the others. It takes a slot under the global and the host ceilings.
func (l *limiter) wait(ctx context.Context, host string) error {
	return l.pace(ctx, l.hosts, hostKey(host), true)
}

// waitAddress is the same wait for a connection to one IP address, under that
// address's ceiling alone: the request that led to the connection has already
// taken its global slot in wait. Names are many and addresses are few, so this
// is what keeps one machine from being flooded through a wildcard of names.
func (l *limiter) waitAddress(ctx context.Context, addr netip.Addr) error {
	return l.pace(ctx, l.addrs, addrKey(addr), false)
}

// pace takes a slot from the key's bucket in tbl (and from the global one if
// global is set), then sleeps off any debt.
func (l *limiter) pace(ctx context.Context, tbl *table, key string, global bool) error {
	l.mu.Lock()
	now := l.clk.now()
	b := tbl.get(key, now, l.burst)
	delay := b.take(now, tbl.rate, l.burst)
	if global {
		delay = max(delay, l.global.take(now, l.globalRate, l.burst))
	}
	giveBack := func() {
		b.refund(l.burst)
		if global {
			l.global.refund(l.burst)
		}
	}
	if delay <= 0 {
		l.mu.Unlock()
		return nil
	}
	if dl, ok := ctx.Deadline(); ok && delay > time.Until(dl) {
		giveBack()
		l.mu.Unlock()
		return fmt.Errorf("%w: the rate limit would hold this request for %s, longer than the time it has left",
			ErrRateLimited, delay.Round(time.Millisecond))
	}
	l.mu.Unlock()

	if err := l.clk.sleep(ctx, delay); err != nil {
		l.mu.Lock()
		giveBack()
		l.mu.Unlock()
		return err
	}
	return nil
}

// hostKey is the name a host is limited under. Spellings of the same host that
// reach the same place share one bucket: case, a trailing dot, and an IPv4
// address written as an IPv4-mapped IPv6 one.
func hostKey(host string) string {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if a, err := netip.ParseAddr(h); err == nil {
		return addrKey(a)
	}
	return h
}

// addrKey is the key an address is limited under: IPv4-in-IPv6 is the IPv4
// address it carries, and a zone does not make a different machine.
func addrKey(a netip.Addr) string {
	return a.Unmap().WithZone("").String()
}
