package enum

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/discovery"
	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

func run(t *testing.T, p Prober, plan Plan, cfg Config) Result {
	t.Helper()
	res, err := CheckLiveness(t.Context(), p, plan, cfg)
	if err != nil {
		t.Fatalf("the run failed: %v", err)
	}
	return res
}

func TestAHostThatAnswersIsLiveAfterOneLookupAndOneContact(t *testing.T) {
	p := &fakeProber{banner: accepts(443, 80)}
	res := run(t, p, planOf("www.example.com"), config())
	h := byName(t, res, "www.example.com")
	if h.State != StateLive || h.Port != 443 || h.Addr != docAddr || h.Why != "" {
		t.Fatalf("host = %+v", h)
	}
	if len(h.Tried) != 1 || h.Tried[0] != 443 {
		t.Errorf("tried %v: a host that answers on the first port is contacted once", h.Tried)
	}
	if len(h.Addrs) != 1 || h.Addrs[0] != docAddr || h.AddrsTruncated {
		t.Errorf("addresses = %v truncated=%v", h.Addrs, h.AddrsTruncated)
	}
	if !h.CheckedAt.Equal(fixedNow) || h.CheckedAt.Location() != time.UTC {
		t.Errorf("checked at %v", h.CheckedAt)
	}
	if res.Lookups != 1 || res.Contacts != 1 || len(p.all()) != 2 {
		t.Errorf("lookups %d contacts %d calls %v", res.Lookups, res.Contacts, p.all())
	}
	if p.all()[0].kind != "resolve" || p.all()[1].kind != "banner" {
		t.Errorf("the lookup comes first: %v", p.all())
	}
}

func TestTheNextPortIsTriedOnlyWhenTheFirstDoesNotAnswer(t *testing.T) {
	p := &fakeProber{banner: accepts(80)}
	res := run(t, p, planOf("www.example.com"), config())
	h := res.Hosts[0]
	if h.State != StateLive || h.Port != 80 {
		t.Fatalf("host = %+v", h)
	}
	if fmt.Sprint(h.Tried) != "[443 80]" || res.Contacts != 2 {
		t.Errorf("tried %v, contacts %d", h.Tried, res.Contacts)
	}
}

func TestAHostThatAnswersNowhereHasNoAnswerAndIsNotCalledDead(t *testing.T) {
	p := &fakeProber{banner: accepts()}
	res := run(t, p, planOf("www.example.com"), config(443, 80, 8443))
	h := res.Hosts[0]
	if h.State != StateNoAnswer {
		t.Fatalf("state = %s", h.State)
	}
	if h.Port != 0 || h.Addr.IsValid() {
		t.Errorf("a host with no answer has no answering port or address: %+v", h)
	}
	if fmt.Sprint(h.Tried) != "[443 80 8443]" || res.Contacts != 3 {
		t.Errorf("tried %v, contacts %d", h.Tried, res.Contacts)
	}
	for _, want := range []string{"resolves", "443, 80, 8443", "connection refused"} {
		if !strings.Contains(h.Why, want) {
			t.Errorf("Why = %q, want it to mention %q", h.Why, want)
		}
	}
	// It resolved, and the addresses are reported.
	if len(h.Addrs) != 1 {
		t.Errorf("addrs = %v", h.Addrs)
	}
}

func TestANameThatDoesNotExistIsNeverContacted(t *testing.T) {
	p := &fakeProber{resolve: func(_ context.Context, host string) (*transport.Resolution, error) {
		return nil, fmt.Errorf("%s: %w", host, transport.ErrNoSuchHost)
	}}
	res := run(t, p, planOf("gone.example.com"), config())
	if h := res.Hosts[0]; h.State != StateNoSuchName || len(h.Addrs) != 0 || len(h.Tried) != 0 {
		t.Fatalf("host = %+v", h)
	}
	if res.Contacts != 0 || len(p.kinds("banner")) != 0 {
		t.Fatalf("a name with no address was contacted: %v", p.all())
	}
}

func TestARefusalAboutOneNameIsNotAVerdictAndTheRunGoesOn(t *testing.T) {
	for name, reason := range map[string]error{
		"not in scope":           authz.ErrOutOfScope,
		"an address not allowed": fmt.Errorf("%w: 10.0.0.1 is a private address", authz.ErrAddressNotPermitted),
	} {
		t.Run(name, func(t *testing.T) {
			p := &fakeProber{
				banner: accepts(443),
				resolve: func(_ context.Context, host string) (*transport.Resolution, error) {
					if host == "b.example.com" {
						return nil, refusal(reason)
					}
					return &transport.Resolution{Host: host, Addrs: []netip.Addr{docAddr}}, nil
				},
			}
			res := run(t, p, planOf("a.example.com", "b.example.com", "c.example.com"), config())
			b := byName(t, res, "b.example.com")
			if b.State != StateRefused || len(b.Tried) != 0 || !strings.Contains(b.Why, "refused") {
				t.Fatalf("b = %+v", b)
			}
			for _, n := range []string{"a.example.com", "c.example.com"} {
				if h := byName(t, res, n); h.State != StateLive {
					t.Errorf("%s = %s: the run should go on after a refusal about another name", n, h.State)
				}
			}
			for _, c := range p.kinds("banner") {
				if c.host == "b.example.com" {
					t.Errorf("a refused name was contacted: %v", c)
				}
			}
		})
	}
}

func TestARefusalAboutTheWholeRunStopsItAndSaysSo(t *testing.T) {
	for name, reason := range map[string]error{
		"warrant ended":    authz.ErrNotActive,
		"unknown warrant":  authz.ErrWarrantNotFound,
		"tier too high":    authz.ErrTierTooHigh,
		"needs approval":   authz.ErrNeedsApproval,
		"audit failed":     errors.New("refused because the decision could not be recorded: disk full"),
		"a reason unknown": errors.New("some reason a later version adds"),
	} {
		t.Run(name, func(t *testing.T) {
			p := &fakeProber{
				banner: accepts(443),
				resolve: func(_ context.Context, host string) (*transport.Resolution, error) {
					if host == "b.example.com" {
						return nil, refusal(reason)
					}
					return &transport.Resolution{Host: host, Addrs: []netip.Addr{docAddr}}, nil
				},
			}
			res, err := CheckLiveness(t.Context(), p, planOf("a.example.com", "b.example.com", "c.example.com", "d.example.com"), config())
			if !errors.Is(err, transport.ErrRefused) || !errors.Is(err, reason) {
				t.Fatalf("err = %v, want it to wrap the refusal and its reason", err)
			}
			if byName(t, res, "a.example.com").State != StateLive || byName(t, res, "b.example.com").State != StateRefused {
				t.Fatalf("hosts = %+v", res.Hosts)
			}
			for _, n := range []string{"c.example.com", "d.example.com"} {
				h := byName(t, res, n)
				if h.State != StateNotChecked || !strings.Contains(h.Why, "stopped") {
					t.Errorf("%s = %s (%s): not reached, and should say the run stopped", n, h.State, h.Why)
				}
			}
			if got := hostsOf(p.kinds("resolve")); strings.Join(got, ",") != "a.example.com,b.example.com" {
				t.Errorf("looked up %v: nothing is asked after the run stops", got)
			}
			if res.Lookups != 2 {
				t.Errorf("lookups = %d", res.Lookups)
			}
		})
	}
}

func TestAWarrantThatEndsBetweenTheLookupAndTheContactStopsTheRun(t *testing.T) {
	p := &fakeProber{banner: func(context.Context, string, int) (*transport.Banner, error) {
		return nil, refusal(authz.ErrNotActive)
	}}
	res, err := CheckLiveness(t.Context(), p, planOf("a.example.com", "b.example.com"), config())
	if !errors.Is(err, authz.ErrNotActive) {
		t.Fatalf("err = %v", err)
	}
	a := byName(t, res, "a.example.com")
	if a.State != StateRefused || fmt.Sprint(a.Tried) != "[443]" {
		t.Fatalf("a = %+v: no second port after a refusal", a)
	}
	if byName(t, res, "b.example.com").State != StateNotChecked || len(p.kinds("resolve")) != 1 {
		t.Fatalf("b was reached: %v", p.all())
	}
}

func TestAnAddressChangeBetweenTheLookupAndTheContactIsARefusalNotADeadHost(t *testing.T) {
	// The first answer was public; by the time the transport connects, the answer
	// names a private address and the transport refuses.
	p := &fakeProber{banner: func(context.Context, string, int) (*transport.Banner, error) {
		return nil, refusal(fmt.Errorf("%w: 10.0.0.9 is a private address", authz.ErrAddressNotPermitted))
	}}
	res := run(t, p, planOf("www.example.com", "api.example.com"), config())
	for _, h := range res.Hosts {
		if h.State != StateRefused || len(h.Tried) != 1 {
			t.Errorf("%s = %s tried %v", h.Name, h.State, h.Tried)
		}
	}
}

func TestTheRateLimitAndABadRequestEndTheNameButNotTheRun(t *testing.T) {
	for name, cause := range map[string]error{
		"rate limit":      transport.ErrRateLimited,
		"invalid request": fmt.Errorf("%w: port 443 is not one the settings list", transport.ErrInvalidRequest),
	} {
		t.Run(name, func(t *testing.T) {
			p := &fakeProber{banner: func(_ context.Context, host string, port int) (*transport.Banner, error) {
				if host == "a.example.com" {
					return nil, cause
				}
				return &transport.Banner{Addr: docAddr, Port: uint16(port)}, nil //nolint:gosec // test port
			}}
			res := run(t, p, planOf("a.example.com", "b.example.com"), config())
			a := byName(t, res, "a.example.com")
			if a.State != StateFailed || fmt.Sprint(a.Tried) != "[443]" || !strings.Contains(a.Why, "failed") {
				t.Fatalf("a = %+v: not a refusal, not an answer, and no second port", a)
			}
			if byName(t, res, "b.example.com").State != StateLive {
				t.Fatalf("the run should go on: %+v", res.Hosts)
			}
		})
	}
}

func TestANameThatVanishesBetweenTheLookupAndTheContactEndsThere(t *testing.T) {
	p := &fakeProber{banner: func(_ context.Context, host string, _ int) (*transport.Banner, error) {
		return nil, fmt.Errorf("%s: %w", host, transport.ErrNoSuchHost)
	}}
	res := run(t, p, planOf("www.example.com"), config())
	if h := res.Hosts[0]; h.State != StateNoSuchName || fmt.Sprint(h.Tried) != "[443]" {
		t.Fatalf("host = %+v: no second port once the name is gone", h)
	}
}

func TestAFailureOfTheLookupIsNeitherAnAnswerNorARefusal(t *testing.T) {
	p := &fakeProber{resolve: func(context.Context, string) (*transport.Resolution, error) {
		return nil, errors.New("lookup example.com: server misbehaving")
	}}
	res := run(t, p, planOf("www.example.com"), config())
	h := res.Hosts[0]
	if h.State != StateFailed || !strings.Contains(h.Why, "server misbehaving") || res.Contacts != 0 {
		t.Fatalf("host = %+v contacts %d", h, res.Contacts)
	}
}

func TestAnEmptyOrMissingAnswerFromTheProberClaimsNothing(t *testing.T) {
	// The transport never does this. A prober that did must not make a name live.
	for name, p := range map[string]*fakeProber{
		"no resolution": {resolve: func(context.Context, string) (*transport.Resolution, error) { return nil, nil }},
		"no addresses": {resolve: func(_ context.Context, h string) (*transport.Resolution, error) {
			return &transport.Resolution{Host: h}, nil
		}},
	} {
		t.Run(name, func(t *testing.T) {
			res := run(t, p, planOf("www.example.com"), config())
			if h := res.Hosts[0]; h.State != StateFailed || res.Contacts != 0 {
				t.Fatalf("host = %+v contacts %d", h, res.Contacts)
			}
		})
	}
	t.Run("no banner", func(t *testing.T) {
		p := &fakeProber{banner: func(context.Context, string, int) (*transport.Banner, error) { return nil, nil }}
		res := run(t, p, planOf("www.example.com"), config())
		if h := res.Hosts[0]; h.State == StateLive {
			t.Fatalf("an empty result from the prober made a host live: %+v", h)
		}
	})
}

func TestEveryContactIsForTheNameNeverForAnAddressItResolvedTo(t *testing.T) {
	var many []netip.Addr
	for i := range 40 {
		many = append(many, netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}))
	}
	p := &fakeProber{
		banner: accepts(),
		resolve: func(_ context.Context, host string) (*transport.Resolution, error) {
			return &transport.Resolution{Host: host, Addrs: many, Truncated: true}, nil
		},
	}
	res := run(t, p, planOf("www.example.com", "api.example.com"), config(443, 80))
	for _, c := range p.all() {
		if _, err := netip.ParseAddr(c.host); err == nil {
			t.Errorf("%s was asked about an address: %s", c.kind, c.host)
		}
	}
	// 2 names x (1 lookup + 2 ports) however many addresses each name has.
	if len(p.all()) != 6 || res.Lookups != 2 || res.Contacts != 4 {
		t.Fatalf("calls = %d (lookups %d, contacts %d)", len(p.all()), res.Lookups, res.Contacts)
	}
	for _, h := range res.Hosts {
		if len(h.Addrs) != 40 || !h.AddrsTruncated {
			t.Errorf("%s: the report was changed: %d addresses, truncated=%v", h.Name, len(h.Addrs), h.AddrsTruncated)
		}
	}
}

func TestAHostTheWarrantListsAsAnAddressIsAskedAboutAsThatAddress(t *testing.T) {
	scope := mustScope(t, "192.0.2.7", "*.example.com")
	p := &fakeProber{banner: accepts(443)}
	res := run(t, p, NewPlan(scope, nil), config())
	if hostsOf(p.all())[0] != "192.0.2.7" || res.Hosts[0].Origin != OriginWarrant || res.Hosts[0].State != StateLive {
		t.Fatalf("calls %v host %+v", p.all(), res.Hosts[0])
	}
}

func TestTheCapLeavesTheRestUnaskedAndCounted(t *testing.T) {
	cfg := config()
	cfg.MaxHosts = 3
	var all []string
	for i := range 10 {
		all = append(all, fmt.Sprintf("h%02d.example.com", i))
	}
	p := &fakeProber{banner: accepts(443)}
	res := run(t, p, planOf(all...), cfg)
	if len(res.Hosts) != 3 || res.Cut != 7 {
		t.Fatalf("hosts %d, cut %d", len(res.Hosts), res.Cut)
	}
	if got := hostNames(res); got != "h00.example.com,h01.example.com,h02.example.com" {
		t.Fatalf("hosts = %s: the plan's order decides which are kept", got)
	}
	for _, c := range p.all() {
		if c.host > "h02.example.com" {
			t.Errorf("a name past the cap was asked about: %v", c)
		}
	}
	if len(p.all()) != 6 {
		t.Errorf("calls = %d, want 3 lookups and 3 contacts", len(p.all()))
	}
}

func TestTheWorstCaseOfARunIsBoundedByTheTwoLimits(t *testing.T) {
	cfg := config(443, 80, 8080, 8443)
	cfg.MaxHosts = 5
	var all []string
	for i := range 1000 {
		all = append(all, fmt.Sprintf("h%04d.example.com", i))
	}
	p := &fakeProber{banner: accepts()} // nothing ever answers: the most a run can ask
	res := run(t, p, planOf(all...), cfg)
	if got, max := len(p.all()), 5*(1+4); got != max {
		t.Fatalf("calls = %d, want at most %d", got, max)
	}
	if res.Cut != 995 {
		t.Errorf("cut = %d", res.Cut)
	}
}

func TestAnyNameIsCheckedOnceWhateverWayItIsWritten(t *testing.T) {
	plan := Plan{Targets: []Target{
		{Name: "www.example.com", Origin: OriginWarrant},
		{Name: "WWW.EXAMPLE.COM.", Origin: OriginDiscovered},
		{Name: "www.example.com", Origin: OriginDiscovered},
		{Name: "www.example.com.."}, // not a spelling of the host: left out, not asked about again
		{Name: "192.0.2.7"},
		{Name: "::ffff:192.0.2.7"},
	}}
	p := &fakeProber{banner: accepts(443)}
	res := run(t, p, plan, config())
	if got := hostNames(res); got != "www.example.com,192.0.2.7" || res.Invalid != 1 {
		t.Fatalf("hosts = %s, invalid = %d", got, res.Invalid)
	}
	if len(p.kinds("resolve")) != 2 || res.Hosts[0].Origin != OriginWarrant {
		t.Fatalf("lookups = %v, origin = %s", p.kinds("resolve"), res.Hosts[0].Origin)
	}
}

func TestAHandBuiltPlanCannotPutJunkInTheResult(t *testing.T) {
	plan := Plan{Targets: []Target{
		{Name: "ok.example.com", Origin: "something else", Sources: []discovery.Source{"invented", discovery.SourceCT}},
		{Name: "bad name.example.com"}, {Name: ""}, {Name: "x\x1b[31m.example.com"}, {Name: "a/b"},
	}, Invalid: 2}
	p := &fakeProber{banner: accepts(443)}
	res := run(t, p, plan, config())
	if len(res.Hosts) != 1 || res.Invalid != 6 {
		t.Fatalf("hosts %d invalid %d", len(res.Hosts), res.Invalid)
	}
	h := res.Hosts[0]
	if h.Origin != OriginDiscovered || len(h.Sources) != 1 || h.Sources[0] != discovery.SourceCT {
		t.Errorf("host = %+v: an unknown origin or source was kept", h)
	}
	if len(p.all()) != 2 {
		t.Errorf("calls = %v: nothing is asked about a name that is not a name", p.all())
	}
}

func TestOnlyAsManyNamesAreOpenAtOnceAsTheSettingAllows(t *testing.T) {
	var all []string
	for i := range 12 {
		all = append(all, fmt.Sprintf("h%02d.example.com", i))
	}
	t.Run("one at a time", func(t *testing.T) {
		p := &fakeProber{banner: accepts(443)}
		run(t, p, planOf(all...), config())
		if p.peakOpen() != 1 {
			t.Fatalf("peak = %d", p.peakOpen())
		}
	})
	t.Run("three at a time", func(t *testing.T) {
		release := make(chan struct{})
		p := &fakeProber{banner: accepts(443), enter: func(c call) {
			if c.kind == "resolve" {
				<-release
			}
		}}
		cfg := config()
		cfg.Concurrency = 3
		done := make(chan Result, 1)
		go func() {
			res, _ := CheckLiveness(t.Context(), p, planOf(all...), cfg)
			done <- res
		}()
		waitFor(t, func() bool { return p.current() == 3 })
		// Give a fourth worker the chance to appear if there were one.
		time.Sleep(50 * time.Millisecond)
		if p.current() != 3 {
			t.Fatalf("%d names are open, want exactly 3", p.current())
		}
		close(release)
		res := <-done
		if p.peakOpen() != 3 || len(res.Hosts) != 12 || res.Count(StateLive) != 12 {
			t.Fatalf("peak %d, hosts %d, live %d", p.peakOpen(), len(res.Hosts), res.Count(StateLive))
		}
	})
	t.Run("never more workers than names", func(t *testing.T) {
		p := &fakeProber{banner: accepts(443)}
		cfg := config()
		cfg.Concurrency = 32
		res := run(t, p, planOf("a.example.com", "b.example.com"), cfg)
		if len(res.Hosts) != 2 || p.peakOpen() > 2 {
			t.Fatalf("peak %d", p.peakOpen())
		}
	})
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !cond(); {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestTheResultIsInThePlansOrderWhateverFinishesFirst(t *testing.T) {
	order := []string{"a.example.com", "b.example.com", "c.example.com", "d.example.com"}
	p := &fakeProber{banner: accepts(443), enter: func(c call) {
		if c.kind != "resolve" {
			return
		}
		for i, n := range order {
			if n == c.host {
				time.Sleep(time.Duration(len(order)-i) * 15 * time.Millisecond) // the first name is the slowest
			}
		}
	}}
	cfg := config()
	cfg.Concurrency = 4
	res := run(t, p, planOf(order...), cfg)
	if got := hostNames(res); got != strings.Join(order, ",") {
		t.Fatalf("hosts = %s", got)
	}
	for _, h := range res.Hosts {
		if h.State != StateLive {
			t.Errorf("%s = %s", h.Name, h.State)
		}
	}
}

func TestACancelledRunKeepsWhatItHasAndSaysWhatItDidNot(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := &fakeProber{
		banner: accepts(443),
		enter: func(c call) {
			if c.kind == "resolve" && c.host == "c.example.com" {
				cancel()
			}
		},
		resolve: func(ctx context.Context, host string) (*transport.Resolution, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return &transport.Resolution{Host: host, Addrs: []netip.Addr{docAddr}}, nil
		},
	}
	res, err := CheckLiveness(ctx, p, planOf("a.example.com", "b.example.com", "c.example.com", "d.example.com", "e.example.com"), config())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if byName(t, res, "a.example.com").State != StateLive || byName(t, res, "b.example.com").State != StateLive {
		t.Fatalf("the names checked before the cancel were lost: %+v", res.Hosts)
	}
	c := byName(t, res, "c.example.com")
	if c.State != StateNotChecked || !c.CheckedAt.IsZero() || !strings.Contains(c.Why, "stopped") {
		t.Fatalf("c = %+v", c)
	}
	for _, n := range []string{"d.example.com", "e.example.com"} {
		if h := byName(t, res, n); h.State != StateNotChecked || !strings.Contains(h.Why, "stopped") {
			t.Errorf("%s = %+v", n, h)
		}
	}
	if got := hostsOf(p.kinds("resolve")); strings.Join(got, ",") != "a.example.com,b.example.com,c.example.com" {
		t.Errorf("looked up %v: nothing is started after the cancel", got)
	}
	if len(res.Hosts) != 5 {
		t.Errorf("hosts = %d, want every selected name accounted for", len(res.Hosts))
	}
}

func TestACancelDuringAContactLeavesTheNameNotChecked(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := &fakeProber{banner: func(ctx context.Context, _ string, _ int) (*transport.Banner, error) {
		cancel()
		return nil, ctx.Err()
	}}
	res, err := CheckLiveness(ctx, p, planOf("a.example.com", "b.example.com"), config())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if h := res.Hosts[0]; h.State != StateNotChecked || fmt.Sprint(h.Tried) != "[443]" {
		t.Fatalf("a = %+v: a contact cut short says nothing about the name, and no second port is tried", h)
	}
	if len(p.kinds("banner")) != 1 {
		t.Fatalf("calls after the cancel: %v", p.all())
	}
}

func TestACancelThatArrivesAsTheLookupReturnsMakesNoContact(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// The lookup finished, and the run was stopped at the same moment.
	p := &fakeProber{banner: accepts(443), resolve: func(_ context.Context, host string) (*transport.Resolution, error) {
		cancel()
		return &transport.Resolution{Host: host, Addrs: []netip.Addr{docAddr}}, nil
	}}
	res, err := CheckLiveness(ctx, p, planOf("a.example.com"), config())
	if !errors.Is(err, context.Canceled) || len(p.kinds("banner")) != 0 {
		t.Fatalf("err %v calls %v", err, p.all())
	}
	if h := res.Hosts[0]; h.State != StateNotChecked || len(h.Tried) != 0 {
		t.Fatalf("host = %+v", h)
	}
}

func TestARunThatIsAlreadyCancelledAsksNothing(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	p := &fakeProber{}
	res, err := CheckLiveness(ctx, p, planOf("a.example.com", "b.example.com"), config())
	if !errors.Is(err, context.Canceled) || len(p.all()) != 0 || res.Count(StateNotChecked) != 2 {
		t.Fatalf("err %v calls %v result %+v", err, p.all(), res.Hosts)
	}
}

func TestACompletedRunIsNotAnErrorEvenIfTheContextEndsRightAfter(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	p := &fakeProber{banner: accepts(443), enter: func(c call) {
		if c.kind == "banner" {
			cancel() // after the last name's contact has begun, every name has been reached
		}
	}}
	res, err := CheckLiveness(ctx, p, planOf("a.example.com"), config())
	if err != nil || res.Count(StateNotChecked) != 0 {
		t.Fatalf("err = %v, result %+v", err, res.Hosts)
	}
}

func TestTheTimeOfACheckIsInUTCWhateverTheClockSays(t *testing.T) {
	cfg := config()
	cfg.Now = func() time.Time { return fixedNow.In(time.FixedZone("somewhere", 5*3600)) }
	res := run(t, &fakeProber{banner: accepts(443)}, planOf("a.example.com"), cfg)
	if h := res.Hosts[0]; !h.CheckedAt.Equal(fixedNow) || h.CheckedAt.Location() != time.UTC {
		t.Fatalf("checked at %v", h.CheckedAt)
	}
	// With no clock given, the real one is used and the time is still UTC.
	cfg.Now = nil
	res = run(t, &fakeProber{banner: accepts(443)}, planOf("a.example.com"), cfg)
	if h := res.Hosts[0]; h.CheckedAt.IsZero() || h.CheckedAt.Location() != time.UTC {
		t.Fatalf("checked at %v", h.CheckedAt)
	}
}

func TestACallerChangingThePortsDuringARunChangesNothing(t *testing.T) {
	cfg := config(443, 80)
	p := &fakeProber{banner: accepts(), enter: func(c call) {
		if c.kind == "resolve" {
			cfg.Ports[1] = 31337 // the run took its own copy of the list
		}
	}}
	run(t, p, planOf("a.example.com"), cfg)
	for _, c := range p.kinds("banner") {
		if c.port != 443 && c.port != 80 {
			t.Fatalf("a port the caller put in during the run was used: %v", c)
		}
	}
}

func TestAnEmptyPlanAsksNothing(t *testing.T) {
	p := &fakeProber{}
	res, err := CheckLiveness(t.Context(), p, Plan{NotInScope: 3, Invalid: 1}, config())
	if err != nil || len(res.Hosts) != 0 || len(p.all()) != 0 || res.NotInScope != 3 || res.Invalid != 1 {
		t.Fatalf("res %+v err %v calls %v", res, err, p.all())
	}
}

func TestWhatATargetSaidIsNotKept(t *testing.T) {
	hostile := "SSH-2.0-\x1b[2J\x1b]0;pwned\x07EVILBANNER\x00\r\n" + strings.Repeat("A", 4000)
	p := &fakeProber{banner: func(_ context.Context, _ string, port int) (*transport.Banner, error) {
		return &transport.Banner{Addr: docAddr, Port: uint16(port), Data: []byte(hostile), Truncated: true}, nil //nolint:gosec // test port
	}}
	res := run(t, p, planOf("www.example.com"), config())
	if res.Hosts[0].State != StateLive {
		t.Fatalf("host = %+v", res.Hosts[0])
	}
	if dump := fmt.Sprintf("%#v", res); strings.Contains(dump, "EVILBANNER") || strings.Contains(dump, "pwned") {
		t.Fatalf("a banner reached the result: %s", dump)
	}
}

func TestTextFromAFailureIsCleanedAndBounded(t *testing.T) {
	nasty := "connect failed\x1b[31m red\nINJECTED LINE\r\x00\u202e reversed\u2028" + strings.Repeat("x", 5000) + string([]byte{0xff, 0xfe})
	for name, p := range map[string]*fakeProber{
		"contact": {banner: func(context.Context, string, int) (*transport.Banner, error) { return nil, errors.New(nasty) }},
		"lookup":  {resolve: func(context.Context, string) (*transport.Resolution, error) { return nil, errors.New(nasty) }},
		"refusal": {resolve: func(context.Context, string) (*transport.Resolution, error) {
			return nil, fmt.Errorf("%w: %s: %w", transport.ErrRefused, nasty, authz.ErrOutOfScope)
		}},
		"rate limit": {banner: func(context.Context, string, int) (*transport.Banner, error) {
			return nil, fmt.Errorf("%w: %s", transport.ErrRateLimited, nasty)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			res := run(t, p, planOf("www.example.com"), config())
			why := res.Hosts[0].Why
			if why == "" {
				t.Fatal("no explanation")
			}
			if n := len([]rune(why)); n > maxWhy+1 {
				t.Errorf("Why is %d characters", n)
			}
			for _, r := range why {
				if !unicode.IsPrint(r) {
					t.Fatalf("Why holds %U: %q", r, why)
				}
			}
			if strings.ContainsAny(why, "\n\r\t\x1b") || strings.Contains(why, "�") {
				t.Errorf("Why = %q", why)
			}
		})
	}
}

func TestPlainMakesTextSafe(t *testing.T) {
	for in, want := range map[string]string{
		"":                       "",
		"  a \t b \n c  ":        "a b c",
		"x\x1b[31my":             "x [31my",
		"left\u202eright":        "left right",
		"line\u2028break\u2029x": "line break x",
		"bad\xffbytes":           "bad?bytes",
		"nbsp\u00a0here":         "nbsp here",
		"plain ASCII text":       "plain ASCII text",
		"unicode é ü is fine":    "unicode é ü is fine",
	} {
		if got := plain(in); got != want {
			t.Errorf("plain(%q) = %q, want %q", in, got, want)
		}
	}
	long := plain(strings.Repeat("é", 1000))
	if r := []rune(long); len(r) != maxWhy+1 || r[maxWhy] != '…' {
		t.Errorf("a long text is cut to %d characters and marked: got %d", maxWhy, len(r))
	}
}

func TestACheckNeedsAProberAndALimitOnEverything(t *testing.T) {
	good := config()
	if _, err := CheckLiveness(t.Context(), nil, Plan{}, good); err == nil {
		t.Error("a run without a prober was accepted")
	}
	for name, edit := range map[string]func(*Config){
		"zero value":     func(c *Config) { *c = Config{} },
		"no hosts":       func(c *Config) { c.MaxHosts = 0 },
		"negative hosts": func(c *Config) { c.MaxHosts = -1 },
		"no workers":     func(c *Config) { c.Concurrency = 0 },
		"no ports":       func(c *Config) { c.Ports = nil },
		"too many ports": func(c *Config) { c.Ports = []int{1, 2, 3, 4, 5} },
		"port zero":      func(c *Config) { c.Ports = []int{0} },
		"port too big":   func(c *Config) { c.Ports = []int{65536} },
		"negative port":  func(c *Config) { c.Ports = []int{-80} },
		"repeated port":  func(c *Config) { c.Ports = []int{443, 443} },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := good
			edit(&cfg)
			p := &fakeProber{}
			if _, err := CheckLiveness(t.Context(), p, planOf("a.example.com"), cfg); err == nil || !strings.HasPrefix(err.Error(), "enum:") {
				t.Fatalf("got %v", err)
			}
			if len(p.all()) != 0 {
				t.Fatalf("a run without valid limits asked: %v", p.all())
			}
		})
	}
}

func TestTheDefaultSettingsMakeAValidRunAndAreNotShared(t *testing.T) {
	s := settings.Default()
	cfg := ConfigFrom(s.Enum)
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(cfg.Ports) != "[443 80]" || cfg.MaxHosts != 200 || cfg.Concurrency != 4 {
		t.Fatalf("cfg = %+v", cfg)
	}
	cfg.Ports[0] = 1
	if s.Enum.LivenessPorts[0] != 443 {
		t.Fatal("the run's ports share memory with the settings")
	}
}

func TestARunDoesNotChangeThePlanItWasGiven(t *testing.T) {
	plan := Plan{Targets: []Target{{Name: "www.example.com", Origin: OriginDiscovered, Sources: []discovery.Source{discovery.SourceCT}}}}
	p := &fakeProber{banner: accepts(443)}
	res := run(t, p, plan, config())
	res.Hosts[0].Sources[0] = discovery.SourcePublicRecords
	if plan.Targets[0].Sources[0] != discovery.SourceCT {
		t.Fatal("the result shares its sources with the plan")
	}
}

func TestThePlanAndTheRunTogetherNeverAskAboutAnythingOutsideTheScope(t *testing.T) {
	scope := mustScope(t, "example.com", "*.apps.example.com", "192.0.2.7")
	var in []discovery.Candidate
	for _, n := range []string{
		"www.example.com", "example.com.evil.example.net", "badexample.com", "apps.example.com", "a.apps.example.com",
		"x.a.apps.example.com", "localhost", "metadata.internal", "www.example.org", "a.apps.example.com.evil.net",
	} {
		in = append(in, candidate(n, discovery.SourceCT))
	}
	p := &fakeProber{banner: accepts(443)}
	res := run(t, p, NewPlan(scope, in), config())
	for _, c := range p.all() {
		if !scope.Contains(c.host) {
			t.Errorf("%s asked about %q, which the scope does not contain", c.kind, c.host)
		}
	}
	if got := hostNames(res); got != "example.com,192.0.2.7,a.apps.example.com" {
		t.Errorf("hosts = %s", got)
	}
}
