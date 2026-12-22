package enum

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

// Prober is everything a liveness check may ask of the network: look a name up,
// and connect to a port to listen for a banner. *transport.Prober is the real
// one. The check names a host and a port and gets back what the server showed;
// it never sees a URL, a socket or a way to send a byte, and it cannot choose a
// tier, because the prober was bound to a warrant, a run and a tier before the
// check saw it.
type Prober interface {
	// Resolve looks up the addresses of host, judged against the warrant.
	Resolve(ctx context.Context, host string) (*transport.Resolution, error)
	// Banner connects to host on port, reads what the server volunteers and
	// sends nothing.
	Banner(ctx context.Context, host string, port int) (*transport.Banner, error)
}

var _ Prober = (*transport.Prober)(nil)

// Config bounds a liveness run. Every field comes from the settings (see
// ConfigFrom): the zero value is refused, so a run cannot start without limits.
type Config struct {
	// Ports are tried in this order on each name, until one accepts a connection.
	Ports []int
	// MaxHosts is the most names one run looks at.
	MaxHosts int
	// Concurrency is the most names checked at the same time.
	Concurrency int
	// Now stamps each host with the time its check ended. Nil means time.Now. It
	// is not what a warrant's window is judged by: the transport has its own clock.
	Now func() time.Time
}

// ConfigFrom takes the limits of a run from the settings.
func ConfigFrom(s settings.EnumSettings) Config {
	return Config{Ports: slices.Clone(s.LivenessPorts), MaxHosts: s.MaxHosts, Concurrency: s.Concurrency}
}

func (c Config) validate() error {
	switch {
	case c.MaxHosts < 1:
		return errors.New("enum: the run needs a limit on how many names it looks at (enum.max_hosts)")
	case c.Concurrency < 1:
		return errors.New("enum: the run needs a limit on how many names it checks at once (enum.concurrency)")
	case len(c.Ports) < 1:
		return errors.New("enum: no liveness port is listed (enum.liveness_ports), which turns the liveness check off")
	case len(c.Ports) > settings.MaxLivenessPorts:
		return fmt.Errorf("enum: a run tries at most %d ports on a name (enum.liveness_ports), not %d", settings.MaxLivenessPorts, len(c.Ports))
	}
	seen := map[int]bool{}
	for _, p := range c.Ports {
		if p < 1 || p > 65535 || seen[p] {
			return fmt.Errorf("enum: %d is not a usable liveness port: ports are 1-65535 and listed once", p)
		}
		seen[p] = true
	}
	return nil
}

// Texts the result carries. They are written here, never copied from a target.
const (
	whyNotReached = "the run ended before this name was reached"
	whyStopped    = "the run was stopped while this name was being checked"
	maxWhy        = 300
)

// CheckLiveness asks, for each name in the plan, whether it exists and answers.
// For each name it looks the name up once and then tries the liveness ports in
// order, one connection attempt each, and stops at the first that accepts. A
// name is always asked about by name: the addresses a lookup reports are kept as
// a report and never contacted, because a name in scope vouches for any public
// address it points at, and a name someone else controls can point at any number
// of machines that are not the operator's.
//
// Nothing here can contact anything the warrant does not cover. The prober asks
// the authorization engine before every lookup and every connection and writes
// the record, so a name the warrant does not cover is refused and nothing is
// sent, whatever the plan says. A refusal is not a verdict on the name: it is
// reported as StateRefused, not as "not live". A refusal that is about the
// whole run rather than the name (the warrant ended or was revoked, the tier or
// an approval does not fit, the audit record could not be written) stops the run:
// the names not yet reached come back as StateNotChecked and the error says why.
//
// A name is never retried, and a name given twice is checked once. At most
// Config.MaxHosts names are looked at, the plan's own order deciding which, and
// at most Config.Concurrency at a time; the transport's rate limits apply on
// top. What a target sent in a banner is dropped: a connection that was accepted
// is the finding.
//
// When the context ends, the names already checked are in the result along with
// the ones that were not reached, and the error is the context's.
func CheckLiveness(ctx context.Context, p Prober, plan Plan, cfg Config) (Result, error) {
	if p == nil {
		return Result{}, errors.New("enum: a liveness check needs a prober")
	}
	if err := cfg.validate(); err != nil {
		return Result{}, err
	}
	targets, cut, invalid := selectTargets(plan.Targets, cfg.MaxHosts)
	res := Result{
		Hosts:      make([]Host, len(targets)),
		Cut:        cut,
		NotInScope: plan.NotInScope,
		Invalid:    plan.Invalid + invalid,
	}
	for i, t := range targets {
		res.Hosts[i] = Host{Name: t.Name, Origin: t.Origin, Sources: t.Sources, State: StateNotChecked, Why: whyNotReached}
	}

	c := &checker{p: p, cfg: cfg, now: cfg.Now}
	c.cfg.Ports = slices.Clone(cfg.Ports)
	if c.now == nil {
		c.now = time.Now
	}

	var (
		next atomic.Int64
		wg   sync.WaitGroup
	)
	for range min(cfg.Concurrency, len(targets)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= len(targets) || c.stopped.Load() {
					return
				}
				res.Hosts[i] = c.check(ctx, targets[i])
			}
		}()
	}
	wg.Wait()
	res.Lookups, res.Contacts = int(c.lookups.Load()), int(c.contacts.Load())

	if res.Count(StateNotChecked) == 0 {
		return res, nil
	}
	// Some names were not reached. Say why on each of them, and return the cause.
	var cause error
	switch {
	case ctx.Err() != nil:
		cause = ctx.Err()
	case c.cause() != nil:
		cause = fmt.Errorf("the run stopped before every name was checked: %w", c.cause())
	}
	for i := range res.Hosts {
		if res.Hosts[i].State != StateNotChecked || res.Hosts[i].Why != whyNotReached {
			continue
		}
		switch {
		case ctx.Err() != nil:
			res.Hosts[i].Why = "the run was stopped before this name was reached"
		case c.cause() != nil:
			res.Hosts[i].Why = "the run stopped before this name was reached: " + plain(c.cause().Error())
		}
	}
	return res, cause
}

// selectTargets takes the names a run will look at: each name once, in the
// order given, up to limit. It returns how many were left out for the limit and
// how many were not a plain name. The map it keeps is bounded by limit, so a plan
// with a great many names costs a count, not memory.
func selectTargets(in []Target, limit int) (out []Target, cut, invalid int) {
	seen := make(map[string]struct{}, min(len(in), limit))
	for _, t := range in {
		key, ok := canonical(t.Name)
		if !ok {
			invalid++
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		if len(out) >= limit {
			cut++
			continue
		}
		seen[key] = struct{}{}
		origin := t.Origin
		if origin != OriginWarrant {
			origin = OriginDiscovered
		}
		out = append(out, Target{Name: key, Origin: origin, Sources: knownOnly(t.Sources)})
	}
	return out, cut, invalid
}

// checker holds one run's state.
type checker struct {
	p   Prober
	cfg Config
	now func() time.Time

	lookups, contacts atomic.Int64

	stopped  atomic.Bool
	stopOnce sync.Once
	stopErr  error // set once, before stopped is
}

// stop ends the run: no name that has not been started is started. The first
// cause is kept.
func (c *checker) stop(err error) {
	c.stopOnce.Do(func() {
		c.stopErr = err
		c.stopped.Store(true)
	})
}

// cause is the error that stopped the run, or nil. It is only read after every
// worker has finished.
func (c *checker) cause() error {
	if !c.stopped.Load() {
		return nil
	}
	return c.stopErr
}

// lookup is the one place a name is looked up.
func (c *checker) lookup(ctx context.Context, name string) (*transport.Resolution, error) {
	c.lookups.Add(1)
	res, err := c.p.Resolve(ctx, name)
	if err == nil && res == nil {
		err = errors.New("the lookup gave no answer")
	}
	return res, err
}

// contact is the one place a connection is asked for. It is always for the name,
// never for an address a lookup reported.
func (c *checker) contact(ctx context.Context, name string, port int) (*transport.Banner, error) {
	c.contacts.Add(1)
	b, err := c.p.Banner(ctx, name, port)
	if err == nil && b == nil {
		err = errors.New("the connection gave no result")
	}
	return b, err
}

// check finds out about one name and stamps the time it ended.
func (c *checker) check(ctx context.Context, t Target) Host {
	h := c.look(ctx, t)
	if h.State != StateNotChecked {
		h.CheckedAt = c.now().UTC()
	}
	return h
}

func (c *checker) look(ctx context.Context, t Target) Host {
	h := Host{Name: t.Name, Origin: t.Origin, Sources: t.Sources, State: StateNotChecked, Why: whyNotReached}
	if ctx.Err() != nil {
		return h
	}
	res, err := c.lookup(ctx, t.Name)
	if err != nil {
		return c.fail(ctx, h, "the lookup", err)
	}
	h.Addrs, h.AddrsTruncated = slices.Clone(res.Addrs), res.Truncated
	if len(h.Addrs) == 0 {
		h.State, h.Why = StateFailed, "the lookup reported no address"
		return h
	}

	var last error
	for _, port := range c.cfg.Ports {
		if ctx.Err() != nil {
			return c.fail(ctx, h, "", ctx.Err())
		}
		h.Tried = append(h.Tried, port)
		b, err := c.contact(ctx, t.Name, port)
		if err == nil {
			h.State, h.Why, h.Port, h.Addr = StateLive, "", port, b.Addr
			return h
		}
		if endsName(err) || ctx.Err() != nil {
			return c.fail(ctx, h, "the connection on port "+strconv.Itoa(port), err)
		}
		// An ordinary failure to connect: nothing answers on this port. Try the next.
		last = err
	}
	h.State, h.Why = StateNoAnswer, noAnswer(c.cfg.Ports, last)
	return h
}

// endsName reports whether err settles the name for every port: the transport
// refused it, the rate limit held it back, the transport will not build the
// request, or the name does not exist. Trying the next port would be asking again.
func endsName(err error) bool {
	return errors.Is(err, transport.ErrRefused) || errors.Is(err, transport.ErrRateLimited) ||
		errors.Is(err, transport.ErrInvalidRequest) || errors.Is(err, transport.ErrNoSuchHost)
}

// fail turns an error that ended a name's check into the state and the words
// for it. A refusal that is not about this name alone stops the whole run.
func (c *checker) fail(ctx context.Context, h Host, what string, err error) Host {
	switch {
	case ctx.Err() != nil:
		h.State, h.Why = StateNotChecked, whyStopped
	case errors.Is(err, transport.ErrNoSuchHost):
		h.State, h.Why = StateNoSuchName, "the name has no address"
	case errors.Is(err, transport.ErrRefused):
		h.State, h.Why = StateRefused, plain(err.Error())
		if !aboutOneName(err) {
			c.stop(err)
		}
	default:
		h.State, h.Why = StateFailed, plain(what+" failed: "+err.Error())
	}
	return h
}

// aboutOneName reports whether a refusal concerns only the name it was for: the
// warrant does not cover it, or it points at an address the warrant does not
// permit. Any other refusal (the warrant is not active, it is unknown, the tier
// or an approval does not fit, the audit record could not be written) applies to
// every name, and a reason this package does not know is treated that way too, so
// the run stops rather than ask the engine again and again.
func aboutOneName(err error) bool {
	return errors.Is(err, authz.ErrOutOfScope) || errors.Is(err, authz.ErrAddressNotPermitted)
}

func noAnswer(ports []int, last error) string {
	list := make([]string, len(ports))
	for i, p := range ports {
		list[i] = strconv.Itoa(p)
	}
	why := "the name resolves, but nothing accepted a connection on port " + strings.Join(list, ", ")
	if last != nil {
		why += " (the last attempt: " + last.Error() + ")"
	}
	return plain(why)
}

// plain makes text safe to show an operator and to keep in a record: valid
// text, one line, no control or invisible characters, bounded in length.
func plain(s string) string {
	s = strings.ToValidUTF8(s, "?")
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > maxWhy {
		s = string(r[:maxWhy]) + "…"
	}
	return s
}
