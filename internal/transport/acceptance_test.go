package transport

// These tests walk the acceptance checklist in docs/01-scanner-spec.md for the
// transport: every refusal is run through every way onto the network (a GET, a
// HEAD, a banner read, a TLS handshake and a name lookup), and the audit log is
// counted against what actually reached a server.
//
// A refused attempt is judged by what the target's listener saw, not by the
// error alone: the listener counts TCP connections, so a connection that was
// opened and then dropped still fails the test.

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
)

// door is one way onto the network. reach makes a single attempt at host and
// port as the given check and returns what came back.
type door struct {
	name  string
	reach func(e *env, ctx context.Context, c Check, host string, port int) error
	// noContact marks a door that asks about a host without connecting to it. A
	// permitted attempt through it is a decision and a lookup, and no server sees
	// anything.
	noContact bool
}

func httpDoor(name string, do func(*Client, context.Context, string) (*Response, error)) door {
	return door{name: name, reach: func(e *env, ctx context.Context, c Check, host string, port int) error {
		cl, err := e.layer.Client(c)
		if err != nil {
			return err
		}
		_, err = do(cl, ctx, "http://"+host+":"+itoa(port)+"/")
		return err
	}}
}

var doors = []door{
	httpDoor("http get", (*Client).Get),
	httpDoor("http head", (*Client).Head),
	{name: "banner", reach: func(e *env, ctx context.Context, c Check, host string, port int) error {
		p, err := e.layer.Prober(c)
		if err != nil {
			return err
		}
		_, err = p.Banner(ctx, host, port)
		return err
	}},
	{name: "handshake", reach: func(e *env, ctx context.Context, c Check, host string, port int) error {
		p, err := e.layer.Prober(c)
		if err != nil {
			return err
		}
		_, err = p.Handshake(ctx, host, port, HandshakeOptions{})
		return err
	}},
	{name: "offer", reach: func(e *env, ctx context.Context, c Check, host string, port int) error {
		p, err := e.layer.Prober(c)
		if err != nil {
			return err
		}
		_, err = p.Offer(ctx, host, port, settings.TLSOffer12)
		return err
	}},
	// A name lookup has no port. It is held to the same refusals as the rest.
	{name: "resolve", noContact: true, reach: func(e *env, ctx context.Context, c Check, host string, _ int) error {
		p, err := e.layer.Prober(c)
		if err != nil {
			return err
		}
		_, err = p.Resolve(ctx, host)
		return err
	}},
}

func eachDoor(t *testing.T, f func(t *testing.T, d door)) {
	t.Helper()
	for _, d := range doors {
		t.Run(d.name, func(t *testing.T) { f(t, d) })
	}
}

// defaultCheck is an active-safe check under warrant w-1.
func defaultCheck() Check {
	return Check{WarrantID: "w-1", RunID: "run-1", Tier: authz.TierActiveSafe}
}

func approvalFor(run string, at time.Time) *authz.Approval {
	return &authz.Approval{RunID: run, ApprovedBy: "op", At: at}
}

// refusalCase is one reason a request must not go out. The case says what the
// warrant, the check and the clock look like; the test then runs it through
// every door.
type refusalCase struct {
	name  string
	scope []string
	// warrant is the tier the warrant grants.
	warrant authz.Tier
	opts    []envOption
	setup   func(t *testing.T, e *env)
	check   func(c *Check)
	host    string
	// reason is what the refusal must say, as an error and in the audit record.
	reason error
	// atDial marks a refusal that only comes once the name has been looked up:
	// the request was decided and recorded first, then the answer was refused.
	atDial bool
}

var refusalCases = []refusalCase{
	// Checklist: a request to a host no active warrant covers is refused
	// before any packet is sent, and the refusal is in the audit log.
	{name: "a host the warrant does not name", scope: []string{"app.example.com"}, host: "other.example.net",
		opts: []envOption{withDNS(map[string]string{"other.example.net": "127.0.0.1"})}, reason: authz.ErrOutOfScope},
	{name: "an address outside the warrant's range", scope: []string{"192.0.2.0/24"}, host: "127.0.0.1", reason: authz.ErrOutOfScope},
	{name: "the apex of a wildcard", scope: []string{"*.example.com"}, host: "example.com",
		opts: []envOption{withDNS(map[string]string{"example.com": "127.0.0.1"})}, reason: authz.ErrOutOfScope},
	{name: "a name two labels under a wildcard", scope: []string{"*.example.com"}, host: "a.b.example.com",
		opts: []envOption{withDNS(map[string]string{"a.b.example.com": "127.0.0.1"})}, reason: authz.ErrOutOfScope},
	{name: "a name that only ends like one in scope", scope: []string{"app.example.com"}, host: "xapp.example.com",
		opts: []envOption{withDNS(map[string]string{"xapp.example.com": "127.0.0.1"})}, reason: authz.ErrOutOfScope},
	{name: "a name that only starts like one in scope", scope: []string{"app.example.com"}, host: "app.example.com.example.net",
		opts: []envOption{withDNS(map[string]string{"app.example.com.example.net": "127.0.0.1"})}, reason: authz.ErrOutOfScope},
	{name: "a warrant that does not exist", scope: []string{"127.0.0.1"}, host: "127.0.0.1",
		check: func(c *Check) { c.WarrantID = "w-404" }, reason: authz.ErrWarrantNotFound},

	// Checklist: an expired or not-yet-started warrant blocks every check
	// against its scope.
	{name: "a warrant that has not started", scope: []string{"127.0.0.1"}, host: "127.0.0.1",
		opts: []envOption{withNow(windowStart.Add(-time.Nanosecond))}, reason: authz.ErrNotActive},
	{name: "a warrant on the instant it ends", scope: []string{"127.0.0.1"}, host: "127.0.0.1",
		opts: []envOption{withNow(windowEnd)}, reason: authz.ErrNotActive},
	{name: "a warrant long past its end", scope: []string{"127.0.0.1"}, host: "127.0.0.1",
		opts: []envOption{withNow(windowEnd.Add(1000 * time.Hour))}, reason: authz.ErrNotActive},
	{name: "a revoked warrant", scope: []string{"127.0.0.1"}, host: "127.0.0.1", reason: authz.ErrNotActive,
		setup: func(t *testing.T, e *env) {
			if err := e.store.Revoke("w-1", windowStart.Add(30*time.Minute)); err != nil {
				t.Fatal(err)
			}
		}},

	// Checklist: a hostname in scope that resolves to an out-of-scope IP is
	// not contacted. The loopback answer is the one a listener is waiting on.
	{name: "a name in scope that resolves to loopback", scope: []string{"app.example.com"}, host: "app.example.com", atDial: true,
		opts: []envOption{withDNS(map[string]string{"app.example.com": "127.0.0.1"})}, reason: authz.ErrAddressNotPermitted},
	{name: "a name in scope that resolves to a private address", scope: []string{"app.example.com"}, host: "app.example.com", atDial: true,
		opts: []envOption{withDNS(map[string]string{"app.example.com": "10.0.0.5"})}, reason: authz.ErrAddressNotPermitted},
	{name: "a name in scope that resolves to the metadata address", scope: []string{"app.example.com"}, host: "app.example.com", atDial: true,
		opts: []envOption{withDNS(map[string]string{"app.example.com": "169.254.169.254"})}, reason: authz.ErrAddressNotPermitted},
	{name: "a name in scope that resolves to a gateway form of one", scope: []string{"app.example.com"}, host: "app.example.com", atDial: true,
		opts: []envOption{withDNS(map[string]string{"app.example.com": "64:ff9b::a9fe:a9fe"})}, reason: authz.ErrAddressNotPermitted},
	{name: "a name in scope whose answer mixes a public and a loopback address", scope: []string{"app.example.com"}, host: "app.example.com", atDial: true,
		opts: []envOption{withDNS(map[string]string{"app.example.com": "192.0.2.10 127.0.0.1"})}, reason: authz.ErrAddressNotPermitted},

	// Checklist: an active-safe warrant never runs an intrusive check, and an
	// intrusive check needs both the tier and a per-run approval.
	{name: "an intrusive check under an active-safe warrant", scope: []string{"127.0.0.1"}, host: "127.0.0.1",
		check:  func(c *Check) { c.Tier = authz.TierIntrusive },
		reason: authz.ErrTierTooHigh},
	{name: "an intrusive check under an active-safe warrant, even with an approval", scope: []string{"127.0.0.1"}, host: "127.0.0.1",
		check: func(c *Check) {
			c.Tier = authz.TierIntrusive
			c.Approval = approvalFor("run-1", windowStart.Add(time.Minute))
		},
		reason: authz.ErrTierTooHigh},
	{name: "an intrusive check with no approval", scope: []string{"127.0.0.1"}, host: "127.0.0.1", warrant: authz.TierIntrusive,
		check:  func(c *Check) { c.Tier = authz.TierIntrusive },
		reason: authz.ErrNeedsApproval},
	{name: "an intrusive check with an approval for another run", scope: []string{"127.0.0.1"}, host: "127.0.0.1", warrant: authz.TierIntrusive,
		check: func(c *Check) {
			c.Tier = authz.TierIntrusive
			c.Approval = approvalFor("run-2", windowStart.Add(time.Minute))
		},
		reason: authz.ErrBadApproval},
	{name: "an intrusive check with an approval from before the window", scope: []string{"127.0.0.1"}, host: "127.0.0.1", warrant: authz.TierIntrusive,
		check: func(c *Check) {
			c.Tier = authz.TierIntrusive
			c.Approval = approvalFor("run-1", windowStart.Add(-time.Minute))
		},
		reason: authz.ErrApprovalWindow},
	{name: "an intrusive check with an approval that names nobody", scope: []string{"127.0.0.1"}, host: "127.0.0.1", warrant: authz.TierIntrusive,
		check: func(c *Check) {
			c.Tier = authz.TierIntrusive
			a := approvalFor("run-1", windowStart.Add(time.Minute))
			a.ApprovedBy = ""
			c.Approval = a
		},
		reason: authz.ErrBadApproval},
}

// TestEveryRefusalHoldsOnEveryDoor is the first four lines of the checklist:
// whatever the reason, nothing is contacted, and the refusal is in the audit
// log with the warrant it was judged against.
func TestEveryRefusalHoldsOnEveryDoor(t *testing.T) {
	for _, rc := range refusalCases {
		t.Run(rc.name, func(t *testing.T) {
			eachDoor(t, func(t *testing.T, d door) {
				warrant := rc.warrant
				if warrant == 0 {
					warrant = authz.TierActiveSafe
				}
				e := newEnv(t, rc.scope, warrant, rc.opts...)
				if rc.setup != nil {
					rc.setup(t, e)
				}
				srv := e.listenRaw(silent)
				c := defaultCheck()
				if rc.check != nil {
					rc.check(&c)
				}

				err := d.reach(e, t.Context(), c, rc.host, srv.port)
				wantRefused(t, err, rc.reason)
				if n := srv.accepted.Load(); n != 0 {
					t.Fatalf("%d connection(s) reached the target of a refused request", n)
				}

				recs := e.records()
				refused := recs[len(recs)-1]
				if rc.atDial {
					// The request was decided first, then the answer was refused:
					// a decision that allowed it, and a separate refusal.
					if len(recs) != 2 || recs[0].Entry.Outcome != authz.OutcomeAllowed || refused.Entry.Action != authz.ActionDNSRecheck {
						t.Fatalf("want an allowed decision then a dns-recheck refusal, got %+v", recs)
					}
					if recs[0].Entry.Target != rc.host || recs[0].Entry.WarrantID != c.WarrantID {
						t.Fatalf("the decision record is for the wrong request: %+v", recs[0].Entry)
					}
				} else {
					if len(recs) != 1 {
						t.Fatalf("want exactly one record, got %+v", recs)
					}
					// Refused on the name alone: the name is never looked up.
					if calls := e.resolver.Calls(); len(calls) != 0 {
						t.Fatalf("the name was looked up (%v) before the request was decided", calls)
					}
				}
				if refused.Entry.Outcome != authz.OutcomeRefused {
					t.Fatalf("the refusal is recorded as %q", refused.Entry.Outcome)
				}
				if refused.Entry.WarrantID != c.WarrantID || refused.Entry.RunID != c.RunID ||
					refused.Entry.Target != rc.host || refused.Entry.Tier != c.Tier.String() {
					t.Fatalf("the refusal record does not say what was refused: %+v", refused.Entry)
				}
				if !strings.Contains(refused.Entry.Reason, rc.reason.Error()) {
					t.Fatalf("the record's reason %q does not say %q", refused.Entry.Reason, rc.reason)
				}
			})
		})
	}
}

// A request that could not be written down is not made: without a record there
// is no action.
func TestNothingIsSentWhenTheAuditLogCannotBeWritten(t *testing.T) {
	eachDoor(t, func(t *testing.T, d door) {
		sink := &failingSink{after: 0}
		e := newEnv(t, loopbackScope, authz.TierActiveSafe, withSink(sink))
		srv := e.listenRaw(silent)

		err := d.reach(e, t.Context(), defaultCheck(), "127.0.0.1", srv.port)
		wantRefused(t, err)
		if srv.accepted.Load() != 0 {
			t.Fatal("a request whose record could not be written was sent")
		}
		if n := len(sink.inner.Records()); n != 0 {
			t.Fatalf("%d record(s) written by a sink that was failing", n)
		}
	})
}

// A passive check sends nothing to a target, so the layer builds it neither a
// client nor a prober, and nothing is recorded: it never tried.
func TestAPassiveCheckGetsNoWayOntoTheNetwork(t *testing.T) {
	e := newEnv(t, loopbackScope, authz.TierIntrusive)
	srv := e.listenRaw(silent)
	for _, tier := range []authz.Tier{authz.TierPassive, 0, authz.Tier(99)} {
		eachDoor(t, func(t *testing.T, d door) {
			c := defaultCheck()
			c.Tier = tier
			if err := d.reach(e, t.Context(), c, "127.0.0.1", srv.port); err == nil || errors.Is(err, ErrRefused) {
				t.Fatalf("tier %v: err = %v, want the check to be turned away before any request", tier, err)
			}
		})
	}
	if srv.accepted.Load() != 0 || len(e.records()) != 0 {
		t.Fatal("a check that was never given a client contacted a target or was recorded")
	}
}

// What a permitted request looks like, for the same environments the refusals
// run in: one allowed record, one contact, so the refusals above are not
// refusals of everything.
func TestEveryDoorWorksWhenTheWarrantCoversIt(t *testing.T) {
	servers := map[string]func(e *env) (port int, contacts func() int64){
		"http get": func(e *env) (int, func() int64) {
			s := e.serve(func(http.ResponseWriter, *http.Request) {})
			port, err := strconv.Atoi(s.port)
			if err != nil {
				t.Fatal(err)
			}
			return port, func() int64 { return int64(s.Hits()) }
		},
		"banner": func(e *env) (int, func() int64) {
			s := e.listenRaw(speaks("SSH-2.0-example\r\n"))
			return s.port, s.accepted.Load
		},
		"handshake": func(e *env) (int, func() int64) {
			s := e.listenTLS(true, nil)
			return s.port, s.accepted.Load
		},
	}
	servers["http head"] = servers["http get"]
	// An offer for TLS 1.2 is accepted by the same server a default handshake is.
	servers["offer"] = servers["handshake"]
	// Nothing is connected to by a lookup, so the listener beside it must stay
	// unreached.
	servers["resolve"] = func(e *env) (int, func() int64) {
		s := e.listenRaw(silent)
		return s.port, s.accepted.Load
	}

	cases := []struct {
		name    string
		warrant authz.Tier
		check   func(c *Check)
		tier    string
	}{
		{"active-safe", authz.TierActiveSafe, nil, "active-safe"},
		{"intrusive with this run's approval", authz.TierIntrusive, func(c *Check) {
			c.Tier = authz.TierIntrusive
			c.Approval = approvalFor("run-1", windowStart.Add(time.Minute))
		}, "intrusive"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eachDoor(t, func(t *testing.T, d door) {
				// The name is in scope, and so is the address it resolves to, so
				// the answer is looked up and passes the re-check.
				e := newEnv(t, []string{"app.example.com", "127.0.0.1"}, tc.warrant,
					withDNS(map[string]string{"app.example.com": "127.0.0.1"}))
				port, contacts := servers[d.name](e)
				c := defaultCheck()
				if tc.check != nil {
					tc.check(&c)
				}
				if err := d.reach(e, t.Context(), c, "app.example.com", port); err != nil {
					// A handshake to a name the shared certificate covers must
					// succeed too; anything else here means the controls are broken.
					t.Fatalf("a permitted request failed: %v", err)
				}
				want := int64(1)
				if d.noContact {
					want = 0
				}
				if got := contacts(); got != want {
					t.Fatalf("%d contacts, want %d", got, want)
				}
				recs := e.records()
				if len(recs) != 1 || recs[0].Entry.Outcome != authz.OutcomeAllowed || recs[0].Entry.WarrantID != "w-1" ||
					recs[0].Entry.RunID != "run-1" || recs[0].Entry.Target != "app.example.com" || recs[0].Entry.Tier != tc.tier {
					t.Fatalf("records: %+v", recs)
				}
				if calls := e.resolver.Calls(); len(calls) != 1 {
					t.Fatalf("the name was looked up %d times, want once", len(calls))
				}
			})
		})
	}
}

// A warrant can end between the decision and the connection: the name is
// looked up in between, and a lookup can be slow. The answer is judged against
// the warrant as it is then, so a window that has closed or a revocation that
// has landed stops the connection even though the request was decided while the
// warrant was active.
func TestAWarrantThatEndsWhileTheNameIsLookedUpStopsTheRequest(t *testing.T) {
	endings := map[string]func(t *testing.T, e *env, now *time.Time){
		"the window closes": func(_ *testing.T, _ *env, now *time.Time) { *now = windowEnd },
		"it is revoked": func(t *testing.T, e *env, _ *time.Time) {
			if err := e.store.Revoke("w-1", testNow.Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
			// The clock moves past the revocation too, as it would in life.
		},
	}
	for name, end := range endings {
		t.Run(name, func(t *testing.T) {
			eachDoor(t, func(t *testing.T, d door) {
				e := newEnv(t, []string{"app.example.com", "127.0.0.1"}, authz.TierActiveSafe)
				now := testNow
				e.layer.now = func() time.Time { return now }
				e.resolver.fn = func(string, int) ([]netip.Addr, error) {
					end(t, e, &now)
					now = now.Add(2 * time.Minute)
					return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
				}
				srv := e.listenRaw(silent)

				err := d.reach(e, t.Context(), defaultCheck(), "app.example.com", srv.port)
				wantRefused(t, err, authz.ErrNotActive)
				if srv.accepted.Load() != 0 {
					t.Fatal("a warrant that had ended was used to open a connection")
				}
				recs := e.records()
				if len(recs) != 2 || recs[0].Entry.Outcome != authz.OutcomeAllowed ||
					recs[1].Entry.Action != authz.ActionDNSRecheck || recs[1].Entry.Outcome != authz.OutcomeRefused ||
					recs[1].Entry.WarrantID != "w-1" {
					t.Fatalf("records: %+v", recs)
				}
			})
		})
	}
}
