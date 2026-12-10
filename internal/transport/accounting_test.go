package transport

// The last line of the checklist that belongs to the transport: every outbound
// request writes exactly one audit record with its warrant id. The test below
// runs a mixed session through every door and counts, after each step, how many
// records were written and how many times a server was contacted. A request
// that is attempted is recorded once, allowed or refused; a request that is not
// attempted is not recorded; and nothing reaches a server without an allowed
// record behind it.

import (
	"context"
	"net/http"
	"testing"

	"github.com/comasz/tessera/internal/authz"
)

type step struct {
	name string
	// run makes the attempt.
	run func(e *env, s *session)
	// records is how many records the step must add, contacts how many times
	// a server must be reached.
	records, contacts int
	// outcomes are the outcomes of the new records, in order.
	outcomes []string
	// warrant is the warrant id every new record must carry. Default "w-1".
	warrant string
}

// session is the set of servers a run of steps talks to.
type session struct {
	t   *testing.T
	web *target
	ban *rawServer
	tls *tlsServer
}

func (s *session) contacts() int {
	return s.web.Hits() + int(s.ban.accepted.Load()) + int(s.tls.accepted.Load())
}

func get(host, path string) func(e *env, s *session) {
	return func(e *env, s *session) {
		_, _ = e.client(authz.TierActiveSafe).Get(s.t.Context(), s.web.at(host, path))
	}
}

func TestEveryAttemptIsRecordedOnceAndNothingElseIs(t *testing.T) {
	e := newEnv(t, []string{"app.example.com", "127.0.0.1", "rebind.example.com"}, authz.TierActiveSafe,
		withDNS(map[string]string{
			"app.example.com":    "127.0.0.1",
			"other.example.net":  "127.0.0.1",
			"rebind.example.com": "169.254.169.254",
		}))
	s := &session{t: t}
	s.web = e.serve(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/to-next":
			http.Redirect(w, r, "/next", http.StatusFound)
		case "/to-elsewhere":
			http.Redirect(w, r, "http://other.example.net:"+s.web.port+"/", http.StatusFound)
		}
	})
	s.ban = e.listenRaw(speaks("SSH-2.0-example\r\n"))
	s.tls = e.listenTLS(true, nil)
	ctx := t.Context()

	prober := func() *Prober { return e.prober(authz.TierActiveSafe) }
	steps := []step{
		{name: "a GET by name", run: get("app.example.com", "/"), records: 1, contacts: 1, outcomes: []string{"allowed"}},
		{name: "a GET by address", run: get("127.0.0.1", "/"), records: 1, contacts: 1, outcomes: []string{"allowed"}},
		{name: "a HEAD", run: func(e *env, s *session) {
			_, _ = e.client(authz.TierActiveSafe).Head(ctx, s.web.at("app.example.com", "/"))
		}, records: 1, contacts: 1, outcomes: []string{"allowed"}},
		{name: "a banner read by name", run: func(e *env, s *session) {
			_, _ = prober().Banner(ctx, "app.example.com", s.ban.port)
		}, records: 1, contacts: 1, outcomes: []string{"allowed"}},
		{name: "a handshake by name", run: func(e *env, s *session) {
			_, _ = prober().Handshake(ctx, "app.example.com", s.tls.port, HandshakeOptions{})
		}, records: 1, contacts: 1, outcomes: []string{"allowed"}},

		// Each hop of a redirect is a request of its own.
		{name: "a redirect inside the scope", run: get("127.0.0.1", "/to-next"),
			records: 2, contacts: 2, outcomes: []string{"allowed", "allowed"}},
		{name: "a redirect out of the scope", run: get("127.0.0.1", "/to-elsewhere"),
			records: 2, contacts: 1, outcomes: []string{"allowed", "refused"}},

		// Refused attempts are recorded once and contact nothing.
		{name: "a GET outside the scope", run: get("other.example.net", "/"),
			records: 1, outcomes: []string{"refused"}},
		{name: "a banner read outside the scope", run: func(e *env, s *session) {
			_, _ = prober().Banner(ctx, "other.example.net", s.ban.port)
		}, records: 1, outcomes: []string{"refused"}},
		{name: "a handshake outside the scope", run: func(e *env, s *session) {
			_, _ = prober().Handshake(ctx, "other.example.net", s.tls.port, HandshakeOptions{})
		}, records: 1, outcomes: []string{"refused"}},
		{name: "a check above the warrant's tier", run: func(e *env, s *session) {
			_, _ = e.client(authz.TierIntrusive).Get(ctx, s.web.at("127.0.0.1", "/"))
		}, records: 1, outcomes: []string{"refused"}},
		{name: "a check under a warrant that does not exist", run: func(e *env, s *session) {
			c, err := e.layer.Client(Check{WarrantID: "w-404", RunID: "run-1", Tier: authz.TierActiveSafe})
			if err != nil {
				s.t.Fatal(err)
			}
			_, _ = c.Get(ctx, s.web.at("127.0.0.1", "/"))
		}, records: 1, outcomes: []string{"refused"}, warrant: "w-404"},

		// A name in scope whose answer is refused is a decision that allowed
		// the request, then a refusal of the answer. Nothing is contacted.
		{name: "a name in scope that resolves to the metadata address", run: get("rebind.example.com", "/"),
			records: 2, outcomes: []string{"allowed", "refused"}},

		// What was never attempted is not recorded.
		{name: "a POST", run: func(e *env, s *session) {
			_, _ = e.client(authz.TierActiveSafe).Do(ctx, Request{Method: "POST", URL: s.web.at("127.0.0.1", "/")})
		}},
		{name: "a banner read on a port the settings do not list", run: func(e *env, s *session) {
			_, _ = prober().Banner(ctx, "127.0.0.1", 1)
		}},
		{name: "a host written in a form systems disagree about", run: func(e *env, s *session) {
			_, _ = prober().Banner(ctx, "127.1", s.ban.port)
		}},
		{name: "a request whose context has ended", run: func(e *env, s *session) {
			done, cancel := context.WithCancel(ctx)
			cancel()
			_, _ = e.client(authz.TierActiveSafe).Get(done, s.web.at("127.0.0.1", "/"))
		}},
		{name: "a probe whose context has ended", run: func(e *env, s *session) {
			done, cancel := context.WithCancel(ctx)
			cancel()
			_, _ = prober().Handshake(done, "127.0.0.1", s.tls.port, HandshakeOptions{})
		}},
	}

	allowed, rechecks := 0, 0
	for _, st := range steps {
		before, contactsBefore := len(e.sink.Records()), s.contacts()
		st.run(e, s)
		recs := e.records()
		added := recs[before:]

		if len(added) != st.records {
			t.Fatalf("%s: %d record(s) added, want %d: %+v", st.name, len(added), st.records, added)
		}
		if got := s.contacts() - contactsBefore; got != st.contacts {
			t.Fatalf("%s: %d contact(s) with a server, want %d", st.name, got, st.contacts)
		}
		warrant := st.warrant
		if warrant == "" {
			warrant = "w-1"
		}
		for i, r := range added {
			if r.Entry.Outcome != st.outcomes[i] {
				t.Fatalf("%s: record %d is %q, want %q", st.name, i, r.Entry.Outcome, st.outcomes[i])
			}
			if r.Entry.WarrantID != warrant || r.Entry.RunID != "run-1" || r.Entry.Action == "" || r.Entry.Target == "" || r.Entry.Tier == "" {
				t.Fatalf("%s: record %d is missing what it was done under: %+v", st.name, i, r.Entry)
			}
			if r.Entry.Outcome == authz.OutcomeAllowed {
				allowed++
			}
			if r.Entry.Action == authz.ActionDNSRecheck {
				rechecks++
			}
		}
	}

	// Over the whole session: the chain is whole and numbered without gaps, and
	// every contact with a server is one allowed decision. An allowed decision
	// with no contact is only ever one whose answer was refused afterwards.
	recs := e.records()
	for i, r := range recs {
		if r.Seq != uint64(i+1) {
			t.Fatalf("record %d has sequence number %d", i, r.Seq)
		}
	}
	if rechecks != 1 {
		t.Fatalf("%d answer refusals, want the one the session made", rechecks)
	}
	if got := s.contacts(); got != allowed-rechecks {
		t.Fatalf("%d contacts for %d allowed decisions and %d refused answers", got, allowed, rechecks)
	}
	// A server that was reached did so once per request: no connection was
	// reused and none was opened behind the record's back.
	s.ban.settle(t)
	s.tls.settle(t)
	// The one refused answer was an HTTP request, decided and then not sent.
	if decided := contactsOf(recs, actionGet, actionHead); s.web.Hits() != decided-rechecks {
		t.Fatalf("%d HTTP requests reached the server for %d HTTP decisions", s.web.Hits(), decided)
	}
}

// contactsOf counts the allowed records for the given actions.
func contactsOf(recs []authz.Record, actions ...string) int {
	n := 0
	for _, r := range recs {
		if r.Entry.Outcome != authz.OutcomeAllowed {
			continue
		}
		for _, a := range actions {
			if r.Entry.Action == a {
				n++
			}
		}
	}
	return n
}
