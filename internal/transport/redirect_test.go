package transport

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
)

// Every redirect hop is a new request: it is decided against the warrant on its
// own, and recorded on its own. A server inside the scope must not be able to
// send the scanner anywhere the warrant does not reach.

func TestRedirectWithinScopeIsFollowedAndEveryHopIsRecorded(t *testing.T) {
	e := newEnv(t, []string{"127.0.0.1"}, authz.TierActiveSafe)
	var referer, cookie string
	last := e.serve(func(w http.ResponseWriter, r *http.Request) {
		referer, cookie = r.Header.Get("Referer"), r.Header.Get("Cookie")
		_, _ = w.Write([]byte("arrived"))
	})
	mid := e.serve(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, last.ip("/final?step=2"), http.StatusMovedPermanently)
	})
	first := e.serve(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, mid.ip("/middle"), http.StatusFound)
	})

	resp, err := e.client(authz.TierActiveSafe).Get(t.Context(), first.ip("/start"))
	if err != nil {
		t.Fatal(err)
	}
	if string(resp.Body) != "arrived" || resp.URL.Path != "/final" || resp.URL.Port() != last.port {
		t.Fatalf("did not end up at the last hop: %s %q", resp.URL, resp.Body)
	}
	// Nothing about the earlier URLs is passed on to the next host.
	if referer != "" || cookie != "" {
		t.Fatalf("a redirect carried headers along: Referer=%q Cookie=%q", referer, cookie)
	}
	recs := e.records()
	if len(recs) != 3 {
		t.Fatalf("three requests must leave three records, got %d", len(recs))
	}
	for i, r := range recs {
		if r.Entry.Outcome != authz.OutcomeAllowed || r.Entry.Action != "http-get" {
			t.Errorf("record %d: %+v", i, r.Entry)
		}
	}
	// The record of a hop says where it was redirected from, query left out.
	want := "GET http://127.0.0.1:" + last.port + "/final?<query omitted> (redirect 301 from http://127.0.0.1:" + mid.port + "/middle)"
	if recs[2].Entry.Detail != want {
		t.Fatalf("detail:\n got %q\nwant %q", recs[2].Entry.Detail, want)
	}
}

func TestRedirectOutOfScopeIsRefusedBeforeAnythingIsSentOrLookedUp(t *testing.T) {
	targets := map[string]string{
		"another host":        "http://blocked.example.net:{port}/secret",
		"a host of the scope": "http://app.example.com:{port}/ok", // control: in scope
		"loopback by name":    "http://localhost:{port}/",
		"the metadata IP":     "http://169.254.169.254:{port}/latest/meta-data/",
		"a private IP":        "http://10.0.0.5:{port}/",
		"an IPv6 literal":     "http://[::1]:{port}/",
		"a decimal address":   "http://2130706433:{port}/",
		"a short address":     "http://127.1:{port}/",
	}
	for name, pattern := range targets {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, []string{"127.0.0.1", "app.example.com"}, authz.TierActiveSafe,
				withDNS(map[string]string{"app.example.com": "127.0.0.1"}))
			bystander := e.serve(func(http.ResponseWriter, *http.Request) {})
			first := e.serve(func(w http.ResponseWriter, r *http.Request) {
				loc := strings.ReplaceAll(pattern, "{port}", bystander.port)
				http.Redirect(w, r, loc, http.StatusFound)
			})

			resp, err := e.client(authz.TierActiveSafe).Get(t.Context(), first.ip("/"))

			if name == "a host of the scope" {
				if err != nil || resp.StatusCode != 200 {
					t.Fatalf("a hop inside the scope was refused: %v", err)
				}
				return
			}
			wantRefused(t, err, authz.ErrOutOfScope)
			if first.Hits() != 1 || bystander.Hits() != 0 {
				t.Fatalf("hits: first=%d bystander=%d", first.Hits(), bystander.Hits())
			}
			if calls := e.resolver.Calls(); len(calls) != 0 {
				t.Fatalf("a refused hop was looked up: %v", calls)
			}
			// One record for the request that was made, one for the hop that was
			// refused.
			recs := e.records()
			if len(recs) != 2 || recs[0].Entry.Outcome != authz.OutcomeAllowed || recs[1].Entry.Outcome != authz.OutcomeRefused {
				t.Fatalf("records: %+v", recs)
			}
		})
	}
}

func TestRedirectToAnUnusableURLIsRefused(t *testing.T) {
	for name, loc := range map[string]string{
		"a file URL":              "file:///etc/passwd",
		"an ftp URL":              "ftp://app.example.com/pub",
		"a javascript URL":        "javascript:alert(1)",
		"a scheme-relative URL":   "//blocked.example.net/",
		"a URL with no host":      "http:///nothing",
		"a port out of range":     "http://127.0.0.1:99999/",
		"a port of zero":          "http://127.0.0.1:0/",
		"a host with a backslash": `http://127.0.0.1\@blocked.example.net/`,
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, []string{"127.0.0.1", "app.example.com"}, authz.TierActiveSafe)
			bystander := e.serve(func(http.ResponseWriter, *http.Request) {})
			first := e.serve(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", strings.ReplaceAll(loc, "{port}", bystander.port))
				w.WriteHeader(http.StatusFound)
			})
			_, err := e.client(authz.TierActiveSafe).Get(t.Context(), first.ip("/"))
			if err == nil {
				t.Fatal("the redirect was followed")
			}
			if bystander.Hits() != 0 {
				t.Fatal("the redirect reached a server")
			}
			if first.Hits() != 1 {
				t.Fatalf("first hits = %d", first.Hits())
			}
		})
	}
}

func TestRedirectLimit(t *testing.T) {
	loop := func(e *env) *target {
		return e.serve(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/again", http.StatusFound)
		})
	}

	t.Run("a loop stops at the limit", func(t *testing.T) {
		e := newEnv(t, []string{"127.0.0.1"}, authz.TierActiveSafe,
			withSettings(func(s *settings.Settings) { s.HTTP.MaxRedirects = 3 }))
		srv := loop(e)
		_, err := e.client(authz.TierActiveSafe).Get(t.Context(), srv.ip("/"))
		if !errors.Is(err, ErrTooManyRedirects) {
			t.Fatalf("got %v", err)
		}
		// The original request and three redirects, no more.
		if srv.Hits() != 4 || len(e.records()) != 4 {
			t.Fatalf("hits=%d records=%d, want 4 of each", srv.Hits(), len(e.records()))
		}
	})

	t.Run("zero returns the redirect itself", func(t *testing.T) {
		e := newEnv(t, []string{"127.0.0.1"}, authz.TierActiveSafe,
			withSettings(func(s *settings.Settings) { s.HTTP.MaxRedirects = 0 }))
		srv := loop(e)
		resp, err := e.client(authz.TierActiveSafe).Get(t.Context(), srv.ip("/"))
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") == "" {
			t.Fatalf("the redirect was not handed back: %+v", resp)
		}
		if srv.Hits() != 1 || len(e.records()) != 1 {
			t.Fatalf("hits=%d records=%d, want 1 of each", srv.Hits(), len(e.records()))
		}
	})
}

func TestARedirectToATargetOnAnotherWarrantsHostIsStillRefused(t *testing.T) {
	// The second host is real and reachable, but the warrant does not name it:
	// being reachable from the first host is not authority to contact it.
	e := newEnv(t, []string{"127.0.0.1"}, authz.TierActiveSafe,
		withDNS(map[string]string{"other.example.net": "127.0.0.1"}))
	other := e.serve(func(http.ResponseWriter, *http.Request) {})
	first := e.serve(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.at("other.example.net", "/"), http.StatusFound)
	})
	_, err := e.client(authz.TierActiveSafe).Get(t.Context(), first.ip("/"))
	wantRefused(t, err, authz.ErrOutOfScope)
	if other.Hits() != 0 || len(e.resolver.Calls()) != 0 {
		t.Fatalf("hits=%d lookups=%v", other.Hits(), e.resolver.Calls())
	}
}

func TestRedirectToAURLWithCredentialsIsRefused(t *testing.T) {
	// Tessera never sends credentials, so a redirect that carries some is not
	// followed, even to a host that is in scope.
	for name, user := range map[string]*url.Userinfo{
		"a username and password": url.UserPassword("operator", "x"),
		"a username only":         url.User("operator"),
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, []string{"127.0.0.1"}, authz.TierActiveSafe)
			bystander := e.serve(func(http.ResponseWriter, *http.Request) {})
			first := e.serve(func(w http.ResponseWriter, r *http.Request) {
				next := url.URL{Scheme: "http", User: user, Host: "127.0.0.1:" + bystander.port, Path: "/"}
				http.Redirect(w, r, next.String(), http.StatusFound)
			})
			_, err := e.client(authz.TierActiveSafe).Get(t.Context(), first.ip("/"))
			if !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("got %v", err)
			}
			if bystander.Hits() != 0 {
				t.Fatal("the redirect carrying credentials was followed")
			}
		})
	}
}

func TestAHostileHostnameCannotBloatTheAuditLog(t *testing.T) {
	// A server can put anything in a redirect. The refusal of a hop with an
	// enormous host name must still be recorded, in a record small enough to be
	// read back, or the log could be made unverifiable on purpose.
	e := newEnv(t, []string{"127.0.0.1"}, authz.TierActiveSafe)
	huge := strings.Repeat("a.", 2500) + "example.net"
	first := e.serve(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+huge+"/"+strings.Repeat("p", 4000), http.StatusFound)
	})

	_, err := e.client(authz.TierActiveSafe).Get(t.Context(), first.ip("/"))
	wantRefused(t, err, authz.ErrOutOfScope)

	recs := e.records() // also checks that the chain still verifies
	if len(recs) != 2 {
		t.Fatalf("records: %d", len(recs))
	}
	refused := recs[1].Entry
	for name, v := range map[string]string{"target": refused.Target, "reason": refused.Reason, "detail": refused.Detail} {
		if len(v) == 0 || len(v) > 512 {
			t.Errorf("%s is %d bytes; it should be recorded, and bounded", name, len(v))
		}
	}
}
