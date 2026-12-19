package transport

import (
	"net/http"
	"testing"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
)

// SourceFixture lets a test in another package (which cannot be compiled into
// this one without an import cycle) drive a real layer, engine and audit log
// against a local stand-in for a source. It only exists in test builds.
type SourceFixture struct {
	se   *sourceEnv
	seen seenLog
}

// FixtureOptions changes what NewSourceFixture builds. The zero value keeps the
// defaults.
type FixtureOptions struct {
	// MaxBody sets http.max_body_bytes when it is above zero.
	MaxBody int64
	// SourceAddr is the address the source's host resolves to, in place of a
	// documentation address.
	SourceAddr string
	// Sources names the kinds of source to list, all on the one host. The
	// default is the certificate transparency source alone.
	Sources []string
}

// NewSourceFixture lists a source (by default the certificate transparency one)
// whose host resolves to a documentation address, under a warrant at the
// passive tier for scope.
func NewSourceFixture(t testing.TB, scope []string, o FixtureOptions) *SourceFixture {
	t.Helper()
	var opts []envOption
	if len(o.Sources) > 0 {
		listed := map[string]string{}
		for _, name := range o.Sources {
			listed[name] = srcHost
		}
		opts = append(opts, withSettings(func(s *settings.Settings) { s.Discovery.Sources = listed }))
	}
	if o.MaxBody > 0 {
		opts = append(opts, withSettings(func(s *settings.Settings) { s.HTTP.MaxBodyBytes = o.MaxBody }))
	}
	if o.SourceAddr != "" {
		opts = append(opts, withDNS(map[string]string{srcHost: o.SourceAddr}))
	}
	return &SourceFixture{se: newSourceEnv(t, authz.TierPassive, scope, opts...)}
}

// Serve makes the source answer every request with the status and body.
func (f *SourceFixture) Serve(status int, body string) {
	f.se.route(f.se.serveTLS(f.seen.handler(status, body)))
}

// ServeByPath makes the source answer 200 with the body for the path of the
// request, and 404 for any other path.
func (f *SourceFixture) ServeByPath(bodies map[string]string) {
	f.se.route(f.se.serveTLS(func(w http.ResponseWriter, r *http.Request) {
		f.seen.note(r)
		body, ok := bodies[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
}

// Asked lists what the stand-in server was sent, as "METHOD path?query" in the
// order it arrived.
func (f *SourceFixture) Asked() []string {
	var out []string
	for _, r := range f.seen.all() {
		out = append(out, r.method+" "+r.path+"?"+r.query)
	}
	return out
}

// Sources returns the layer's sources for one subject under warrant w-1.
func (f *SourceFixture) Sources(subject string) *Sources { return f.se.sourcesFor(subject) }

// SourcesFor is Sources without the test failing: it returns the error the layer
// gave, so a test can show that a subject was turned away before anything was
// built.
func (f *SourceFixture) SourcesFor(subject string) (*Sources, error) {
	return f.se.layer.Sources(PassiveCheck{WarrantID: "w-1", RunID: "run-1", Subject: subject})
}

// Requests is how many requests the stand-in server has received.
func (f *SourceFixture) Requests() int { return len(f.seen.all()) }

// Dials lists the addresses the layer tried to connect to.
func (f *SourceFixture) Dials() []string { return f.se.dials() }

// Lookups lists the names the layer asked the resolver about.
func (f *SourceFixture) Lookups() []string { return f.se.resolver.Calls() }

// Records returns the audit records written so far, after checking the chain.
func (f *SourceFixture) Records() []authz.Record { return f.se.records() }
