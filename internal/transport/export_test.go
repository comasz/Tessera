package transport

import (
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
}

// NewSourceFixture lists one certificate transparency source, whose host
// resolves to a documentation address, under a warrant at the passive tier for
// scope.
func NewSourceFixture(t testing.TB, scope []string, o FixtureOptions) *SourceFixture {
	t.Helper()
	var opts []envOption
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

// Sources returns the layer's sources for one subject under warrant w-1.
func (f *SourceFixture) Sources(subject string) *Sources { return f.se.sourcesFor(subject) }

// Requests is how many requests the stand-in server has received.
func (f *SourceFixture) Requests() int { return len(f.seen.all()) }

// Dials lists the addresses the layer tried to connect to.
func (f *SourceFixture) Dials() []string { return f.se.dials() }

// Lookups lists the names the layer asked the resolver about.
func (f *SourceFixture) Lookups() []string { return f.se.resolver.Calls() }

// Records returns the audit records written so far, after checking the chain.
func (f *SourceFixture) Records() []authz.Record { return f.se.records() }
