package enum

import (
	"strings"
	"testing"
	"unicode"

	"github.com/comasz/tessera/internal/discovery"
)

// FuzzSpellingAndText throws arbitrary strings at the two functions that keep
// stray bytes out of a result: the one that settles how a name is written, and
// the one that cleans text before it is shown.
func FuzzSpellingAndText(f *testing.F) {
	for _, s := range []string{
		"", "www.example.com", "WWW.Example.COM.", "example.com..", "192.0.2.7", "::ffff:192.0.2.7", "2001:DB8::1",
		"fe80::1%eth0", "a b", "a/b", ".", "..", "x\x00y", "\u202e", "bad\xffbytes", strings.Repeat("a", 300),
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if got, ok := canonical(s); ok {
			if !plainName(got) || len(got) > 253 || strings.HasSuffix(got, ".") || strings.HasPrefix(got, ".") {
				t.Fatalf("canonical(%q) = %q is not a plain name", s, got)
			}
			if again, ok := canonical(got); !ok || again != got {
				t.Fatalf("canonical is not stable: %q -> %q -> %q", s, got, again)
			}
			if got != strings.ToLower(got) {
				t.Fatalf("canonical(%q) = %q has capitals", s, got)
			}
		}
		p := plain(s)
		for _, r := range p {
			if !unicode.IsPrint(r) {
				t.Fatalf("plain(%q) = %q holds %U", s, p, r)
			}
		}
		if n := len([]rune(p)); n > maxWhy+1 {
			t.Fatalf("plain(%q) is %d characters", s, n)
		}
		if plain(p) != p {
			t.Fatalf("plain is not stable: %q -> %q -> %q", s, p, plain(p))
		}
	})
}

// FuzzAPlanOnlyHoldsWhatTheScopeContains puts an arbitrary candidate name in
// front of a fixed scope. Whatever comes out is a name the scope contains, in
// its one spelling, and a run over it asks the prober about nothing else.
func FuzzAPlanOnlyHoldsWhatTheScopeContains(f *testing.F) {
	scope := mustScope(f, "example.com", "*.apps.example.com", "192.0.2.7", "2001:db8::7")
	for _, s := range []string{
		"", "example.com", "www.example.com", "a.apps.example.com", "x.a.apps.example.com", "A.APPS.EXAMPLE.COM.",
		"a.apps.example.com..", "192.0.2.7", "[2001:db8::7]", "a.apps.example.com\n", "a.apps.example.com\x00.evil.net",
		"a.apps.example.com@evil.net", "a.apps.example.com:80", "a.apps.example.com/x", "evilexample.com",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, name string) {
		plan := NewPlan(scope, []discovery.Candidate{candidate(name, discovery.SourceCT)})
		for _, tg := range plan.Targets {
			if !scope.Contains(tg.Name) {
				t.Fatalf("%q put %q in the plan, and the scope does not contain it", name, tg.Name)
			}
			if got, ok := canonical(tg.Name); !ok || got != tg.Name {
				t.Fatalf("%q put %q in the plan, which is not written the one way", name, tg.Name)
			}
		}
		p := &fakeProber{banner: accepts(443)}
		if _, err := CheckLiveness(t.Context(), p, plan, config()); err != nil {
			t.Fatal(err)
		}
		for _, c := range p.all() {
			if !scope.Contains(c.host) {
				t.Fatalf("%q led to a %s call about %q, which the scope does not contain", name, c.kind, c.host)
			}
		}
	})
}
