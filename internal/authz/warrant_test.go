package authz

import (
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 1, 10, 9, 0, 0, 0, time.UTC)

func validWarrant() Warrant {
	return Warrant{
		ID:        "w-001",
		Scope:     []string{"*.example.com", "192.0.2.0/24"},
		Authority: Authority{Holder: "Example Org", Basis: "asset ownership"},
		Tier:      TierActiveSafe,
		NotBefore: t0,
		NotAfter:  t0.Add(48 * time.Hour),
		Attestation: Attestation{
			Statement: "I am authorised to test this scope.",
			By:        "operator",
			At:        t0.Add(-time.Hour),
		},
	}
}

func TestWarrantValidateOK(t *testing.T) {
	if err := validWarrant().Validate(DefaultLimits()); err != nil {
		t.Fatal(err)
	}
}

func TestWarrantValidateProblems(t *testing.T) {
	cases := map[string]struct {
		mutate func(*Warrant)
		want   string
	}{
		"no id":          {func(w *Warrant) { w.ID = " " }, "id"},
		"empty scope":    {func(w *Warrant) { w.Scope = nil }, "scope is empty"},
		"open scope":     {func(w *Warrant) { w.Scope = []string{"0.0.0.0/0"} }, "broader"},
		"no holder":      {func(w *Warrant) { w.Authority.Holder = "" }, "who authorised"},
		"no basis":       {func(w *Warrant) { w.Authority.Basis = "" }, "basis"},
		"no tier":        {func(w *Warrant) { w.Tier = 0 }, "tier"},
		"no window":      {func(w *Warrant) { w.NotAfter = time.Time{} }, "window"},
		"inverted":       {func(w *Warrant) { w.NotAfter = w.NotBefore }, "end must be after"},
		"no attestation": {func(w *Warrant) { w.Attestation.Statement = "" }, "attestation"},
		"no att time":    {func(w *Warrant) { w.Attestation.At = time.Time{} }, "when"},
		"late att":       {func(w *Warrant) { w.Attestation.At = w.NotBefore.Add(time.Minute) }, "before the window"},
	}
	for name, c := range cases {
		w := validWarrant()
		c.mutate(&w)
		err := w.Validate(DefaultLimits())
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want error containing %q", name, err, c.want)
		}
	}
}

func TestWarrantValidateReportsAll(t *testing.T) {
	err := (Warrant{}).Validate(DefaultLimits())
	if err == nil || strings.Count(err.Error(), "\n") < 4 {
		t.Fatalf("expected several problems, got %v", err)
	}
}

func TestWarrantActive(t *testing.T) {
	w := validWarrant()
	rev := t0.Add(24 * time.Hour)
	revoked := w
	revoked.RevokedAt = &rev
	cases := []struct {
		name string
		w    Warrant
		now  time.Time
		want bool
	}{
		{"before window", w, t0.Add(-time.Second), false},
		{"at start", w, t0, true},
		{"inside", w, t0.Add(time.Hour), true},
		{"at end", w, w.NotAfter, false},
		{"after end", w, w.NotAfter.Add(time.Hour), false},
		{"before revoke", revoked, rev.Add(-time.Second), true},
		{"at revoke", revoked, rev, false},
		{"after revoke", revoked, rev.Add(time.Hour), false},
	}
	for _, c := range cases {
		if got := c.w.Active(c.now); got != c.want {
			t.Errorf("%s: Active = %v, want %v", c.name, got, c.want)
		}
	}
}
