package authz

import (
	"errors"
	"testing"
	"time"
)

func testGate(t *testing.T, tier Tier) (*Gate, time.Time) {
	t.Helper()
	open := time.Date(2026, 1, 10, 9, 0, 0, 0, time.UTC)
	w := Warrant{
		ID:          "w-1",
		Scope:       []string{"*.example.com", "192.0.2.0/28"},
		Authority:   Authority{Holder: "Example Org", Basis: "asset ownership"},
		Tier:        tier,
		NotBefore:   open,
		NotAfter:    open.Add(24 * time.Hour),
		Attestation: Attestation{Statement: "I am authorised", By: "op", At: open.Add(-time.Hour)},
	}
	g, err := NewGate(w, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	return g, open.Add(time.Hour)
}

func TestNewGateRejectsInvalidWarrant(t *testing.T) {
	if _, err := NewGate(Warrant{}, DefaultLimits()); err == nil {
		t.Fatal("expected error")
	}
}

func TestGateCheck(t *testing.T) {
	g, now := testGate(t, TierActiveSafe)
	tests := []struct {
		name string
		host string
		tier Tier
		now  time.Time
		want error
	}{
		{"passive ok", "a.example.com", TierPassive, now, nil},
		{"active-safe ok", "a.example.com", TierActiveSafe, now, nil},
		{"ip in cidr", "192.0.2.5", TierActiveSafe, now, nil},
		{"tier too high", "a.example.com", TierIntrusive, now, ErrTierTooHigh},
		{"out of scope", "a.example.org", TierPassive, now, ErrOutOfScope},
		{"ip out of scope", "192.0.2.200", TierPassive, now, ErrOutOfScope},
		{"before window", "a.example.com", TierPassive, now.Add(-2 * time.Hour), ErrNotActive},
		{"after window", "a.example.com", TierPassive, now.Add(48 * time.Hour), ErrNotActive},
		{"zero tier", "a.example.com", 0, now, ErrInvalidTier},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := g.Check(tc.host, tc.tier, "run-1", nil, tc.now)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestGateRevoked(t *testing.T) {
	g, now := testGate(t, TierPassive)
	g.warrant.RevokedAt = &now
	if err := g.Check("a.example.com", TierPassive, "r", nil, now); !errors.Is(err, ErrNotActive) {
		t.Fatalf("got %v", err)
	}
}

func TestGateIntrusiveApproval(t *testing.T) {
	g, now := testGate(t, TierIntrusive)
	good := &Approval{RunID: "run-1", ApprovedBy: "op", At: now.Add(-time.Minute)}
	tests := []struct {
		name string
		run  string
		appr *Approval
		want error
	}{
		{"approved", "run-1", good, nil},
		{"missing", "run-1", nil, ErrNeedsApproval},
		{"other run", "run-2", good, ErrBadApproval},
		{"no run id", "", &Approval{ApprovedBy: "op", At: now}, ErrBadApproval},
		{"no approver", "run-1", &Approval{RunID: "run-1", At: now}, ErrBadApproval},
		{"before window", "run-1", &Approval{RunID: "run-1", ApprovedBy: "op", At: now.Add(-5 * time.Hour)}, ErrApprovalWindow},
		{"from the future", "run-1", &Approval{RunID: "run-1", ApprovedBy: "op", At: now.Add(time.Minute)}, ErrApprovalWindow},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := g.Check("a.example.com", TierIntrusive, tc.run, tc.appr, now)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	// Approval never lets a lower-tier warrant run intrusive checks.
	low, n2 := testGate(t, TierActiveSafe)
	if err := low.Check("a.example.com", TierIntrusive, "run-1", &Approval{RunID: "run-1", ApprovedBy: "op", At: n2}, n2); !errors.Is(err, ErrTierTooHigh) {
		t.Fatalf("got %v", err)
	}
}
