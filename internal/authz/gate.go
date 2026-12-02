package authz

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Approval is the operator's explicit, per-run consent to run intrusive
// checks. It is only ever created by a person; nothing in Tessera builds one
// on its own, and it covers a single run.
type Approval struct {
	RunID      string    `json:"run_id"`
	ApprovedBy string    `json:"approved_by"`
	At         time.Time `json:"at"`
}

// Gate is a validated warrant bound to its compiled scope. It answers the
// question "may this host be touched at this tier right now?".
type Gate struct {
	warrant Warrant
	scope   *Scope
}

// NewGate validates the warrant and compiles its scope.
func NewGate(w Warrant, lim Limits) (*Gate, error) {
	if err := w.Validate(lim); err != nil {
		return nil, err
	}
	sc, err := ParseScope(w.Scope, lim)
	if err != nil {
		return nil, err
	}
	return &Gate{warrant: w, scope: sc}, nil
}

// Warrant returns a copy of the warrant behind the gate.
func (g *Gate) Warrant() Warrant { return g.warrant }

// Scope returns the compiled scope, for resolved-address checks.
func (g *Gate) Scope() *Scope { return g.scope }

// Reasons a request can be refused.
var (
	ErrNotActive      = errors.New("the warrant is not active (outside its window or revoked)")
	ErrOutOfScope     = errors.New("the host is outside the warrant's scope")
	ErrTierTooHigh    = errors.New("the check's tier is above what the warrant permits")
	ErrInvalidTier    = errors.New("the check declares no valid tier")
	ErrNeedsApproval  = errors.New("intrusive checks need an explicit approval for this run")
	ErrBadApproval    = errors.New("the intrusive approval is incomplete or for a different run")
	ErrApprovalWindow = errors.New("the intrusive approval was made outside the warrant's window")
)

// Check decides whether a check at tier may touch host at time now. runID names
// the current run; approval is the operator's intrusive approval for it, or nil.
// It returns nil only when every condition holds. Errors wrap one of the Err*
// values and name the warrant, so they can go straight into the audit log.
func (g *Gate) Check(host string, tier Tier, runID string, approval *Approval, now time.Time) error {
	fail := func(err error) error {
		return fmt.Errorf("warrant %s: %w", g.warrant.ID, err)
	}
	if !tier.Valid() {
		return fail(ErrInvalidTier)
	}
	if !g.warrant.Active(now) {
		return fail(ErrNotActive)
	}
	if !g.scope.Contains(host) {
		return fail(ErrOutOfScope)
	}
	if tier > g.warrant.Tier {
		return fail(ErrTierTooHigh)
	}
	if tier == TierIntrusive {
		if approval == nil {
			return fail(ErrNeedsApproval)
		}
		if strings.TrimSpace(approval.ApprovedBy) == "" || runID == "" || approval.RunID != runID {
			return fail(ErrBadApproval)
		}
		if approval.At.Before(g.warrant.NotBefore) || !approval.At.Before(g.warrant.NotAfter) || approval.At.After(now) {
			return fail(ErrApprovalWindow)
		}
	}
	return nil
}
