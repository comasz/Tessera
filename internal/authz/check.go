package authz

import (
	"fmt"
	"time"
)

// Checks over a stored run.
//
// A posture check reads what an enumeration run already found and sends
// nothing, so it asks about no host of its own. It is still an action under a
// warrant, and the rules still hold for it:
//
//   - The warrant must exist and be active when the check runs. A warrant that
//     has ended or been revoked does not run new checks; what was stored stays
//     readable, because reading is not a check.
//   - The check's tier must be at or below what the warrant permits.
//   - A check over a stored record is never intrusive. Intrusive needs a per-run
//     approval from the operator, and a check that only reads a record has none
//     to give, so it is refused whatever the warrant permits.
//   - Every name the record holds must be covered by the warrant's scope. A
//     record is read back from storage as untrusted input; a record that holds a
//     name the warrant does not cover is not one this warrant produced, and no
//     check reads it under this warrant.
//   - The decision is one audit record, written before the check runs.

// ActionCheck labels the audit record written for a posture check.
const ActionCheck = "posture-check"

// CheckRequest is one proposed check over the stored record of a run.
type CheckRequest struct {
	// WarrantID is the warrant the stored run says it was made under.
	WarrantID string
	// RunID is the run whose record the check reads. The audit record carries it,
	// so the log shows which run each check read.
	RunID string
	// Check names the check. It is the target of the audit record, because the
	// record says what the action was about.
	Check string
	// Tier is the tier the check declares.
	Tier Tier
	// Hosts is every name the record holds, in any order. Each must be covered by
	// the warrant's scope, so a record that names something the warrant does not
	// cover is refused whole.
	Hosts []string
	// Detail is optional evidence for the audit record, such as what the check reads.
	Detail string
}

// DecideCheck returns nil only if the check may run over the stored record, and
// writes the decision to the audit log first: if the write fails the check is
// refused, so no check runs without a record of it. Refusals wrap the Err*
// values, as for Decide.
func (e *Engine) DecideCheck(req CheckRequest, now time.Time) error {
	verdict := e.evaluateCheck(req, now)
	return e.record(Request{
		WarrantID: req.WarrantID,
		RunID:     req.RunID,
		Host:      req.Check,
		Tier:      req.Tier,
		Action:    ActionCheck,
		Detail:    req.Detail,
	}, verdict)
}

func (e *Engine) evaluateCheck(req CheckRequest, now time.Time) error {
	w, err := e.store.Get(req.WarrantID)
	if err != nil {
		return err
	}
	g, err := NewGate(w, e.lim)
	if err != nil {
		return fmt.Errorf("warrant %s: %w", req.WarrantID, err)
	}
	return g.CheckStored(req.Tier, req.Hosts, now)
}

// CheckStored decides a check that reads a stored record and sends nothing. It
// is Check for a check that touches no host: the warrant must be active at now,
// every name in hosts must be in scope, the tier must be valid and permitted,
// and the tier must not be intrusive, which takes an approval that a stored
// record cannot carry. It returns nil only when every condition holds.
func (g *Gate) CheckStored(tier Tier, hosts []string, now time.Time) error {
	fail := func(err error) error {
		return fmt.Errorf("warrant %s: %w", g.warrant.ID, err)
	}
	if !tier.Valid() {
		return fail(ErrInvalidTier)
	}
	if !g.warrant.Active(now) {
		return fail(ErrNotActive)
	}
	for _, h := range hosts {
		if !g.scope.Contains(h) {
			return fail(fmt.Errorf("%w (the record holds %q)", ErrOutOfScope, h))
		}
	}
	if tier > g.warrant.Tier {
		return fail(ErrTierTooHigh)
	}
	if tier == TierIntrusive {
		return fail(ErrNeedsApproval)
	}
	return nil
}
