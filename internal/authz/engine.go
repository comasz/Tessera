package authz

import (
	"errors"
	"fmt"
	"time"
)

// Request is one proposed action against a host.
type Request struct {
	// WarrantID names the warrant the action relies on.
	WarrantID string
	Host      string
	Tier      Tier
	// Action is a short label for the audit log, such as "http-get".
	Action string
	RunID  string
	// Approval is the operator's intrusive approval for RunID, or nil.
	Approval *Approval
}

// Engine decides requests against stored warrants and records every decision,
// allowed or refused, in the audit log.
type Engine struct {
	store Store
	audit *AuditLog
	lim   Limits
}

// NewEngine builds an engine. Both the store and the audit log are required.
func NewEngine(store Store, audit *AuditLog, lim Limits) (*Engine, error) {
	if store == nil || audit == nil {
		return nil, errors.New("an engine needs both a warrant store and an audit log")
	}
	return &Engine{store: store, audit: audit, lim: lim}, nil
}

// Decide returns nil only if the request is permitted. The decision is written
// to the audit log first; if that write fails the request is refused, so no
// action can happen without a record of it. Refusals wrap the Err* values.
func (e *Engine) Decide(req Request, now time.Time) error {
	verdict := e.evaluate(req, now)

	entry := Entry{
		WarrantID: req.WarrantID,
		RunID:     req.RunID,
		Action:    req.Action,
		Target:    req.Host,
		Tier:      req.Tier.String(),
		Outcome:   OutcomeAllowed,
	}
	if verdict != nil {
		entry.Outcome = OutcomeRefused
		entry.Reason = verdict.Error()
	}
	if _, err := e.audit.Append(entry); err != nil {
		return fmt.Errorf("refused because the decision could not be recorded: %w", err)
	}
	return verdict
}

func (e *Engine) evaluate(req Request, now time.Time) error {
	w, err := e.store.Get(req.WarrantID)
	if err != nil {
		return err
	}
	g, err := NewGate(w, e.lim)
	if err != nil {
		return fmt.Errorf("warrant %s: %w", req.WarrantID, err)
	}
	return g.Check(req.Host, req.Tier, req.RunID, req.Approval, now)
}
