package authz

import (
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// ActionDNSRecheck labels the audit record written when the addresses a host
// resolved to are refused.
const ActionDNSRecheck = "dns-recheck"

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
	// Detail is optional evidence for the audit log, such as the URL requested.
	Detail string
}

// Engine decides requests against stored warrants and records every decision,
// allowed or refused, in the audit log.
type Engine struct {
	store Store
	audit *AuditLog
	lim   Limits
	nat64 NAT64Prefixes
}

// EngineOption changes how an engine is built.
type EngineOption func(*Engine)

// WithNAT64Prefixes tells the engine which NAT64 prefixes the operator's
// network uses, so that an address under one is judged by the IPv4 address
// inside it when a host's DNS answer is re-checked. Without it only the
// well-known prefix 64:ff9b::/96 is recognised. The prefixes come from the
// settings file; see ParseNAT64Prefixes.
func WithNAT64Prefixes(p NAT64Prefixes) EngineOption {
	return func(e *Engine) { e.nat64 = p }
}

// NewEngine builds an engine. Both the store and the audit log are required.
func NewEngine(store Store, audit *AuditLog, lim Limits, opts ...EngineOption) (*Engine, error) {
	if store == nil || audit == nil {
		return nil, errors.New("an engine needs both a warrant store and an audit log")
	}
	e := &Engine{store: store, audit: audit, lim: lim}
	for _, o := range opts {
		o(e)
	}
	return e, nil
}

// NAT64Prefixes returns the NAT64 prefixes the engine was built with, so that
// the code that wires an engine to the settings can check that the two agree.
// The list cannot be changed once built, so sharing it is safe.
func (e *Engine) NAT64Prefixes() NAT64Prefixes { return e.nat64 }

// Decide returns nil only if the request is permitted. The decision is written
// to the audit log first; if that write fails the request is refused, so no
// action can happen without a record of it. Refusals wrap the Err* values.
func (e *Engine) Decide(req Request, now time.Time) error {
	return e.record(req, e.evaluate(req, now))
}

// record writes the verdict on req to the audit log and returns it, or an error
// if it could not be written. Every decision, whatever kind, is recorded here,
// so a decision without a record is not possible.
func (e *Engine) record(req Request, verdict error) error {
	entry := Entry{
		WarrantID: req.WarrantID,
		RunID:     req.RunID,
		Action:    req.Action,
		Target:    req.Host,
		Tier:      req.Tier.String(),
		Outcome:   OutcomeAllowed,
		Detail:    req.Detail,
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

// CheckResolved re-checks the addresses a host in scope resolved to, before any
// connection is made to them. A hostname in scope does not vouch for what its
// DNS answer says: the host must still be in scope, and every address must be
// inside the scope or publicly routable (see Scope.CheckResolved). It returns
// nil only if the warrant is still active and the whole answer is permitted.
//
// Only a refusal is written to the audit log. The request itself was recorded
// by Decide, so an allowed re-check adds nothing and each request keeps exactly
// one record; a refusal is a separate event the operator needs to see. A
// refusal that cannot be recorded is still a refusal.
func (e *Engine) CheckResolved(req Request, addrs []netip.Addr, now time.Time) error {
	verdict := e.evaluateResolved(req, addrs, now)
	if verdict == nil {
		return nil
	}
	_, err := e.audit.Append(Entry{
		WarrantID: req.WarrantID,
		RunID:     req.RunID,
		Action:    ActionDNSRecheck,
		Target:    req.Host,
		Tier:      req.Tier.String(),
		Outcome:   OutcomeRefused,
		Reason:    verdict.Error(),
		Detail:    req.Detail,
	})
	if err != nil {
		return fmt.Errorf("%w (and the refusal could not be recorded: %w)", verdict, err)
	}
	return verdict
}

func (e *Engine) evaluateResolved(req Request, addrs []netip.Addr, now time.Time) error {
	w, err := e.store.Get(req.WarrantID)
	if err != nil {
		return err
	}
	g, err := NewGate(w, e.lim)
	if err != nil {
		return fmt.Errorf("warrant %s: %w", req.WarrantID, err)
	}
	if !g.warrant.Active(now) {
		return fmt.Errorf("warrant %s: %w", req.WarrantID, ErrNotActive)
	}
	// The caller has normally been through Decide already. Checking the host
	// again here means the address check never depends on that having happened.
	if !g.scope.Contains(req.Host) {
		return fmt.Errorf("warrant %s: %w", req.WarrantID, ErrOutOfScope)
	}
	if err := g.scope.CheckResolved(req.Host, addrs, e.nat64); err != nil {
		return fmt.Errorf("warrant %s: %w", req.WarrantID, err)
	}
	return nil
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
