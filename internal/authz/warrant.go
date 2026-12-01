package authz

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Authority records who authorised the test and on what basis.
type Authority struct {
	// Holder is the person or organisation granting authority.
	Holder string `json:"holder"`
	// Basis is why they may grant it: asset ownership, a signed engagement,
	// or a bug-bounty programme's published scope.
	Basis string `json:"basis"`
	// Reference optionally points at the engagement or programme record.
	Reference string `json:"reference,omitempty"`
}

// Attestation is the operator's recorded statement that they are authorised
// to test the scope.
type Attestation struct {
	Statement string    `json:"statement"`
	By        string    `json:"by"`
	At        time.Time `json:"at"`
}

// Warrant is the authorization record created before any target is touched.
type Warrant struct {
	ID          string      `json:"id"`
	Scope       []string    `json:"scope"`
	Authority   Authority   `json:"authority"`
	Tier        Tier        `json:"tier"`
	NotBefore   time.Time   `json:"not_before"`
	NotAfter    time.Time   `json:"not_after"`
	Attestation Attestation `json:"attestation"`
	// RevokedAt, when set, ends the warrant early.
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

// Validate checks that the warrant is complete and coherent. It reports every
// problem found, in plain language. It does not look at the clock; use Active.
func (w Warrant) Validate(lim Limits) error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	if strings.TrimSpace(w.ID) == "" {
		add("the warrant needs an id")
	}
	if _, err := ParseScope(w.Scope, lim); err != nil {
		errs = append(errs, err)
	}
	if strings.TrimSpace(w.Authority.Holder) == "" {
		add("authority: say who authorised the test")
	}
	if strings.TrimSpace(w.Authority.Basis) == "" {
		add("authority: state the basis (ownership, signed engagement or published programme scope)")
	}
	if !w.Tier.Valid() {
		add("tier: choose passive, active-safe or intrusive")
	}
	switch {
	case w.NotBefore.IsZero() || w.NotAfter.IsZero():
		add("window: both a start and an end time are required")
	case !w.NotAfter.After(w.NotBefore):
		add("window: the end must be after the start")
	}
	if strings.TrimSpace(w.Attestation.Statement) == "" || strings.TrimSpace(w.Attestation.By) == "" {
		add("attestation: record the statement and who made it")
	}
	if w.Attestation.At.IsZero() {
		add("attestation: record when it was made")
	} else if !w.NotBefore.IsZero() && w.Attestation.At.After(w.NotBefore) {
		add("attestation: it must be made before the window opens")
	}
	return errors.Join(errs...)
}

// Active reports whether now falls inside the warrant's window and the warrant
// has not been revoked. The window is inclusive at the start and exclusive at
// the end.
func (w Warrant) Active(now time.Time) bool {
	if w.RevokedAt != nil && !now.Before(*w.RevokedAt) {
		return false
	}
	return !now.Before(w.NotBefore) && now.Before(w.NotAfter)
}
