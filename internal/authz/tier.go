package authz

import (
	"fmt"
	"strings"
)

// Tier is a check intensity. Tiers are ordered: a warrant that permits a tier
// also permits every tier below it.
type Tier int

// The check tiers described in AUTHORIZATION.md. The zero value is invalid on
// purpose so that an unset tier never grants anything.
const (
	TierPassive Tier = iota + 1
	TierActiveSafe
	TierIntrusive
)

// String returns the tier's canonical name.
func (t Tier) String() string {
	switch t {
	case TierPassive:
		return "passive"
	case TierActiveSafe:
		return "active-safe"
	case TierIntrusive:
		return "intrusive"
	default:
		return fmt.Sprintf("invalid(%d)", int(t))
	}
}

// Valid reports whether t is one of the defined tiers.
func (t Tier) Valid() bool { return t >= TierPassive && t <= TierIntrusive }

// ParseTier converts a tier name to a Tier.
func ParseTier(s string) (Tier, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "passive":
		return TierPassive, nil
	case "active-safe":
		return TierActiveSafe, nil
	case "intrusive":
		return TierIntrusive, nil
	}
	return 0, fmt.Errorf("unknown tier %q: use passive, active-safe or intrusive", s)
}

// MarshalText implements encoding.TextMarshaler so tiers serialise by name.
func (t Tier) MarshalText() ([]byte, error) {
	if !t.Valid() {
		return nil, fmt.Errorf("cannot encode invalid tier %d", int(t))
	}
	return []byte(t.String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (t *Tier) UnmarshalText(b []byte) error {
	v, err := ParseTier(string(b))
	if err != nil {
		return err
	}
	*t = v
	return nil
}
