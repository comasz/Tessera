package authz

import (
	"encoding/json"
	"testing"
)

func TestParseTier(t *testing.T) {
	for in, want := range map[string]Tier{"passive": TierPassive, " Active-Safe ": TierActiveSafe, "INTRUSIVE": TierIntrusive} {
		got, err := ParseTier(in)
		if err != nil || got != want {
			t.Errorf("ParseTier(%q) = %v, %v", in, got, err)
		}
	}
	if _, err := ParseTier("loud"); err == nil {
		t.Error("expected error for unknown tier")
	}
}

func TestTierZeroValueInvalid(t *testing.T) {
	var z Tier
	if z.Valid() {
		t.Fatal("zero tier must not be valid")
	}
	if _, err := json.Marshal(z); err == nil {
		t.Fatal("encoding an invalid tier must fail")
	}
}

func TestTierJSONRoundTrip(t *testing.T) {
	b, err := json.Marshal(TierActiveSafe)
	if err != nil || string(b) != `"active-safe"` {
		t.Fatalf("got %s, %v", b, err)
	}
	var got Tier
	if err := json.Unmarshal(b, &got); err != nil || got != TierActiveSafe {
		t.Fatalf("got %v, %v", got, err)
	}
	if err := json.Unmarshal([]byte(`"nope"`), &got); err == nil {
		t.Fatal("expected error")
	}
}

func TestTierOrdering(t *testing.T) {
	if TierPassive >= TierActiveSafe || TierActiveSafe >= TierIntrusive {
		t.Fatal("tiers must be ordered passive < active-safe < intrusive")
	}
}
