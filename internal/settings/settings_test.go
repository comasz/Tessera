package settings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
)

func TestDefaultsAreValid(t *testing.T) {
	d := Default()
	if err := d.Validate(); err != nil {
		t.Fatalf("defaults invalid: %v", err)
	}
	if d.AuthzLimits() != authz.DefaultLimits() {
		t.Fatalf("settings defaults drifted from authz defaults: %+v", d.AuthzLimits())
	}
	if tier, _ := d.DefaultTier(); tier != authz.TierPassive {
		t.Fatalf("default tier = %v", tier)
	}
}

func TestParseEmptyAndPartial(t *testing.T) {
	s, err := Parse(strings.NewReader(""))
	if err != nil || s.RateLimit.Burst != Default().RateLimit.Burst {
		t.Fatalf("empty: %v %+v", err, s)
	}
	s, err = Parse(strings.NewReader(`{"rate_limit":{"per_host_per_second":1},"timeouts":{"request":"30s"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if s.RateLimit.PerHostPerSecond != 1 || s.RateLimit.GlobalPerSecond != 20 {
		t.Fatalf("partial override lost defaults: %+v", s.RateLimit)
	}
	if s.Timeouts.Request.D() != 30*time.Second || s.Timeouts.Dial.D() != 5*time.Second {
		t.Fatalf("timeouts: %+v", s.Timeouts)
	}
}

func TestParseRefusals(t *testing.T) {
	cases := map[string]string{
		"unknown field":      `{"rate_limt":{}}`,
		"key in file":        `{"ai_key":"x"}`,
		"trailing content":   `{} {}`,
		"bad duration":       `{"timeouts":{"dial":"soon"}}`,
		"zero rate":          `{"rate_limit":{"global_per_second":0}}`,
		"host above global":  `{"rate_limit":{"global_per_second":1,"per_host_per_second":5}}`,
		"zero burst":         `{"rate_limit":{"burst":0}}`,
		"negative timeout":   `{"timeouts":{"request":"-1s"}}`,
		"intrusive default":  `{"checks":{"default_tier":"intrusive"}}`,
		"unknown tier":       `{"checks":{"default_tier":"loud"}}`,
		"bad port":           `{"checks":{"ports":[80,70000]}}`,
		"duplicate port":     `{"checks":{"exposed_ports":[23,23]}}`,
		"prefix too wide":    `{"scope":{"min_ipv4_prefix":0}}`,
		"v6 prefix too long": `{"scope":{"min_ipv6_prefix":129}}`,
		"zero expiry warn":   `{"checks":{"cert_expiry_warn_days":0}}`,
		"not json":           `rate_limit: 1`,
	}
	for name, in := range cases {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestLoad(t *testing.T) {
	if s, err := Load(""); err != nil || s.Checks.DefaultTier != "passive" {
		t.Fatalf("empty path: %v", err)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("missing file should fail")
	}
	p := filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(p, []byte(`{"checks":{"default_tier":"active-safe"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if tier, _ := s.DefaultTier(); tier != authz.TierActiveSafe {
		t.Fatalf("tier = %v", tier)
	}
}

func TestSecretsFromEnvAreMasked(t *testing.T) {
	env := map[string]string{"TESSERA_AI_KEY": "synthetic-value"}
	s := SecretsFromEnv(func(k string) string { return env[k] })
	if s.AIKey != "synthetic-value" || s.VulnFeedKey != "" {
		t.Fatalf("%+v", s)
	}
	if out := s.String(); strings.Contains(out, "synthetic-value") || !strings.Contains(out, "ai_key=set") {
		t.Fatalf("String leaks or misreports: %q", out)
	}
}
