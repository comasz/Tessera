package settings

import (
	"math"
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
	if s.RateLimit.PerHostPerSecond != 1 || s.RateLimit.GlobalPerSecond != 20 || s.RateLimit.PerAddressPerSecond != 2 {
		t.Fatalf("partial override lost defaults: %+v", s.RateLimit)
	}
	if s.Timeouts.Request.D() != 30*time.Second || s.Timeouts.Dial.D() != 5*time.Second {
		t.Fatalf("timeouts: %+v", s.Timeouts)
	}
}

func TestParseRefusals(t *testing.T) {
	cases := map[string]string{
		"unknown field":        `{"rate_limt":{}}`,
		"key in file":          `{"ai_key":"x"}`,
		"trailing content":     `{} {}`,
		"bad duration":         `{"timeouts":{"dial":"soon"}}`,
		"zero rate":            `{"rate_limit":{"global_per_second":0}}`,
		"host above global":    `{"rate_limit":{"global_per_second":1,"per_host_per_second":5}}`,
		"zero burst":           `{"rate_limit":{"burst":0}}`,
		"zero address rate":    `{"rate_limit":{"per_address_per_second":0}}`,
		"address above global": `{"rate_limit":{"global_per_second":1,"per_host_per_second":1,"per_address_per_second":5}}`,
		"negative timeout":     `{"timeouts":{"request":"-1s"}}`,
		"intrusive default":    `{"checks":{"default_tier":"intrusive"}}`,
		"unknown tier":         `{"checks":{"default_tier":"loud"}}`,
		"bad port":             `{"checks":{"ports":[80,70000]}}`,
		"duplicate port":       `{"checks":{"exposed_ports":[23,23]}}`,
		"prefix too wide":      `{"scope":{"min_ipv4_prefix":0}}`,
		"v6 prefix too long":   `{"scope":{"min_ipv6_prefix":129}}`,
		"zero expiry warn":     `{"checks":{"cert_expiry_warn_days":0}}`,
		"not json":             `rate_limit: 1`,

		"empty user agent":      `{"http":{"user_agent":""}}`,
		"long user agent":       `{"http":{"user_agent":"` + strings.Repeat("a", 201) + `"}}`,
		"user agent with CRLF":  `{"http":{"user_agent":"Tessera\r\nX-Injected: 1"}}`,
		"user agent non-ASCII":  `{"http":{"user_agent":"Tessera\u00e9"}}`,
		"negative redirects":    `{"http":{"max_redirects":-1}}`,
		"too many redirects":    `{"http":{"max_redirects":21}}`,
		"tiny body cap":         `{"http":{"max_body_bytes":10}}`,
		"huge body cap":         `{"http":{"max_body_bytes":1073741824}}`,
		"zero body cap":         `{"http":{"max_body_bytes":0}}`,
		"tiny header cap":       `{"http":{"max_header_bytes":10}}`,
		"huge header cap":       `{"http":{"max_header_bytes":104857600}}`,
		"unknown http field":    `{"http":{"follow_everything":true}}`,
		"redirects as a string": `{"http":{"max_redirects":"5"}}`,

		"tiny banner cap":         `{"tcp":{"max_banner_bytes":4}}`,
		"huge banner cap":         `{"tcp":{"max_banner_bytes":104857600}}`,
		"zero banner cap":         `{"tcp":{"max_banner_bytes":0}}`,
		"zero banner timeout":     `{"tcp":{"banner_timeout":"0s"}}`,
		"negative banner timeout": `{"tcp":{"banner_timeout":"-1s"}}`,
		"hour-long banner wait":   `{"tcp":{"banner_timeout":"1h"}}`,
		"unknown tcp field":       `{"tcp":{"send_this":"x"}}`,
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

func TestHTTPDefaultsAndPartialOverride(t *testing.T) {
	d := Default().HTTP
	if d.UserAgent != "Tessera" || d.MaxRedirects != 5 || d.MaxBodyBytes != 1<<20 || d.MaxHeaderBytes != 1<<16 {
		t.Fatalf("documented defaults changed: %+v", d)
	}
	s, err := Parse(strings.NewReader(`{"http":{"max_redirects":0,"max_body_bytes":4096}}`))
	if err != nil {
		t.Fatal(err)
	}
	if s.HTTP.MaxRedirects != 0 || s.HTTP.MaxBodyBytes != 4096 {
		t.Fatalf("override lost: %+v", s.HTTP)
	}
	if s.HTTP.UserAgent != "Tessera" || s.HTTP.MaxHeaderBytes != 1<<16 {
		t.Fatalf("an override of one field reset the others: %+v", s.HTTP)
	}
}

func TestValidateRefusesNonFiniteRates(t *testing.T) {
	// JSON cannot spell these, but a Settings built in code can, and a NaN
	// would slip past a "<= 0" comparison.
	for name, edit := range map[string]func(*Settings){
		"NaN global":      func(s *Settings) { s.RateLimit.GlobalPerSecond = math.NaN() },
		"NaN per host":    func(s *Settings) { s.RateLimit.PerHostPerSecond = math.NaN() },
		"NaN per address": func(s *Settings) { s.RateLimit.PerAddressPerSecond = math.NaN() },
		"Inf per address": func(s *Settings) { s.RateLimit.PerAddressPerSecond = math.Inf(1) },
		"Inf global":      func(s *Settings) { s.RateLimit.GlobalPerSecond = math.Inf(1) },
		"Inf per host":    func(s *Settings) { s.RateLimit.PerHostPerSecond = math.Inf(1) },
	} {
		s := Default()
		edit(&s)
		if err := s.Validate(); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestTCPDefaultsAndPartialOverride(t *testing.T) {
	d := Default().TCP
	if d.MaxBannerBytes != 4096 || d.BannerTimeout.D() != 3*time.Second {
		t.Fatalf("documented defaults changed: %+v", d)
	}
	s, err := Parse(strings.NewReader(`{"tcp":{"banner_timeout":"500ms"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if s.TCP.BannerTimeout.D() != 500*time.Millisecond || s.TCP.MaxBannerBytes != 4096 {
		t.Fatalf("an override of one field reset the other: %+v", s.TCP)
	}
}
