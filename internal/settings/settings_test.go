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

		"zero record cap":         `{"discovery":{"max_records":0}}`,
		"negative record cap":     `{"discovery":{"max_records":-5}}`,
		"huge record cap":         `{"discovery":{"max_records":1000001}}`,
		"zero candidate cap":      `{"discovery":{"max_candidates":0}}`,
		"huge candidate cap":      `{"discovery":{"max_candidates":2000000}}`,
		"unknown discovery field": `{"discovery":{"query_everything":true}}`,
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

func TestDiscoveryDefaultsAndPartialOverride(t *testing.T) {
	d := Default().Discovery
	if d.MaxRecords != 20000 || d.MaxCandidates != 5000 {
		t.Fatalf("documented defaults changed: %+v", d)
	}
	s, err := Parse(strings.NewReader(`{"discovery":{"max_candidates":10}}`))
	if err != nil {
		t.Fatal(err)
	}
	if s.Discovery.MaxCandidates != 10 || s.Discovery.MaxRecords != 20000 {
		t.Fatalf("an override of one field reset the other: %+v", s.Discovery)
	}
}

func TestNoNAT64PrefixIsDeclaredByDefault(t *testing.T) {
	d := Default()
	if len(d.Network.NAT64Prefixes) != 0 {
		t.Fatalf("defaults declare %v", d.Network.NAT64Prefixes)
	}
	n, err := d.NAT64Prefixes()
	if err != nil || len(n.Prefixes()) != 0 {
		t.Fatalf("got %v, %v", n, err)
	}
	// An empty file, an empty section and an empty list all declare nothing.
	for _, in := range []string{``, `{}`, `{"network":{}}`, `{"network":{"nat64_prefixes":[]}}`, `{"network":{"nat64_prefixes":null}}`} {
		s, err := Parse(strings.NewReader(in))
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if n, _ := s.NAT64Prefixes(); len(n.Prefixes()) != 0 {
			t.Fatalf("%q declares %v", in, n)
		}
	}
}

func TestNAT64PrefixesAreReadFromTheFile(t *testing.T) {
	s, err := Parse(strings.NewReader(`{"network":{"nat64_prefixes":["2001:db8:64::/96"," 2001:db8:122::/48 ","64:ff9b:1::/96"]},"rate_limit":{"burst":3}}`))
	if err != nil {
		t.Fatal(err)
	}
	n, err := s.NAT64Prefixes()
	if err != nil {
		t.Fatal(err)
	}
	if got := n.String(); got != "2001:db8:64::/96, 2001:db8:122::/48, 64:ff9b:1::/96" {
		t.Fatalf("got %s", got)
	}
	if s.RateLimit.Burst != 3 || s.RateLimit.GlobalPerSecond != 20 {
		t.Fatalf("the other sections were disturbed: %+v", s.RateLimit)
	}
}

func TestBadNAT64PrefixesAreRefusedWithTheSettingName(t *testing.T) {
	for in, why := range map[string]string{
		`{"network":{"nat64_prefixes":["64:ff9b::/96"]}}`:                     "well-known",
		`{"network":{"nat64_prefixes":["fd00:64::/96"]}}`:                     "2000::/3",
		`{"network":{"nat64_prefixes":["2001:db8:64::/80"]}}`:                 "RFC 6052",
		`{"network":{"nat64_prefixes":["2001:db8:64::1/96"]}}`:                "did you mean",
		`{"network":{"nat64_prefixes":["192.0.2.0/24"]}}`:                     "IPv6",
		`{"network":{"nat64_prefixes":["2001:db8::/32","2001:db8:64::/96"]}}`: "overlaps",
		`{"network":{"nat64_prefixes":[""]}}`:                                 "not a valid prefix",
		`{"network":{"nat64_prefixes":"2001:db8:64::/96"}}`:                   "cannot unmarshal",
		`{"network":{"nat64_prefix":["2001:db8:64::/96"]}}`:                   "unknown field",
		`{"network":{"nat64_prefixes":[64]}}`:                                 "cannot unmarshal",
	} {
		_, err := Parse(strings.NewReader(in))
		if err == nil {
			t.Errorf("%s was accepted", in)
			continue
		}
		if !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %q does not mention %q", in, err, why)
		}
		if strings.Contains(why, "unmarshal") || strings.Contains(why, "unknown") {
			continue
		}
		if !strings.Contains(err.Error(), "network.nat64_prefixes") {
			t.Errorf("%s: %q does not name the setting", in, err)
		}
	}
}

func TestValidateRefusesBadNAT64PrefixesSetInCode(t *testing.T) {
	s := Default()
	s.Network.NAT64Prefixes = []string{"fe80::/64"}
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "network.nat64_prefixes") {
		t.Fatalf("got %v", err)
	}
	if _, err := s.NAT64Prefixes(); err == nil {
		t.Fatal("the bad list was returned")
	}
}
