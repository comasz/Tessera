package settings

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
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
		"huge expiry warn":     `{"checks":{"cert_expiry_warn_days":3651}}`,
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

		"unknown source":            `{"discovery":{"sources":{"anything-goes":"ct.example.net"}}}`,
		"source name in other case": `{"discovery":{"sources":{"Certificate-Transparency":"ct.example.net"}}}`,
		"source with no host":       `{"discovery":{"sources":{"certificate-transparency":""}}}`,
		"source host null":          `{"discovery":{"sources":{"certificate-transparency":null}}}`,
		"source host a number":      `{"discovery":{"sources":{"certificate-transparency":7}}}`,
		"sources as a list":         `{"discovery":{"sources":["ct.example.net"]}}`,
	}
	for name, host := range notPlainSourceHosts {
		// Encoded as JSON, so a control character reaches the host check instead of
		// being a syntax error of its own.
		enc, err := json.Marshal(map[string]any{"discovery": map[string]any{"sources": map[string]string{SourceCertificateTransparency: host}}})
		if err != nil {
			t.Fatal(err)
		}
		cases["source host with "+name] = string(enc)
	}
	for name, in := range cases {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

var notPlainSourceHosts = map[string]string{
	"a URL":                    "https://ct.example.net",
	"a URL path":               "ct.example.net/search",
	"a port":                   "ct.example.net:8443",
	"credentials":              "user@ct.example.net",
	"a query":                  "ct.example.net?x=1",
	"a fragment":               "ct.example.net#x",
	"an IPv4 address":          "192.0.2.10",
	"an IPv6 address":          "2001:db8::1",
	"a bracketed IPv6 address": "[2001:db8::1]",
	"a mapped address":         "::ffff:192.0.2.10",
	"a single label":           "localhost",
	"upper case":               "CT.example.net",
	"a trailing dot":           "ct.example.net.",
	"an empty label":           "ct..example.net",
	"a leading dot":            ".example.net",
	"a leading hyphen":         "-ct.example.net",
	"a trailing hyphen":        "ct-.example.net",
	"an underscore":            "ct_log.example.net",
	"a space":                  "ct example.net",
	"a tab":                    "ct.example.net\t",
	"a newline":                "ct.example.net\n",
	"a control character":      "ct.example.net\u0000",
	"a wildcard":               "*.example.net",
	"non-ASCII":                "ct.exämple.net",
	"a numeric last label":     "ct.example.123",
	"a hex-looking address":    "0x7f.1",
	"a short IPv4 form":        "127.1",
	"a very long name":         strings.Repeat("a.", 130) + "net",
	"a very long label":        strings.Repeat("a", 64) + ".example.net",
}

func TestOnlyAPlainHostNameCanBeASource(t *testing.T) {
	for name, host := range notPlainSourceHosts {
		if err := validSourceHost(host); err == nil {
			t.Errorf("a source host with %s was accepted: %q", name, host)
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

func TestNoSourceIsListedByDefault(t *testing.T) {
	// Nothing is asked of a third party until the operator names the server.
	d := Default()
	if len(d.Discovery.Sources) != 0 {
		t.Fatalf("defaults list sources: %v", d.Discovery.Sources)
	}
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestASourceIsListedByNameAndHost(t *testing.T) {
	s, err := Parse(strings.NewReader(`{"discovery":{"sources":{"certificate-transparency":"ct.example.net"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Discovery.Sources[SourceCertificateTransparency]; got != "ct.example.net" || len(s.Discovery.Sources) != 1 {
		t.Fatalf("sources = %v", s.Discovery.Sources)
	}
	if s.Discovery.MaxRecords != 20000 || s.Discovery.MaxCandidates != 5000 {
		t.Fatalf("listing a source reset the other discovery settings: %+v", s.Discovery)
	}
	for _, ok := range []string{"ct.example.net", "a.b.c.example.com", "xn--bcher-kva.example", "log-2026.example.org", "ct1.example.net",
		"digits0123456789.example.net", "abcdefghijklmnopqrstuvwxyz.example.net", "z.example.zz"} {
		if err := validSourceHost(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
}

func TestEveryKnownSourceCanBeListedAndTheNamesAreExactlyThese(t *testing.T) {
	// The names are part of the file format, so a rename is a break for every
	// operator who has listed one.
	if got := strings.Join(KnownSources(), ","); got != "certificate-transparency,passive-dns,public-records" {
		t.Fatalf("known sources = %s", got)
	}
	if SourcePassiveDNS != "passive-dns" || SourceCertificateTransparency != "certificate-transparency" || SourcePublicRecords != "public-records" {
		t.Fatalf("the names are %q, %q and %q", SourceCertificateTransparency, SourcePassiveDNS, SourcePublicRecords)
	}
	all := `{"discovery":{"sources":{"certificate-transparency":"ct.example.net","passive-dns":"pdns.example.net","public-records":"rdap.example.net"}}}`
	s, err := Parse(strings.NewReader(all))
	if err != nil {
		t.Fatal(err)
	}
	if s.Discovery.Sources[SourcePassiveDNS] != "pdns.example.net" || s.Discovery.Sources[SourcePublicRecords] != "rdap.example.net" ||
		len(s.Discovery.Sources) != 3 {
		t.Fatalf("sources = %v", s.Discovery.Sources)
	}
	// The same host rules apply to every name: no source can be pointed at an
	// address, a URL or a name in another case.
	for _, name := range KnownSources() {
		for host, want := range map[string]string{
			"https://pdns.example.net": "scheme",
			"192.0.2.10":               "not by IP address",
			"PDNS.example.net":         "lower case",
			"pdns.example.net.":        "trailing dot",
			"pdns.example.net/rdap":    "path",
			"pdns.example.net:8443":    "port",
			"":                         "name the host",
		} {
			doc := `{"discovery":{"sources":{"` + name + `":"` + host + `"}}}`
			_, err := Parse(strings.NewReader(doc))
			if err == nil || !strings.Contains(err.Error(), "discovery.sources."+name) || !strings.Contains(err.Error(), want) {
				t.Errorf("%s at %q: error = %v, want it to name the setting and mention %q", name, host, err, want)
			}
		}
	}
	// Names are matched exactly.
	for _, name := range []string{"Passive-DNS", "passive_dns", "passive" + "dns", "passive-dns ", "Public-Records", "public_records",
		"public" + "records", "public-records ", "rdap", "registration-record"} {
		doc := `{"discovery":{"sources":{"` + name + `":"pdns.example.net"}}}`
		if _, err := Parse(strings.NewReader(doc)); err == nil {
			t.Errorf("the source name %q was accepted", name)
		}
	}
}

func TestTheRefusalOfASourceSaysWhichOneAndWhy(t *testing.T) {
	_, err := Parse(strings.NewReader(`{"discovery":{"sources":{"certificate-transparency":"https://ct.example.net"}}}`))
	if err == nil || !strings.Contains(err.Error(), "discovery.sources.certificate-transparency") || !strings.Contains(err.Error(), "scheme") {
		t.Fatalf("error = %v", err)
	}
	_, err = Parse(strings.NewReader(`{"discovery":{"sources":{"zone-transfer":"ct.example.net"}}}`))
	if err == nil || !strings.Contains(err.Error(), "zone-transfer") || !strings.Contains(err.Error(), "certificate-transparency") {
		t.Fatalf("an unknown source must say what the known ones are: %v", err)
	}
}

func TestTheRefusalOfAHostSaysWhatIsWrongWithIt(t *testing.T) {
	for host, want := range map[string]string{
		"":                "name the host",
		"CT.example.net":  "lower case",
		"192.0.2.10":      "not by IP address",
		"2001:db8::1":     "not by IP address",
		"localhost":       "full domain name",
		"ct.example.net.": "trailing dot",
		"ct.example.123":  "last label",
	} {
		err := validSourceHost(host)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: error = %v, want it to mention %q", host, err, want)
		}
	}
}

func TestEverySourceNameIsAPlainName(t *testing.T) {
	// Names end up in audit records and messages, so keep them plain.
	if len(KnownSources()) == 0 {
		t.Fatal("no known sources")
	}
	for _, n := range KnownSources() {
		for i := 0; i < len(n); i++ {
			if c := n[i]; (c < 'a' || c > 'z') && c != '-' {
				t.Errorf("source name %q has %q in it", n, c)
			}
		}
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

func TestNetworkLookupDefaultAndPartialOverride(t *testing.T) {
	d := Default().Network
	if d.MaxResolvedAddresses != 16 {
		t.Fatalf("documented default changed: %+v", d)
	}
	// Setting the limit leaves the NAT64 list alone, and the other way round.
	s, err := Parse(strings.NewReader(`{"network":{"max_resolved_addresses":4}}`))
	if err != nil {
		t.Fatal(err)
	}
	if s.Network.MaxResolvedAddresses != 4 || len(s.Network.NAT64Prefixes) != 0 {
		t.Fatalf("override: %+v", s.Network)
	}
	s, err = Parse(strings.NewReader(`{"network":{"nat64_prefixes":["2001:db8:64::/96"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if s.Network.MaxResolvedAddresses != 16 {
		t.Fatalf("listing a prefix reset the lookup limit: %+v", s.Network)
	}
}

func TestTheNumberOfAddressesOneLookupReturnsIsBounded(t *testing.T) {
	for _, in := range []string{
		`{"network":{"max_resolved_addresses":1}}`,
		`{"network":{"max_resolved_addresses":256}}`,
	} {
		if _, err := Parse(strings.NewReader(in)); err != nil {
			t.Errorf("%s: %v", in, err)
		}
	}
	// Out of range: refused, and the message names the setting.
	for _, in := range []string{
		`{"network":{"max_resolved_addresses":0}}`,
		`{"network":{"max_resolved_addresses":-1}}`,
		`{"network":{"max_resolved_addresses":257}}`,
		`{"network":{"max_resolved_addresses":1000000}}`,
	} {
		_, err := Parse(strings.NewReader(in))
		if err == nil || !strings.Contains(err.Error(), "network.max_resolved_addresses") {
			t.Errorf("%s: got %v, want a refusal that names the setting", in, err)
		}
	}
	// Not a whole number, or not the setting at all: refused as a file.
	for _, in := range []string{
		`{"network":{"max_resolved_addresses":"8"}}`,
		`{"network":{"max_resolved_addresses":1.5}}`,
		`{"network":{"max_resolved_addresses":null,"max_resolved_address":8}}`,
	} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("%s was accepted", in)
		}
	}
	// A Settings built in code cannot skip the check either.
	s := Default()
	s.Network.MaxResolvedAddresses = 0
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "network.max_resolved_addresses") {
		t.Fatalf("got %v", err)
	}
}

func TestEnumDefaultsAndPartialOverride(t *testing.T) {
	d := Default().Enum
	if d.MaxHosts != 200 || d.Concurrency != 4 || len(d.LivenessPorts) != 2 || d.LivenessPorts[0] != 443 || d.LivenessPorts[1] != 80 {
		t.Fatalf("documented default changed: %+v", d)
	}
	// Setting one field leaves the others at their defaults.
	s, err := Parse(strings.NewReader(`{"enum":{"max_hosts":10}}`))
	if err != nil {
		t.Fatal(err)
	}
	if s.Enum.MaxHosts != 10 || s.Enum.Concurrency != 4 || len(s.Enum.LivenessPorts) != 2 {
		t.Fatalf("override lost defaults: %+v", s.Enum)
	}
	// A list replaces the default list instead of adding to it, and keeps its order.
	s, err = Parse(strings.NewReader(`{"enum":{"liveness_ports":[8443,22]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Enum.LivenessPorts; len(got) != 2 || got[0] != 8443 || got[1] != 22 {
		t.Fatalf("liveness ports = %v", got)
	}
}

func TestEnumBoundsAreEnforcedAndNameTheSetting(t *testing.T) {
	for _, in := range []string{
		`{"enum":{"max_hosts":1}}`,
		`{"enum":{"max_hosts":5000}}`,
		`{"enum":{"concurrency":1}}`,
		`{"enum":{"concurrency":32}}`,
		`{"enum":{"liveness_ports":[80]}}`,
		`{"enum":{"liveness_ports":[21,22,25,80]}}`,
		`{"enum":{"liveness_ports":[]}}`,
		`{"enum":{"liveness_ports":null}}`,
	} {
		if _, err := Parse(strings.NewReader(in)); err != nil {
			t.Errorf("%s: %v", in, err)
		}
	}
	for in, setting := range map[string]string{
		`{"enum":{"max_hosts":0}}`:                      "enum.max_hosts",
		`{"enum":{"max_hosts":-5}}`:                     "enum.max_hosts",
		`{"enum":{"max_hosts":5001}}`:                   "enum.max_hosts",
		`{"enum":{"concurrency":0}}`:                    "enum.concurrency",
		`{"enum":{"concurrency":33}}`:                   "enum.concurrency",
		`{"enum":{"concurrency":-1}}`:                   "enum.concurrency",
		`{"enum":{"liveness_ports":[21,22,25,80,443]}}`: "enum.liveness_ports",
		`{"enum":{"liveness_ports":[80,80]}}`:           "enum.liveness_ports",
		`{"enum":{"liveness_ports":[0]}}`:               "enum.liveness_ports",
		`{"enum":{"liveness_ports":[70000]}}`:           "enum.liveness_ports",
	} {
		_, err := Parse(strings.NewReader(in))
		if err == nil || !strings.Contains(err.Error(), setting) {
			t.Errorf("%s: got %v, want a refusal that names %s", in, err, setting)
		}
	}
	// Not numbers, or not settings at all: refused as a file.
	for _, in := range []string{
		`{"enum":{"max_hosts":"10"}}`,
		`{"enum":{"concurrency":2.5}}`,
		`{"enum":{"liveness_ports":["443"]}}`,
		`{"enum":{"max_host":10}}`,
	} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("%s was accepted", in)
		}
	}
}

func TestALivenessPortMustBeOneAProbeMayUse(t *testing.T) {
	// 8080 is listed for checks, so it may be a liveness port; 9999 is not.
	if _, err := Parse(strings.NewReader(`{"enum":{"liveness_ports":[8080]}}`)); err != nil {
		t.Fatal(err)
	}
	_, err := Parse(strings.NewReader(`{"enum":{"liveness_ports":[443,9999]}}`))
	if err == nil || !strings.Contains(err.Error(), "enum.liveness_ports") || !strings.Contains(err.Error(), "9999") || !strings.Contains(err.Error(), "checks.ports") {
		t.Fatalf("got %v", err)
	}
	// An exposed-service port is probed to see whether it should not be
	// reachable. It does not stand in for "this name is live".
	_, err = Parse(strings.NewReader(`{"enum":{"liveness_ports":[3306]}}`))
	if err == nil || !strings.Contains(err.Error(), "3306") {
		t.Fatalf("an exposed port was accepted as a liveness port: %v", err)
	}
	// Taking a port out of checks.ports while the default liveness list still
	// names it is a mistake the operator is told about, not a silent change.
	_, err = Parse(strings.NewReader(`{"checks":{"ports":[443]}}`))
	if err == nil || !strings.Contains(err.Error(), "port 80") {
		t.Fatalf("got %v", err)
	}
	// Both together are fine.
	if _, err := Parse(strings.NewReader(`{"checks":{"ports":[443]},"enum":{"liveness_ports":[443],"service_ports":[443],"https_ports":[443],"http_ports":[]}}`)); err != nil {
		t.Fatal(err)
	}
}

func TestEnumSettingsBuiltInCodeCannotSkipTheChecks(t *testing.T) {
	for name, edit := range map[string]func(*Settings){
		"no hosts":           func(s *Settings) { s.Enum.MaxHosts = 0 },
		"too many hosts":     func(s *Settings) { s.Enum.MaxHosts = 1 << 20 },
		"no workers":         func(s *Settings) { s.Enum.Concurrency = 0 },
		"too many workers":   func(s *Settings) { s.Enum.Concurrency = 1000 },
		"too many ports":     func(s *Settings) { s.Enum.LivenessPorts = []int{21, 22, 25, 80, 443} },
		"a port not allowed": func(s *Settings) { s.Enum.LivenessPorts = []int{31337} },
	} {
		s := Default()
		edit(&s)
		if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "enum.") {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if MaxLivenessPorts != 4 {
		t.Errorf("MaxLivenessPorts = %d: the documented limit is four", MaxLivenessPorts)
	}
}

func TestAnEmptyLivenessListTurnsTheCheckOffSoProbingCanBeSwitchedOff(t *testing.T) {
	// Emptying checks.ports is how an operator says "probe nothing". It stays
	// possible, and the liveness list has to be emptied with it.
	_, err := Parse(strings.NewReader(`{"checks":{"ports":[],"exposed_ports":[]}}`))
	if err == nil || !strings.Contains(err.Error(), "enum.liveness_ports") {
		t.Fatalf("a liveness port with nothing to probe was accepted: %v", err)
	}
	s, err := Parse(strings.NewReader(`{"checks":{"ports":[],"exposed_ports":[]},"enum":{"liveness_ports":[],"service_ports":[],"https_ports":[],"http_ports":[]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Enum.LivenessPorts) != 0 || len(s.Enum.ServicePorts) != 0 || len(s.Enum.HTTPSPorts) != 0 || len(s.Enum.HTTPPorts) != 0 || len(s.Checks.Ports) != 0 {
		t.Fatalf("settings = %+v", s)
	}
	// The service list has to be emptied too: it does not fall back to anything.
	_, err = Parse(strings.NewReader(`{"checks":{"ports":[],"exposed_ports":[]},"enum":{"liveness_ports":[]}}`))
	if err == nil || !strings.Contains(err.Error(), "enum.service_ports") {
		t.Fatalf("a service port with nothing to probe was accepted: %v", err)
	}
}

func TestServiceSettingsDefaultsAndOverrides(t *testing.T) {
	d := Default().Enum
	if fmt.Sprint(d.ServicePorts) != "[21 22 25 80 443 465 587 993 995 8080 8443]" || d.MaxBannerChars != 200 || d.MaxCertNames != 16 {
		t.Fatalf("documented default changed: %+v", d)
	}
	// Every default service port is one the default probe list allows.
	for _, p := range d.ServicePorts {
		if !slices.Contains(Default().Checks.Ports, p) {
			t.Errorf("default service port %d is not in the default checks.ports", p)
		}
	}
	s, err := Parse(strings.NewReader(`{"enum":{"service_ports":[8443,22],"max_banner_chars":64}}`))
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(s.Enum.ServicePorts) != "[8443 22]" || s.Enum.MaxBannerChars != 64 || s.Enum.MaxCertNames != 16 {
		t.Fatalf("override = %+v: a list replaces the default, in the order written, and other fields keep theirs", s.Enum)
	}
}

func TestServiceSettingsBoundsAreEnforcedAndNameTheSetting(t *testing.T) {
	for _, in := range []string{
		`{"enum":{"service_ports":[]}}`,
		`{"enum":{"service_ports":null}}`,
		`{"enum":{"service_ports":[443]}}`,
		`{"enum":{"max_banner_chars":16}}`,
		`{"enum":{"max_banner_chars":1024}}`,
		`{"enum":{"max_cert_names":1}}`,
		`{"enum":{"max_cert_names":100}}`,
	} {
		if _, err := Parse(strings.NewReader(in)); err != nil {
			t.Errorf("%s: %v", in, err)
		}
	}
	for in, setting := range map[string]string{
		`{"enum":{"service_ports":[80,80]}}`:                                 "enum.service_ports",
		`{"enum":{"service_ports":[0]}}`:                                     "enum.service_ports",
		`{"enum":{"service_ports":[65536]}}`:                                 "enum.service_ports",
		`{"enum":{"service_ports":[3306]}}`:                                  "enum.service_ports", // an exposed-service port, not a checks port
		`{"enum":{"service_ports":[443,9999]}}`:                              "9999",
		`{"enum":{"max_banner_chars":15}}`:                                   "enum.max_banner_chars",
		`{"enum":{"max_banner_chars":1025}}`:                                 "enum.max_banner_chars",
		`{"enum":{"max_banner_chars":0}}`:                                    "enum.max_banner_chars",
		`{"enum":{"max_banner_chars":-1}}`:                                   "enum.max_banner_chars",
		`{"enum":{"max_cert_names":0}}`:                                      "enum.max_cert_names",
		`{"enum":{"max_cert_names":101}}`:                                    "enum.max_cert_names",
		`{"enum":{"max_cert_names":-3}}`:                                     "enum.max_cert_names",
		`{"checks":{"ports":[443]}}`:                                         "port 80", // the liveness list is judged first
		`{"checks":{"ports":[80,443,8443]},"enum":{"liveness_ports":[443]}}`: "enum.service_ports",
	} {
		_, err := Parse(strings.NewReader(in))
		if err == nil || !strings.Contains(err.Error(), setting) {
			t.Errorf("%s: got %v, want a refusal that names %s", in, err, setting)
		}
	}
	// Not numbers, or not settings: refused as a file.
	for _, in := range []string{
		`{"enum":{"service_ports":["443"]}}`,
		`{"enum":{"max_banner_chars":"200"}}`,
		`{"enum":{"max_cert_names":1.5}}`,
		`{"enum":{"service_port":[443]}}`,
	} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("%s was accepted", in)
		}
	}
}

func TestMoreThanSixteenServicePortsIsRefusedWhateverChecksPortsHolds(t *testing.T) {
	ports := make([]int, 0, MaxServicePorts+1)
	for p := 1000; len(ports) < MaxServicePorts+1; p++ {
		ports = append(ports, p)
	}
	s := Default()
	s.Checks.Ports = ports // every one of them is a probe port
	s.Enum.LivenessPorts = ports[:2]
	s.Enum.HTTPSPorts, s.Enum.HTTPPorts = ports[:1], ports[1:2]
	s.Enum.ServicePorts = ports
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "enum.service_ports") || !strings.Contains(err.Error(), "16") {
		t.Fatalf("got %v", err)
	}
	s.Enum.ServicePorts = ports[:MaxServicePorts]
	if err := s.Validate(); err != nil {
		t.Fatalf("exactly the limit was refused: %v", err)
	}
	if MaxServicePorts != 16 {
		t.Errorf("MaxServicePorts = %d: the documented limit is sixteen", MaxServicePorts)
	}
}

func TestServiceSettingsBuiltInCodeCannotSkipTheChecks(t *testing.T) {
	for name, edit := range map[string]func(*Settings){
		"a port not allowed":   func(s *Settings) { s.Enum.ServicePorts = []int{31337} },
		"a port twice":         func(s *Settings) { s.Enum.ServicePorts = []int{80, 80} },
		"no room for a banner": func(s *Settings) { s.Enum.MaxBannerChars = 0 },
		"a banner without end": func(s *Settings) { s.Enum.MaxBannerChars = 1 << 20 },
		"no certificate names": func(s *Settings) { s.Enum.MaxCertNames = 0 },
		"unbounded cert names": func(s *Settings) { s.Enum.MaxCertNames = 1 << 20 },
	} {
		s := Default()
		edit(&s)
		if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "enum.") {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestWebSettingsDefaultsAndOverrides(t *testing.T) {
	d := Default().Enum
	if fmt.Sprint(d.HTTPSPorts) != "[443 8443]" || fmt.Sprint(d.HTTPPorts) != "[80 8080]" || d.MaxHeaderChars != 512 {
		t.Fatalf("documented default changed: %+v", d)
	}
	for _, p := range append(slices.Clone(d.HTTPSPorts), d.HTTPPorts...) {
		if !slices.Contains(Default().Checks.Ports, p) {
			t.Errorf("default web port %d is not in the default checks.ports", p)
		}
	}
	s, err := Parse(strings.NewReader(`{"enum":{"https_ports":[8443,443],"http_ports":[80],"max_header_chars":2048}}`))
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(s.Enum.HTTPSPorts) != "[8443 443]" || fmt.Sprint(s.Enum.HTTPPorts) != "[80]" || s.Enum.MaxHeaderChars != 2048 {
		t.Fatalf("override = %+v: a list replaces the default, in the order written", s.Enum)
	}
	// One list changed leaves the other as it was.
	s, err = Parse(strings.NewReader(`{"enum":{"http_ports":[]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(s.Enum.HTTPSPorts) != "[443 8443]" || len(s.Enum.HTTPPorts) != 0 {
		t.Fatalf("override = %+v", s.Enum)
	}
}

func TestWebSettingsBoundsAreEnforcedAndNameTheSetting(t *testing.T) {
	for _, in := range []string{
		`{"enum":{"https_ports":[],"http_ports":[]}}`,
		`{"enum":{"https_ports":null,"http_ports":null}}`,
		`{"enum":{"https_ports":[443],"http_ports":[80]}}`,
		`{"enum":{"https_ports":[21,22,25,465,587,993,995,8443],"http_ports":[]}}`, // the eight of the limit
		`{"enum":{"max_header_chars":16}}`,
		`{"enum":{"max_header_chars":4096}}`,
	} {
		if _, err := Parse(strings.NewReader(in)); err != nil {
			t.Errorf("%s: %v", in, err)
		}
	}
	for in, setting := range map[string]string{
		`{"enum":{"https_ports":[443,443]}}`:                                            "enum.https_ports",
		`{"enum":{"http_ports":[80,80]}}`:                                               "enum.http_ports",
		`{"enum":{"https_ports":[0]}}`:                                                  "enum.https_ports",
		`{"enum":{"http_ports":[65536]}}`:                                               "enum.http_ports",
		`{"enum":{"https_ports":[3306]}}`:                                               "enum.https_ports", // an exposed-service port, not a checks port
		`{"enum":{"http_ports":[9999]}}`:                                                "9999",
		`{"enum":{"https_ports":[443],"http_ports":[443]}}`:                             "both",
		`{"enum":{"https_ports":[8443,80],"http_ports":[80]}}`:                          "port 80 is listed in both",
		`{"enum":{"https_ports":[21,22,25,465,587],"http_ports":[80,443,8080,8443]}}`:   "at most 8",
		`{"enum":{"max_header_chars":15}}`:                                              "enum.max_header_chars",
		`{"enum":{"max_header_chars":4097}}`:                                            "enum.max_header_chars",
		`{"enum":{"max_header_chars":0}}`:                                               "enum.max_header_chars",
		`{"enum":{"max_header_chars":-1}}`:                                              "enum.max_header_chars",
		`{"checks":{"ports":[443]},"enum":{"liveness_ports":[443],"service_ports":[]}}`: "enum.https_ports", // 8443 is no longer a probe port
	} {
		_, err := Parse(strings.NewReader(in))
		if err == nil || !strings.Contains(err.Error(), setting) {
			t.Errorf("%s: got %v, want a refusal that names %s", in, err, setting)
		}
	}
	for _, in := range []string{
		`{"enum":{"https_ports":["443"]}}`,
		`{"enum":{"http_ports":80}}`,
		`{"enum":{"max_header_chars":"512"}}`,
		`{"enum":{"max_header_chars":1.5}}`,
		`{"enum":{"http_port":[80]}}`,
	} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("%s was accepted", in)
		}
	}
	if MaxWebPorts != 8 {
		t.Errorf("MaxWebPorts = %d: the documented limit is eight", MaxWebPorts)
	}
}

func TestAnUnusableWebSettingFailsTheSameWayEveryTime(t *testing.T) {
	// Both lists are wrong; the file has to name the same one each time, not
	// whichever a map happened to yield first.
	for range 50 {
		_, err := Parse(strings.NewReader(`{"enum":{"https_ports":[9999],"http_ports":[9998]}}`))
		if err == nil || !strings.Contains(err.Error(), "enum.https_ports") {
			t.Fatalf("got %v", err)
		}
	}
}

func TestWebSettingsBuiltInCodeCannotSkipTheChecks(t *testing.T) {
	for name, edit := range map[string]func(*Settings){
		"a port not allowed":   func(s *Settings) { s.Enum.HTTPSPorts = []int{31337} },
		"a port twice":         func(s *Settings) { s.Enum.HTTPPorts = []int{80, 80} },
		"a port in both lists": func(s *Settings) { s.Enum.HTTPPorts = []int{443} },
		"too many ports": func(s *Settings) {
			s.Enum.HTTPSPorts = []int{21, 22, 25, 465, 587}
			s.Enum.HTTPPorts = []int{80, 8080, 993, 995}
		},
		"no room for a header": func(s *Settings) { s.Enum.MaxHeaderChars = 0 },
		"a header without end": func(s *Settings) { s.Enum.MaxHeaderChars = 1 << 20 },
		"a port out of range":  func(s *Settings) { s.Enum.HTTPSPorts = []int{70000} },
	} {
		s := Default()
		edit(&s)
		if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "enum.") {
			t.Errorf("%s: got %v", name, err)
		}
	}
}
