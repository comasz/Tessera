// Package settings loads the single settings file. Every rate limit, timeout,
// port list, tier default and threshold lives here with a documented default.
// Secrets never live in the file; they are read from the environment.
package settings

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/comasz/tessera/internal/authz"
)

// Duration is a time.Duration that is written as a string such as "10s".
type Duration time.Duration

// D returns the value as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

// MarshalText implements encoding.TextMarshaler.
func (d Duration) MarshalText() ([]byte, error) {
	return []byte(time.Duration(d).String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return fmt.Errorf("%q is not a duration: use a value such as \"10s\" or \"2m\"", b)
	}
	*d = Duration(v)
	return nil
}

// Settings is the full settings file.
type Settings struct {
	// Scope bounds how broad a warrant scope entry may be.
	Scope ScopeSettings `json:"scope"`
	// Network describes the network Tessera runs on.
	Network NetworkSettings `json:"network"`
	// RateLimit throttles outbound requests so a target is never flooded.
	RateLimit RateLimitSettings `json:"rate_limit"`
	// Timeouts bound every outbound operation.
	Timeouts TimeoutSettings `json:"timeouts"`
	// HTTP shapes the enforced HTTP client.
	HTTP HTTPSettings `json:"http"`
	// TCP shapes the raw TCP and TLS probes (banner reads and handshakes).
	TCP TCPSettings `json:"tcp"`
	// Discovery bounds what the passive collectors keep from a public source.
	Discovery DiscoverySettings `json:"discovery"`
	// Enum bounds an active-safe enumeration run: how many names it looks at, how
	// many at once, which ports tell it that a name is live and which ports it
	// reads services on.
	Enum EnumSettings `json:"enum"`
	// RunStore bounds the finished enumeration runs that are kept.
	RunStore RunStoreSettings `json:"run_store"`
	// Posture bounds what a posture check may report about a run.
	Posture PostureSettings `json:"posture"`
	// Checks holds check defaults and thresholds.
	Checks CheckSettings `json:"checks"`
}

// ScopeSettings are the scope-breadth limits.
type ScopeSettings struct {
	// MinIPv4Prefix is the shortest IPv4 CIDR prefix allowed (default 8).
	MinIPv4Prefix int `json:"min_ipv4_prefix"`
	// MinIPv6Prefix is the shortest IPv6 CIDR prefix allowed (default 32).
	MinIPv6Prefix int `json:"min_ipv6_prefix"`
}

// NetworkSettings describe the network Tessera runs on.
type NetworkSettings struct {
	// NAT64Prefixes lists the NAT64 prefixes the network's gateways use, written
	// as IPv6 prefixes of an RFC 6052 length (/32, /40, /48, /56, /64 or /96),
	// such as "2001:db8:64::/96". The default is none, and only the well-known
	// prefix 64:ff9b::/96 is recognised.
	//
	// List them if the network reaches IPv4 through a NAT64 gateway with a
	// prefix of its own. An address under a listed prefix is then judged by the
	// IPv4 address inside it, so a name in scope cannot lead the scanner to a
	// private or reserved address through the gateway. Listing a prefix only
	// makes the check stricter, with one exception: 64:ff9b:1::/48, the space
	// for NAT64 inside one network, is refused until a prefix inside it is
	// listed. A prefix must lie in 2000::/3 or 64:ff9b:1::/48, may not overlap
	// another listed prefix, and at most 16 may be listed.
	NAT64Prefixes []string `json:"nat64_prefixes"`
	// MaxResolvedAddresses caps how many addresses the report of one name lookup
	// holds (default 16, between 1 and 256). The whole answer is checked against
	// the warrant whatever its length; only the report is cut, in address order,
	// and marked as cut. A name in scope can be made to answer with a great many
	// addresses, and what the operator reads should not grow with it.
	MaxResolvedAddresses int `json:"max_resolved_addresses"`
}

// RateLimitSettings are request-rate ceilings.
type RateLimitSettings struct {
	// GlobalPerSecond is the most requests per second across all targets (default 20).
	GlobalPerSecond float64 `json:"global_per_second"`
	// PerHostPerSecond is the most requests per second to one host (default 2).
	PerHostPerSecond float64 `json:"per_host_per_second"`
	// PerAddressPerSecond is the most connections per second to one IP address
	// (default 2). Many host names can point at one address, so this holds the
	// machine behind them to a rate however many names reach it.
	PerAddressPerSecond float64 `json:"per_address_per_second"`
	// Burst is the most requests that may go out back to back, to one host, to
	// one address and across all targets, before the rates above apply
	// (default 2).
	Burst int `json:"burst"`
}

// TimeoutSettings bound outbound operations.
type TimeoutSettings struct {
	// Dial is the connection timeout (default 5s). It bounds a name lookup too,
	// whether the lookup comes before a connection or is asked for on its own.
	Dial Duration `json:"dial"`
	// TLSHandshake is the TLS handshake timeout (default 5s).
	TLSHandshake Duration `json:"tls_handshake"`
	// Request is the whole-request timeout (default 15s).
	Request Duration `json:"request"`
}

// HTTPSettings shape the enforced HTTP client. They bound what a remote server
// can make the client do: follow, read or hold on to.
type HTTPSettings struct {
	// UserAgent identifies the client to servers (default "Tessera"). It names
	// the product honestly and must not identify the operator.
	UserAgent string `json:"user_agent"`
	// MaxRedirects is how many redirects one request may follow (default 5).
	// 0 follows none and returns the redirect response itself.
	MaxRedirects int `json:"max_redirects"`
	// MaxBodyBytes caps how much of a response body is read (default 1048576,
	// which is 1 MiB). A longer body is cut and marked as truncated.
	MaxBodyBytes int64 `json:"max_body_bytes"`
	// MaxHeaderBytes caps the size of a response's headers (default 65536).
	MaxHeaderBytes int64 `json:"max_header_bytes"`
}

// TCPSettings shape the raw TCP and TLS probes. They bound what a remote server
// can make a probe read or wait for. Which ports a probe may connect to is set
// by Checks.Ports and Checks.ExposedPorts.
type TCPSettings struct {
	// MaxBannerBytes caps how much of a service banner is read (default 4096).
	// A server that sends more is cut off and the banner is marked truncated.
	MaxBannerBytes int `json:"max_banner_bytes"`
	// BannerTimeout is the longest a banner read waits for a server to speak
	// or to finish (default 3s). A server that stays silent gets an empty
	// banner, not an error. The whole-request timeout still applies on top.
	BannerTimeout Duration `json:"banner_timeout"`
	// TLSOffers lists the offers a TLS probe may make: the fixed questions "does
	// this server complete a handshake if the only thing offered is TLS 1.0?" and
	// so on (default: all of them, in the order of KnownTLSOffers). A name is a
	// kind of offer the transport owns; what an offer holds is fixed in code and
	// cannot be written here, and a name that is not on this list cannot be asked
	// about whatever a scanner wants. Each offer is one handshake, so this list is
	// also the most handshakes a scanner can spend on one port. An empty list
	// turns offers off. A name may be listed once.
	TLSOffers []string `json:"tls_offers"`
}

// DiscoverySettings bound what a passive collector accepts from a public
// source, so a hostile or very large answer cannot fill memory or the surface
// with names. The body size of the answer itself is capped by http.max_body_bytes.
type DiscoverySettings struct {
	// MaxRecords caps how many records of one answer are read (default 20000).
	// Records past the cap are not read and the result is marked truncated.
	MaxRecords int `json:"max_records"`
	// MaxCandidates caps how many distinct names one answer may add to the
	// surface (default 5000). Names past the cap are dropped and counted.
	MaxCandidates int `json:"max_candidates"`
	// Sources is the allow-list of third-party servers a passive collector may
	// ask: a source name mapped to the host name of its server (default none,
	// so nothing is asked until the operator lists a server). The names are the
	// ones in KnownSources, each of which stands for one fixed kind of question,
	// so the file says where to ask and never what. A host is a plain lower-case
	// DNS name, with no scheme, port, path or address in it, and is always
	// reached over HTTPS on port 443. The warrant must not cover it: a passive
	// lookup never contacts the target.
	Sources map[string]string `json:"sources"`
}

// SourceCertificateTransparency names a certificate transparency search: given
// a domain, which host names have had certificates issued under it.
const SourceCertificateTransparency = "certificate-transparency"

// SourcePassiveDNS names a passive DNS search: given a domain, the records a
// database of resolver answers holds for names below it, one JSON record per
// line.
const SourcePassiveDNS = "passive-dns"

// SourcePublicRecords names a public registration record: given a domain, the
// record a registry publishes for it, in the shape of an RDAP domain object.
const SourcePublicRecords = "public-records"

// KnownSources lists the source names discovery.sources accepts. A name is a
// kind of question the transport knows how to put to a server, so a name it
// does not know cannot be configured.
func KnownSources() []string {
	return []string{SourceCertificateTransparency, SourcePassiveDNS, SourcePublicRecords}
}

// The offers a TLS probe may make. Each is one handshake in which a client
// offers a fixed set of protocol versions and cipher suites and the server
// either completes it or does not. What each offer holds is written in the
// transport, which owns it; the settings only say which may be asked.
const (
	// TLSOffer10, TLSOffer11, TLSOffer12 and TLSOffer13 offer one protocol
	// version alone, with every cipher suite the client can offer for it.
	TLSOffer10 = "tls-1.0"
	TLSOffer11 = "tls-1.1"
	TLSOffer12 = "tls-1.2"
	TLSOffer13 = "tls-1.3"
	// TLSOfferRC4 offers only the suites that encrypt with RC4.
	TLSOfferRC4 = "suites-rc4"
	// TLSOffer3DES offers only the suites that encrypt with Triple DES.
	TLSOffer3DES = "suites-3des"
	// TLSOfferRSAKex offers only the suites whose key exchange is a secret
	// encrypted to the server's RSA key, which keep no forward secrecy.
	TLSOfferRSAKex = "suites-rsa-kex"
	// TLSOfferX25519MLKEM768 offers TLS 1.3 with one key exchange group and no
	// other: the hybrid of X25519 and ML-KEM-768, which keeps a connection's key
	// safe from an attacker who records it now and has a quantum computer later.
	// A server that completes the handshake has used that group.
	TLSOfferX25519MLKEM768 = "group-x25519mlkem768"
)

// KnownTLSOffers lists the offer names tcp.tls_offers accepts, in the order
// they are asked: the protocol versions from the oldest, then the weak suite
// families, then the key exchange group. The list is a copy.
func KnownTLSOffers() []string {
	return []string{TLSOffer10, TLSOffer11, TLSOffer12, TLSOffer13, TLSOfferRC4, TLSOffer3DES, TLSOfferRSAKex, TLSOfferX25519MLKEM768}
}

// EnumSettings bound an enumeration run. A run asks about names a warrant covers,
// and these limits say how many, how fast and how far: the transport's rate
// limits still apply on top, and every contact is still decided and recorded by
// the authorization engine.
type EnumSettings struct {
	// MaxHosts caps how many names one run looks at (default 200, between 1 and
	// 5000). In a liveness run the warrant's own host names come first, then the
	// names a passive source found, in name order; names past the cap are left
	// unchecked and counted. A service run takes the names found live, in the same
	// order, up to the same cap. Every name costs one lookup and at most one
	// connection attempt for each of LivenessPorts in a liveness run, in a service
	// run at most two for each of ServicePorts, and in a web run one request for
	// each of HTTPSPorts and HTTPPorts, so the cap bounds what one run does to the
	// network.
	MaxHosts int `json:"max_hosts"`
	// Concurrency is how many names are checked at the same time (default 4,
	// between 1 and 32). A silent server holds its slot until tcp.banner_timeout
	// passes, so a higher number makes a run shorter, not faster against any one
	// target: the rate limits hold however many names are in flight.
	Concurrency int `json:"concurrency"`
	// LivenessPorts are the ports tried, in this order, to see whether a name
	// answers (default 443 and 80). A name is tried on each until one accepts a
	// connection, and that is the last: nothing is sent, and a name that answers
	// on the first port is contacted once. At most four, each one of checks.ports,
	// so a liveness check cannot become a port sweep. An empty list turns the
	// liveness check off, which is what to do after emptying checks.ports.
	LivenessPorts []int `json:"liveness_ports"`
	// ServicePorts are the ports a service run reads on each name found live,
	// in this order (default the common ports: 21, 22, 25, 80, 443, 465, 587, 993,
	// 995, 8080 and 8443). On each port the run connects and listens; a server
	// that stays silent is then asked for a TLS handshake. At most sixteen, each
	// one of checks.ports and none listed twice, so a service run cannot become a
	// port sweep. An empty list turns service detection off, which is what to do
	// after emptying checks.ports.
	ServicePorts []int `json:"service_ports"`
	// MaxBannerChars caps how much of what a server said first is kept, as text
	// (default 200, between 16 and 1024). The text is printable ASCII on one line,
	// with every run of other bytes replaced by one dot; what is past the cap is
	// dropped and the cut is marked. The read itself is bounded by
	// tcp.max_banner_bytes.
	MaxBannerChars int `json:"max_banner_chars"`
	// MaxCertNames caps how many of the names a certificate lists are kept for a
	// service (default 16, between 1 and 100). The count of all of them is kept
	// too, so a cut shows.
	MaxCertNames int `json:"max_cert_names"`
	// HTTPSPorts and HTTPPorts are the ports a web run asks for the front page of
	// each name found live, over TLS and in plain HTTP (default 443 and 8443 for
	// TLS, 80 and 8080 for plain HTTP). A run asks https first, in the order
	// written, then http in the order written, with one GET of / on each and no
	// more. At most eight ports in all, each one of checks.ports and none listed
	// twice or in both lists, so a web run cannot become a port sweep. Both lists
	// empty turn the web run off, which is what to do after emptying checks.ports.
	HTTPSPorts []int `json:"https_ports"`
	HTTPPorts  []int `json:"http_ports"`
	// MaxHeaderChars caps how much of one response header is kept, as text
	// (default 512, between 16 and 4096). The text is printable ASCII on one line;
	// what is past the cap is dropped and the cut is marked. The size of the whole
	// header block is bounded by http.max_header_bytes.
	MaxHeaderChars int `json:"max_header_chars"`
}

// RunStoreSettings bound the store of finished enumeration runs. A run record
// is read back as untrusted input, so what is stored and how big one record may
// be are both limited here and not left to the size of the disk.
type RunStoreSettings struct {
	// MaxRuns caps how many finished runs the store holds (default 200, between 1
	// and 10000). A run that would be one more is not stored: nothing is deleted to
	// make room, because a run record is evidence of what was found at a time. The
	// error says so, and the operator raises the limit or moves old records out.
	MaxRuns int `json:"max_runs"`
	// MaxRunBytes caps the size of one stored run record, as it is written (default
	// 16 MiB, between 64 KiB and 256 MiB). A bigger record is not stored, and a
	// file bigger than this is not read back. A default run (200 names, eleven
	// ports) is a few megabytes at most; a run over many more names, or with the
	// limits on kept text at their highest, needs this raised.
	MaxRunBytes int `json:"max_run_bytes"`
}

// PostureSettings bound what a posture check reports. A check reads a finished
// run and returns observations; these limits keep one that is wrong, or one
// that meets a very large run, from filling the report and the screens with
// text. The text of an observation's title and detail is fixed in size by the
// code, because Tessera writes it; these bound what is copied from a run into
// the evidence.
type PostureSettings struct {
	// MaxObservations caps how many observations one check keeps for one run
	// (default 1000, between 1 and 10000). The observations are put in order (by
	// name, then port, then title) and the first ones are kept; the report says how
	// many were left out, so a cut is never read as a clean result.
	MaxObservations int `json:"max_observations"`
	// MaxEvidence caps how many facts one observation may cite (default 8, between 1
	// and 32). An observation with more is a mistake in the check, and the whole
	// output of that check is refused.
	MaxEvidence int `json:"max_evidence"`
	// MaxFactChars caps the text of one fact's value (default 512, between 16 and
	// 4096; 4096 is the most a run keeps of a header, so any value read from a run
	// fits). A longer value is a mistake in the check, and the whole output of that
	// check is refused.
	MaxFactChars int `json:"max_fact_chars"`
}

// CheckSettings are check defaults and thresholds.
type CheckSettings struct {
	// DefaultTier is the tier a new run starts at (default "passive").
	// "intrusive" is not accepted here: it needs a warrant and a per-run approval.
	DefaultTier string `json:"default_tier"`
	// Ports are the common ports probed by active-safe enumeration. Together
	// with ExposedPorts they are the only ports a raw TCP or TLS probe will
	// connect to, so a probe cannot sweep ports the operator never listed.
	Ports []int `json:"ports"`
	// CertExpiryWarnDays flags certificates expiring within this many days
	// (default 30; between 1 and 3650, which is ten years, so that the count of
	// days is always a duration that can be added to a date).
	CertExpiryWarnDays int `json:"cert_expiry_warn_days"`
	// HSTSMinAgeSeconds is the shortest Strict-Transport-Security max-age the
	// security header check accepts, in seconds (default 15552000, which is 180
	// days; between 1 and 63072000, which is two years). A header with a shorter
	// max-age is reported as weak, because a browser forgets the rule too soon to
	// protect a visitor who comes back after a few months.
	HSTSMinAgeSeconds int `json:"hsts_min_age_seconds"`
	// ExposedPorts are ports that should not be reachable from outside. They
	// are probed to see whether they are, so they are allowed to probes too.
	ExposedPorts []int `json:"exposed_ports"`
}

// Default returns the documented defaults.
func Default() Settings {
	lim := authz.DefaultLimits()
	return Settings{
		Scope:   ScopeSettings{MinIPv4Prefix: lim.MinIPv4Prefix, MinIPv6Prefix: lim.MinIPv6Prefix},
		Network: NetworkSettings{MaxResolvedAddresses: 16},
		RateLimit: RateLimitSettings{
			GlobalPerSecond:     20,
			PerHostPerSecond:    2,
			PerAddressPerSecond: 2,
			Burst:               2,
		},
		Timeouts: TimeoutSettings{
			Dial:         Duration(5 * time.Second),
			TLSHandshake: Duration(5 * time.Second),
			Request:      Duration(15 * time.Second),
		},
		HTTP: HTTPSettings{
			UserAgent:      "Tessera",
			MaxRedirects:   5,
			MaxBodyBytes:   1 << 20,
			MaxHeaderBytes: 1 << 16,
		},
		TCP: TCPSettings{
			MaxBannerBytes: 4096,
			BannerTimeout:  Duration(3 * time.Second),
			TLSOffers:      KnownTLSOffers(),
		},
		Discovery: DiscoverySettings{
			MaxRecords:    20000,
			MaxCandidates: 5000,
		},
		Enum: EnumSettings{
			MaxHosts:       200,
			Concurrency:    4,
			LivenessPorts:  []int{443, 80},
			ServicePorts:   []int{21, 22, 25, 80, 443, 465, 587, 993, 995, 8080, 8443},
			MaxBannerChars: 200,
			MaxCertNames:   16,
			HTTPSPorts:     []int{443, 8443},
			HTTPPorts:      []int{80, 8080},
			MaxHeaderChars: 512,
		},
		RunStore: RunStoreSettings{MaxRuns: 200, MaxRunBytes: 16 << 20},
		Posture:  PostureSettings{MaxObservations: 1000, MaxEvidence: 8, MaxFactChars: 512},
		Checks: CheckSettings{
			DefaultTier:        authz.TierPassive.String(),
			Ports:              []int{21, 22, 25, 80, 443, 465, 587, 993, 995, 8080, 8443},
			CertExpiryWarnDays: 30,
			HSTSMinAgeSeconds:  15552000,
			ExposedPorts:       []int{21, 23, 445, 3306, 3389, 5432, 6379, 9200, 27017},
		},
	}
}

// Parse reads settings from r. Fields that are absent keep their defaults,
// unknown fields are refused so a typo cannot silently fall back to a default,
// and the result is validated.
func Parse(r io.Reader) (Settings, error) {
	s := Default()
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		if errors.Is(err, io.EOF) {
			return s, s.Validate()
		}
		return Settings{}, fmt.Errorf("settings file is not valid: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Settings{}, errors.New("settings file is not valid: unexpected content after the settings object")
	}
	if err := s.Validate(); err != nil {
		return Settings{}, err
	}
	return s, nil
}

// Load reads the settings file at path. An empty path returns the defaults.
func Load(path string) (Settings, error) {
	if path == "" {
		return Default(), nil
	}
	b, err := os.ReadFile(path) //nolint:gosec // operator-supplied settings path
	if err != nil {
		return Settings{}, fmt.Errorf("cannot read settings file: %w", err)
	}
	return Parse(bytes.NewReader(b))
}

// Validate checks that every value is usable and safe.
func (s Settings) Validate() error {
	if s.Scope.MinIPv4Prefix < 1 || s.Scope.MinIPv4Prefix > 32 {
		return errors.New("scope.min_ipv4_prefix must be between 1 and 32")
	}
	if s.Scope.MinIPv6Prefix < 1 || s.Scope.MinIPv6Prefix > 128 {
		return errors.New("scope.min_ipv6_prefix must be between 1 and 128")
	}
	if _, err := authz.ParseNAT64Prefixes(s.Network.NAT64Prefixes); err != nil {
		return fmt.Errorf("network.nat64_prefixes: %w", err)
	}
	if n := s.Network.MaxResolvedAddresses; n < minResolvedAddresses || n > maxResolvedAddresses {
		return fmt.Errorf("network.max_resolved_addresses must be between %d and %d", minResolvedAddresses, maxResolvedAddresses)
	}
	rl := s.RateLimit
	switch {
	case math.IsNaN(rl.GlobalPerSecond) || math.IsInf(rl.GlobalPerSecond, 0) ||
		math.IsNaN(rl.PerHostPerSecond) || math.IsInf(rl.PerHostPerSecond, 0) ||
		math.IsNaN(rl.PerAddressPerSecond) || math.IsInf(rl.PerAddressPerSecond, 0):
		return errors.New("rate_limit rates must be finite numbers")
	case rl.GlobalPerSecond <= 0:
		return errors.New("rate_limit.global_per_second must be greater than 0")
	case rl.PerHostPerSecond <= 0:
		return errors.New("rate_limit.per_host_per_second must be greater than 0")
	case rl.PerHostPerSecond > rl.GlobalPerSecond:
		return errors.New("rate_limit.per_host_per_second cannot exceed rate_limit.global_per_second")
	case rl.PerAddressPerSecond <= 0:
		return errors.New("rate_limit.per_address_per_second must be greater than 0")
	case rl.PerAddressPerSecond > rl.GlobalPerSecond:
		return errors.New("rate_limit.per_address_per_second cannot exceed rate_limit.global_per_second")
	case rl.Burst < 1:
		return errors.New("rate_limit.burst must be at least 1")
	}
	for name, d := range map[string]Duration{
		"timeouts.dial": s.Timeouts.Dial, "timeouts.tls_handshake": s.Timeouts.TLSHandshake,
		"timeouts.request": s.Timeouts.Request,
	} {
		if d <= 0 {
			return fmt.Errorf("%s must be greater than 0", name)
		}
	}
	if err := s.HTTP.validate(); err != nil {
		return err
	}
	if err := s.TCP.validate(); err != nil {
		return err
	}
	if err := s.Discovery.validate(); err != nil {
		return err
	}
	if err := s.Enum.validate(s.Checks.Ports); err != nil {
		return err
	}
	if err := s.RunStore.validate(); err != nil {
		return err
	}
	if err := s.Posture.validate(); err != nil {
		return err
	}
	t, err := authz.ParseTier(s.Checks.DefaultTier)
	if err != nil {
		return fmt.Errorf("checks.default_tier: %w", err)
	}
	if t >= authz.TierIntrusive {
		return errors.New("checks.default_tier cannot be intrusive: intrusive checks need a warrant that permits them and a per-run approval")
	}
	if s.Checks.CertExpiryWarnDays < minCertWarnDays || s.Checks.CertExpiryWarnDays > MaxCertWarnDays {
		return fmt.Errorf("checks.cert_expiry_warn_days must be between %d and %d", minCertWarnDays, MaxCertWarnDays)
	}
	if s.Checks.HSTSMinAgeSeconds < minHSTSMaxAge || s.Checks.HSTSMinAgeSeconds > maxHSTSMaxAge {
		return fmt.Errorf("checks.hsts_min_age_seconds must be between %d and %d", minHSTSMaxAge, maxHSTSMaxAge)
	}
	if err := checkPorts("checks.ports", s.Checks.Ports); err != nil {
		return err
	}
	return checkPorts("checks.exposed_ports", s.Checks.ExposedPorts)
}

// Bounds for checks.cert_expiry_warn_days: at least one day, and no more than ten
// years. MaxCertWarnDays is exported so that a check built from the setting can
// hold itself to the same ceiling.
const (
	minCertWarnDays = 1
	MaxCertWarnDays = 3650
)

// Bounds for checks.hsts_min_age_seconds: at least one second, and no more than
// two years, the longest a browser is asked to remember a site.
const (
	minHSTSMaxAge = 1
	maxHSTSMaxAge = 63072000
)

// Bounds for how many addresses one name lookup reports.
const (
	minResolvedAddresses = 1
	maxResolvedAddresses = 256
)

// Bounds for the HTTP settings. They keep a typo from turning a limit into "no
// limit" or into something that cannot work.
const (
	maxUserAgentLen     = 200
	maxRedirectsCeiling = 20
	minBodyBytes        = 1 << 10
	maxBodyBytesCeiling = 64 << 20
	minHeaderBytes      = 1 << 10
	maxHeaderCeiling    = 1 << 20
)

func (h HTTPSettings) validate() error {
	if h.UserAgent == "" || len(h.UserAgent) > maxUserAgentLen {
		return fmt.Errorf("http.user_agent must be between 1 and %d characters", maxUserAgentLen)
	}
	for i := 0; i < len(h.UserAgent); i++ {
		if c := h.UserAgent[i]; c < 0x20 || c > 0x7e {
			return errors.New("http.user_agent may only contain printable ASCII characters")
		}
	}
	if h.MaxRedirects < 0 || h.MaxRedirects > maxRedirectsCeiling {
		return fmt.Errorf("http.max_redirects must be between 0 and %d", maxRedirectsCeiling)
	}
	if h.MaxBodyBytes < minBodyBytes || h.MaxBodyBytes > maxBodyBytesCeiling {
		return fmt.Errorf("http.max_body_bytes must be between %d and %d", minBodyBytes, maxBodyBytesCeiling)
	}
	if h.MaxHeaderBytes < minHeaderBytes || h.MaxHeaderBytes > maxHeaderCeiling {
		return fmt.Errorf("http.max_header_bytes must be between %d and %d", minHeaderBytes, maxHeaderCeiling)
	}
	return nil
}

// Bounds for the TCP settings, for the same reason as the HTTP ones.
const (
	minBannerBytes   = 16
	maxBannerCeiling = 1 << 20
	maxBannerTimeout = time.Minute
)

func (t TCPSettings) validate() error {
	if t.MaxBannerBytes < minBannerBytes || t.MaxBannerBytes > maxBannerCeiling {
		return fmt.Errorf("tcp.max_banner_bytes must be between %d and %d", minBannerBytes, maxBannerCeiling)
	}
	if t.BannerTimeout <= 0 || t.BannerTimeout.D() > maxBannerTimeout {
		return fmt.Errorf("tcp.banner_timeout must be greater than 0 and at most %s", maxBannerTimeout)
	}
	seen := make(map[string]bool, len(t.TLSOffers))
	for _, name := range t.TLSOffers {
		switch {
		case !slices.Contains(KnownTLSOffers(), name):
			return fmt.Errorf("tcp.tls_offers: %q is not an offer Tessera knows; the names are %s", name, strings.Join(KnownTLSOffers(), ", "))
		case seen[name]:
			return fmt.Errorf("tcp.tls_offers: %q is listed twice", name)
		}
		seen[name] = true
	}
	return nil
}

// Bounds for the discovery settings.
const (
	minDiscoveryCount = 1
	maxDiscoveryCount = 1_000_000
)

func (d DiscoverySettings) validate() error {
	for name, n := range map[string]int{
		"discovery.max_records": d.MaxRecords, "discovery.max_candidates": d.MaxCandidates,
	} {
		if n < minDiscoveryCount || n > maxDiscoveryCount {
			return fmt.Errorf("%s must be between %d and %d", name, minDiscoveryCount, maxDiscoveryCount)
		}
	}
	// Sorted, so the same file always fails with the same message.
	names := make([]string, 0, len(d.Sources))
	for name := range d.Sources {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !slices.Contains(KnownSources(), name) {
			return fmt.Errorf("discovery.sources: %q is not a source Tessera knows; the names are %s", name, strings.Join(KnownSources(), ", "))
		}
		if err := validSourceHost(d.Sources[name]); err != nil {
			return fmt.Errorf("discovery.sources.%s: %w", name, err)
		}
	}
	return nil
}

// Bounds for the enumeration settings. MaxLivenessPorts is exported because the
// enum package holds a run to it as well, so the two cannot drift apart.
const (
	minEnumHosts = 1
	maxEnumHosts = 5000
	minEnumConc  = 1
	maxEnumConc  = 32
	// MaxLivenessPorts is the most ports a liveness run may try on one name.
	MaxLivenessPorts = 4
	// MaxServicePorts is the most ports a service run may read on one name.
	MaxServicePorts = 16
	// MaxWebPorts is the most ports, over TLS and in plain HTTP together, a web run
	// may ask for a front page on one name.
	MaxWebPorts = 8

	minBannerChars = 16
	maxBannerChars = 1024
	minCertNames   = 1
	maxCertNames   = 100
	minHeaderText  = 16
	maxHeaderText  = 4096
)

// validate checks the enumeration settings against the ports the operator
// listed for checks, which are the only ones a probe may connect to.
func (e EnumSettings) validate(allowed []int) error {
	if e.MaxHosts < minEnumHosts || e.MaxHosts > maxEnumHosts {
		return fmt.Errorf("enum.max_hosts must be between %d and %d", minEnumHosts, maxEnumHosts)
	}
	if e.Concurrency < minEnumConc || e.Concurrency > maxEnumConc {
		return fmt.Errorf("enum.concurrency must be between %d and %d", minEnumConc, maxEnumConc)
	}
	// An empty list is allowed and turns the liveness check off, so that probing
	// can still be switched off altogether by emptying checks.ports.
	if n := len(e.LivenessPorts); n > MaxLivenessPorts {
		return fmt.Errorf("enum.liveness_ports must list at most %d ports", MaxLivenessPorts)
	}
	if err := checkPorts("enum.liveness_ports", e.LivenessPorts); err != nil {
		return err
	}
	for _, p := range e.LivenessPorts {
		if !slices.Contains(allowed, p) {
			return fmt.Errorf("enum.liveness_ports: port %d is not in checks.ports, which lists the ports a probe may connect to", p)
		}
	}
	// The same holds for the service ports: a list, in the order the operator
	// wrote, of ports that probing was already allowed to use, and empty means off.
	if n := len(e.ServicePorts); n > MaxServicePorts {
		return fmt.Errorf("enum.service_ports must list at most %d ports", MaxServicePorts)
	}
	if err := checkPorts("enum.service_ports", e.ServicePorts); err != nil {
		return err
	}
	for _, p := range e.ServicePorts {
		if !slices.Contains(allowed, p) {
			return fmt.Errorf("enum.service_ports: port %d is not in checks.ports, which lists the ports a probe may connect to", p)
		}
	}
	if e.MaxBannerChars < minBannerChars || e.MaxBannerChars > maxBannerChars {
		return fmt.Errorf("enum.max_banner_chars must be between %d and %d", minBannerChars, maxBannerChars)
	}
	if e.MaxCertNames < minCertNames || e.MaxCertNames > maxCertNames {
		return fmt.Errorf("enum.max_cert_names must be between %d and %d", minCertNames, maxCertNames)
	}
	// The web ports are two lists that together are held to the same rules as one:
	// ports that probing was already allowed to use, none twice (not even once in
	// each list, since a port is asked for with one scheme), and empty means off.
	if n := len(e.HTTPSPorts) + len(e.HTTPPorts); n > MaxWebPorts {
		return fmt.Errorf("enum.https_ports and enum.http_ports must list at most %d ports between them", MaxWebPorts)
	}
	// In a fixed order, so the same file always fails with the same message.
	for _, l := range []struct {
		name  string
		ports []int
	}{{"enum.https_ports", e.HTTPSPorts}, {"enum.http_ports", e.HTTPPorts}} {
		if err := checkPorts(l.name, l.ports); err != nil {
			return err
		}
		for _, p := range l.ports {
			if !slices.Contains(allowed, p) {
				return fmt.Errorf("%s: port %d is not in checks.ports, which lists the ports a probe may connect to", l.name, p)
			}
		}
	}
	for _, p := range e.HTTPSPorts {
		if slices.Contains(e.HTTPPorts, p) {
			return fmt.Errorf("enum.https_ports and enum.http_ports: port %d is listed in both, and a port is asked for with one scheme", p)
		}
	}
	if e.MaxHeaderChars < minHeaderText || e.MaxHeaderChars > maxHeaderText {
		return fmt.Errorf("enum.max_header_chars must be between %d and %d", minHeaderText, maxHeaderText)
	}
	return nil
}

// Bounds for the run store.
const (
	minStoredRuns     = 1
	maxStoredRuns     = 10000
	minStoredRunBytes = 64 << 10
	maxStoredRunBytes = 256 << 20
)

func (r RunStoreSettings) validate() error {
	if r.MaxRuns < minStoredRuns || r.MaxRuns > maxStoredRuns {
		return fmt.Errorf("run_store.max_runs must be between %d and %d", minStoredRuns, maxStoredRuns)
	}
	if r.MaxRunBytes < minStoredRunBytes || r.MaxRunBytes > maxStoredRunBytes {
		return fmt.Errorf("run_store.max_run_bytes must be between %d and %d", minStoredRunBytes, maxStoredRunBytes)
	}
	return nil
}

// Bounds for the posture settings. The fact text ceiling is the header text
// ceiling: a fact may quote a value a run kept, and no run keeps more.
const (
	minObservations = 1
	maxObservations = 10000
	minEvidence     = 1
	maxEvidence     = 32
	minFactChars    = 16
	maxFactChars    = maxHeaderText
)

func (p PostureSettings) validate() error {
	if p.MaxObservations < minObservations || p.MaxObservations > maxObservations {
		return fmt.Errorf("posture.max_observations must be between %d and %d", minObservations, maxObservations)
	}
	if p.MaxEvidence < minEvidence || p.MaxEvidence > maxEvidence {
		return fmt.Errorf("posture.max_evidence must be between %d and %d", minEvidence, maxEvidence)
	}
	if p.MaxFactChars < minFactChars || p.MaxFactChars > maxFactChars {
		return fmt.Errorf("posture.max_fact_chars must be between %d and %d", minFactChars, maxFactChars)
	}
	return nil
}

// Ceilings are the largest values the settings accept for the limits that bound
// what an enumeration run keeps. A record of a run is checked against these when
// it is read back, and not against the limits in force at that moment: the
// operator may lower a limit after a run was made, and a record that was valid
// when it was written must stay readable. Nothing larger than a ceiling can have
// been made under any valid settings.
type Ceilings struct {
	// Hosts is the most names one step of a run looks at (enum.max_hosts).
	Hosts int
	// LivenessPorts, ServicePorts and WebPorts are the most ports one step asks
	// about on a name.
	LivenessPorts, ServicePorts, WebPorts int
	// ResolvedAddresses is the most addresses one lookup reports
	// (network.max_resolved_addresses).
	ResolvedAddresses int
	// BannerBytes is the most bytes read from a banner (tcp.max_banner_bytes).
	BannerBytes int
	// BannerChars, CertNames and HeaderChars are the most characters of banner
	// text, certificate names and header text a run keeps (enum.max_banner_chars,
	// enum.max_cert_names, enum.max_header_chars).
	BannerChars, CertNames, HeaderChars int
}

// EnumCeilings returns the largest values the settings accept for the limits
// that bound what a run keeps.
func EnumCeilings() Ceilings {
	return Ceilings{
		Hosts:             maxEnumHosts,
		LivenessPorts:     MaxLivenessPorts,
		ServicePorts:      MaxServicePorts,
		WebPorts:          MaxWebPorts,
		ResolvedAddresses: maxResolvedAddresses,
		BannerBytes:       maxBannerCeiling,
		BannerChars:       maxBannerChars,
		CertNames:         maxCertNames,
		HeaderChars:       maxHeaderText,
	}
}

// validSourceHost accepts a plain, lower-case DNS host name and nothing else.
// The host is where a request goes, so it has to be exactly one name: no
// address (an address would skip the name checks), no port, scheme, path,
// credentials or spaces, and no spelling that two parsers could read two ways.
func validSourceHost(h string) error {
	switch {
	case h == "":
		return errors.New("name the host of the server")
	case len(h) > 253:
		return errors.New("the host name is too long")
	case h != strings.ToLower(h):
		return errors.New("write the host name in lower case")
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return errors.New("a source is reached by host name, not by IP address")
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return errors.New("the host must be a full domain name such as ct.example.net")
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("%q is not a host name (empty or over-long label, or a label that starts or ends with a hyphen; no trailing dot)", h)
		}
		for i := 0; i < len(label); i++ {
			if c := label[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return fmt.Errorf("%q is not a plain host name: use only lower-case ASCII letters, digits and hyphens (punycode for other scripts), with no scheme, port, path or credentials", h)
			}
		}
	}
	if last := labels[len(labels)-1][0]; last < 'a' || last > 'z' {
		return fmt.Errorf("%q does not end in a name: its last label must start with a letter", h)
	}
	return nil
}

func checkPorts(name string, ports []int) error {
	seen := map[int]bool{}
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return fmt.Errorf("%s: %d is not a valid port (1-65535)", name, p)
		}
		if seen[p] {
			return fmt.Errorf("%s: port %d is listed twice", name, p)
		}
		seen[p] = true
	}
	return nil
}

// AuthzLimits returns the scope limits for authz.
func (s Settings) AuthzLimits() authz.Limits {
	return authz.Limits{MinIPv4Prefix: s.Scope.MinIPv4Prefix, MinIPv6Prefix: s.Scope.MinIPv6Prefix}
}

// NAT64Prefixes returns the NAT64 prefixes the settings declare. The engine must
// be built with them (authz.WithNAT64Prefixes) for them to count, and the
// transport refuses an engine that was not.
func (s Settings) NAT64Prefixes() (authz.NAT64Prefixes, error) {
	return authz.ParseNAT64Prefixes(s.Network.NAT64Prefixes)
}

// DefaultTier returns the validated default tier.
func (s Settings) DefaultTier() (authz.Tier, error) { return authz.ParseTier(s.Checks.DefaultTier) }

// Secrets are read only from the environment, never from the settings file.
type Secrets struct {
	VulnFeedKey string
	AIKey       string
}

// SecretsFromEnv reads secrets using getenv (os.Getenv in production).
func SecretsFromEnv(getenv func(string) string) Secrets {
	return Secrets{
		VulnFeedKey: getenv("TESSERA_VULN_FEED_KEY"),
		AIKey:       getenv("TESSERA_AI_KEY"),
	}
}

// String hides secret values so a Secrets value is safe to log.
func (s Secrets) String() string {
	mask := func(v string) string {
		if v == "" {
			return "unset"
		}
		return "set"
	}
	return fmt.Sprintf("vuln_feed_key=%s ai_key=%s", mask(s.VulnFeedKey), mask(s.AIKey))
}
