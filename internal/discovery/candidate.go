package discovery

import (
	"errors"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"
)

// Source says where a candidate came from.
type Source string

// The passive sources.
const (
	// SourceCT is a certificate transparency log or an aggregator of them.
	SourceCT Source = "certificate-transparency"
	// SourcePassiveDNS is a passive DNS service: a database of answers that
	// resolvers saw, kept by somebody other than the target.
	SourcePassiveDNS Source = "passive-dns"
	// SourcePublicRecords is a public registration record for the domain, as a
	// registry publishes it over RDAP.
	SourcePublicRecords Source = "public-records"
)

// Known reports whether s is one of the sources above. Text that claims some
// other source is not believed: it is left out where candidates are merged and
// where they are handed to the enumeration step.
func (s Source) Known() bool {
	switch s {
	case SourceCT, SourcePassiveDNS, SourcePublicRecords:
		return true
	}
	return false
}

// Status says how far a candidate has been confirmed.
type Status string

// StatusUnverified is the only status a passive source can produce. Only an
// active-safe check, run under a warrant that covers the name, can find out more,
// and what it finds is kept outside this package as a fact about the name (see
// enum.Host). A candidate is never changed by it and stays unverified.
const StatusUnverified Status = "unverified"

// Candidate is a name a public source says exists. It is a lead, not a fact.
type Candidate struct {
	// Name is the host name in lower case, ASCII or punycode, without a
	// trailing dot.
	Name string
	// Source is where the name was published. A parser sets it. Merge clears
	// it and fills Sources instead, because a merged name may have been
	// published by several sources.
	Source Source
	// Sources lists every source that named the host, sorted and without
	// repeats. It is empty on a parser's own result and set by Merge.
	Sources []Source
	// InScope is set by Merge when the warrant scope it was given permits the
	// name. It only tells the operator what could ever be checked: a
	// candidate is never added to a scope, and nothing is contacted because
	// of this mark.
	InScope bool
	// Status is always StatusUnverified for a passive source.
	Status Status
	// Certificates is how many certificates in the answer name this host.
	Certificates int
	// Latest describes the newest certificate (by start of validity) that
	// names this host. Fields the source did not give are zero.
	Latest CertEvidence
	// Observations is how many passive DNS records in the answer name this
	// host.
	Observations int
	// DNS is what those records show. It is empty for a candidate that came
	// from certificate transparency.
	DNS DNSEvidence
	// Registry is what a registration record shows. It is empty for a
	// candidate that came from another kind of source.
	Registry RegistryEvidence
}

// RegistryEvidence is what a registration record shows about a name. Only
// roles are kept: the people and organisations a record lists, their contact
// details and the addresses it gives for name servers are never read.
type RegistryEvidence struct {
	// Roles says how the record names the host, sorted: "registered domain"
	// for the domain the record is about and "name server" for a server it
	// lists as serving the domain.
	Roles []string
}

// DNSEvidence is what passive DNS records show about a name. It never holds
// an address: the addresses a third party saw are not shown as facts about the
// target, and nothing in this package resolves or contacts them.
type DNSEvidence struct {
	// FirstSeen and LastSeen bound when the source saw the name, in UTC. They
	// are zero when the source gave no usable time.
	FirstSeen, LastSeen time.Time
	// Roles says how records named the host, sorted: the record types that
	// carry it as their owner ("A", "AAAA", "CNAME") and the types that point
	// at it ("CNAME target", "MX target", "NS target").
	Roles []string
}

// CertEvidence is what a certificate record shows about a name. It is shown to
// the operator as evidence, so every text field is cleaned and bounded.
type CertEvidence struct {
	// Issuer is the issuer as the source printed it.
	Issuer string
	// NotBefore and NotAfter bound the certificate's validity, in UTC.
	NotBefore, NotAfter time.Time
}

// Limits on a host name, fixed by DNS.
const (
	maxNameLen  = 253
	maxLabelLen = 63
	maxTextLen  = 200
)

var errNotName = errors.New("not a valid host name")

// normalizeName lower-cases and validates a host name. It accepts only ASCII
// letters, digits and hyphens (punycode for international names), so what a
// public source publishes cannot carry control characters, spaces, ports,
// paths or look-alike Unicode into the surface. An IP address is not a name.
func normalizeName(s string) (string, error) {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if s == "" || len(s) > maxNameLen {
		return "", errNotName
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", errNotName
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > maxLabelLen || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errNotName
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return "", errNotName
			}
		}
	}
	return s, nil
}

// normalizeSubject validates the domain a collector was asked about. It must
// be a name of at least two labels, so a collector cannot be pointed at a whole
// top-level domain.
func normalizeSubject(s string) (string, error) {
	n, err := normalizeName(s)
	if err != nil {
		return "", errors.New("the subject domain is not a valid host name")
	}
	if !strings.Contains(n, ".") {
		return "", errors.New("the subject domain needs at least two labels, such as example.com")
	}
	return n, nil
}

// under reports whether name is domain itself or a name below it, comparing
// whole labels: "badexample.com" is not under "example.com". Both must
// already be normalised.
func under(domain, name string) bool {
	return name == domain || strings.HasSuffix(name, "."+domain)
}

// cleanText makes a string a source printed safe to show: valid UTF-8, no
// control characters, bounded length.
func cleanText(s string) string {
	s = strings.ToValidUTF8(s, "?")
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == '\u2028' || r == '\u2029' {
			r = ' '
		}
		if b.Len()+utf8.RuneLen(r) > maxTextLen {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}
