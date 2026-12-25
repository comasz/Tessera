package posture

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/settings"
)

// CertificatesName is the name of the certificate hygiene check.
const CertificatesName = "certificates"

// day is the length of a day for the count of days a certificate has left.
const day = 24 * time.Hour

// CertConfig is what the certificate check is built from. Every field comes from
// the settings (see CertConfigFrom); the zero value is refused, so a check cannot
// be made without its limits.
type CertConfig struct {
	// ExpiryWarnDays is how many days before the end of its validity a
	// certificate is reported as about to expire (checks.cert_expiry_warn_days).
	ExpiryWarnDays int
	// MaxEvidence and MaxFactChars are the limits the registry holds a note to
	// (posture.max_evidence and posture.max_fact_chars), kept inside by the check
	// itself for the reason given at HeaderConfig.
	MaxEvidence  int
	MaxFactChars int
}

// CertConfigFrom reads the config from the settings.
func CertConfigFrom(c settings.CheckSettings, p settings.PostureSettings) CertConfig {
	return CertConfig{ExpiryWarnDays: c.CertExpiryWarnDays, MaxEvidence: p.MaxEvidence, MaxFactChars: p.MaxFactChars}
}

// Certificates is the check of the certificates a service run saw. It reads what
// each completed handshake showed (the verdict on the chain, the length of the
// chain, the leaf certificate's dates and names) and sends nothing. Time is
// measured from the moment the name was checked, which the run records, because a
// check has no clock: the same record gives the same answer on any day.
type Certificates struct{ cfg CertConfig }

var _ Check = (*Certificates)(nil)

// NewCertificates makes the check, or says which limit is missing.
func NewCertificates(cfg CertConfig) (*Certificates, error) {
	if cfg.ExpiryWarnDays < 1 || cfg.ExpiryWarnDays > settings.MaxCertWarnDays || cfg.MaxEvidence < 1 || cfg.MaxFactChars < minFactChars {
		return nil, fmt.Errorf("posture: the certificate check needs checks.cert_expiry_warn_days between 1 and %d, posture.max_evidence of at least 1 and posture.max_fact_chars of at least %d", settings.MaxCertWarnDays, minFactChars)
	}
	return &Certificates{cfg: cfg}, nil
}

// Declare says what the check is: it reads the services step, from active-safe asks.
func (*Certificates) Declare() Declaration {
	return Declaration{Name: CertificatesName, Tier: authz.TierActiveSafe, Needs: []enum.StepName{enum.StepServices}}
}

// Examine judges every open port that completed a TLS handshake. An open port
// with no handshake shows no certificate, so it is counted as unreached and
// nothing is said about it. A port that was not open is not counted at all.
func (c *Certificates) Examine(run enum.Run) (Outcome, error) {
	var out Outcome
	seen := map[string]bool{}
	for _, h := range run.Services.Result.Hosts {
		at := h.CheckedAt
		if at.IsZero() {
			at = run.Services.EndedAt
		}
		for _, p := range h.Ports {
			if p.State != enum.PortOpen {
				continue
			}
			if p.Service == nil || p.Service.TLS == nil {
				out.Unreached++
				continue
			}
			out.Examined++
			j := &certJudge{cfg: c.cfg, name: h.Name, port: p.Port, at: at, tls: p.Service.TLS}
			j.judge()
			for _, n := range j.notes {
				if k := n.Name + "|" + strconv.Itoa(n.Port) + "|" + n.Title; !seen[k] {
					seen[k] = true
					out.Notes = append(out.Notes, n)
				}
			}
		}
	}
	return out, nil
}

// certJudge judges the handshake of one port.
type certJudge struct {
	cfg   CertConfig
	name  string
	port  int
	at    time.Time
	tls   *enum.TLSInfo
	notes []Note
}

func (j *certJudge) fact(label, value string) Fact {
	return Fact{Step: enum.StepServices, Label: label, Value: clean(value, j.cfg.MaxFactChars)}
}

// add records a note. The facts the caller gives come first, then who the
// certificate is for and when it was looked at, and the list is cut to the limit
// so the most telling fact survives a limit of one.
func (j *certJudge) add(title, detail string, facts ...Fact) {
	if c := j.tls.Certificate; c != nil {
		facts = append(facts, j.fact("Subject", c.Subject), j.fact("Issuer", c.Issuer))
	}
	if !j.at.IsZero() {
		facts = append(facts, j.fact("Checked at", j.at.UTC().Format(time.RFC3339)))
	}
	if len(facts) > j.cfg.MaxEvidence {
		facts = facts[:j.cfg.MaxEvidence]
	}
	j.notes = append(j.notes, Note{Name: j.name, Port: j.port, Title: title, Detail: detail, Evidence: facts})
}

func (j *certJudge) judge() {
	t := j.tls
	c := t.Certificate
	if !t.Trusted {
		j.untrusted()
	}
	if c == nil {
		j.add("The handshake showed no certificate",
			"The handshake completed but the run holds no certificate for it, so its dates and names could not be judged.",
			j.fact("Chain length", strconv.Itoa(t.ChainLength)))
		return
	}
	j.dates(c)
	j.names(c)
}

// untrusted reports a chain that did not verify, and the two plain reasons a
// chain does not: a certificate that vouches for itself, and a server that sent
// only its own certificate and left out the one that signed it.
func (j *certJudge) untrusted() {
	t := j.tls
	reason := t.Problem
	if reason == "" {
		reason = "none given"
	}
	j.add("The certificate is not trusted",
		"The certificate chain the server sent did not verify against the trusted roots for this name, so a visitor's browser would warn about it or refuse to connect.",
		j.fact("Reason", reason), j.fact("Chain length", strconv.Itoa(t.ChainLength)))
	c := t.Certificate
	if c == nil || t.ChainLength != 1 {
		return
	}
	if c.Subject != "" && c.Subject == c.Issuer {
		j.add("The certificate looks self-signed",
			"The certificate names itself as its issuer and the server sent nothing else, so no authority vouches for it. A visitor has to trust it by hand, which teaches them to click through warnings.",
			j.fact("Reason", reason))
		return
	}
	j.add("The server sent only its own certificate",
		"The chain has one certificate and it was issued by another, so the certificate that signed it was left out. Some clients cannot find it on their own and refuse to connect.",
		j.fact("Chain length", "1"), j.fact("Reason", reason))
}

// dates judges the validity window against the time the name was checked.
func (j *certJudge) dates(c *enum.CertInfo) {
	notAfter := j.fact("Not after", c.NotAfter.UTC().Format(time.RFC3339))
	notBefore := j.fact("Not before", c.NotBefore.UTC().Format(time.RFC3339))
	if j.at.IsZero() {
		j.add("The dates of the certificate could not be judged",
			"The run holds no time for when this name was checked, so how long the certificate has left could not be told.",
			notAfter, notBefore)
		return
	}
	left := c.NotAfter.Sub(j.at)
	switch {
	case left <= 0:
		ago := j.at.Sub(c.NotAfter)
		j.add("The certificate has expired",
			"The certificate was no longer valid when the name was checked, so a visitor's browser refuses it and the service cannot be reached safely.",
			notAfter, j.fact("Days since expiry", daysText(ago)))
	case left <= time.Duration(j.cfg.ExpiryWarnDays)*day:
		j.add("The certificate expires soon",
			"The certificate ends within the "+strconv.Itoa(j.cfg.ExpiryWarnDays)+" days set in checks.cert_expiry_warn_days. When it ends, visitors are refused until it is replaced.",
			notAfter, j.fact("Days left", daysText(left)), j.fact("Warning window (days)", strconv.Itoa(j.cfg.ExpiryWarnDays)))
	}
	if c.NotBefore.After(j.at) {
		j.add("The certificate is not valid yet",
			"The certificate starts after the time the name was checked, so a visitor's browser refuses it until then.",
			notBefore, j.fact("Days until valid", daysText(c.NotBefore.Sub(j.at))))
	}
}

// names judges whether the certificate lists the name that was asked for.
func (j *certJudge) names(c *enum.CertInfo) {
	asked := j.tls.ServerName
	if asked == "" {
		return
	}
	if _, err := netip.ParseAddr(asked); err == nil {
		// A certificate for an address names it in a field the run does not keep.
		return
	}
	for _, n := range c.Names {
		if nameMatches(n, asked) {
			return
		}
	}
	listed := j.fact("Names listed", strings.Join(c.Names, ", "))
	total := j.fact("Names in the certificate", strconv.Itoa(c.NamesTotal))
	if c.NamesTotal > len(c.Names) {
		// The names that were left out might include the one asked for.
		j.add("The names of the certificate could not all be judged",
			"The certificate lists more names than the run keeps, and the name asked for is not among those kept. Raise enum.max_cert_names to judge it.",
			j.fact("Name asked", asked), listed, total)
		return
	}
	j.add("The certificate does not cover this name",
		"None of the names the certificate lists is the name that was asked for, so a browser that connects to it by that name refuses the certificate.",
		j.fact("Name asked", asked), listed, total)
}

// daysText says a length of time in whole days, or "less than 1" below one.
func daysText(d time.Duration) string {
	if d < day {
		return "less than 1"
	}
	return strconv.FormatInt(int64(d/day), 10)
}

// nameMatches says whether a certificate name covers a host name the way a
// browser reads it: the same name in any case, or a wildcard that stands for
// exactly one whole label at the front, with at least two labels after it, so
// that *.com covers nothing. A trailing dot is ignored on both.
func nameMatches(pattern, host string) bool {
	pattern = strings.TrimSuffix(strings.ToLower(pattern), ".")
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if pattern == "" || host == "" || strings.Contains(host, "*") {
		return false
	}
	if !strings.HasPrefix(pattern, "*.") {
		return !strings.Contains(pattern, "*") && pattern == host
	}
	rest := pattern[2:]
	if strings.Contains(rest, "*") || !strings.Contains(rest, ".") || strings.HasPrefix(rest, ".") || strings.Contains(rest, "..") {
		return false
	}
	i := strings.IndexByte(host, '.')
	return i > 0 && host[i+1:] == rest
}
