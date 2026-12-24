package enum

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/comasz/tessera/internal/discovery"
	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

// ServiceProber is everything a service run may ask of the network: connect to
// a port and listen for a banner, and connect to a port and perform a TLS
// handshake. *transport.Prober is the real one. Neither call can send a byte of
// the caller's choosing, a service run cannot look a name up on its own, and it
// cannot choose a tier, because the prober was bound to a warrant, a run and a
// tier before the run saw it.
type ServiceProber interface {
	// Banner connects to host on port, reads what the server volunteers and
	// sends nothing.
	Banner(ctx context.Context, host string, port int) (*transport.Banner, error)
	// Handshake connects to host on port, performs a TLS handshake, reports the
	// certificate and what was negotiated, and sends nothing after it.
	Handshake(ctx context.Context, host string, port int, opts transport.HandshakeOptions) (*transport.Handshake, error)
}

var _ ServiceProber = (*transport.Prober)(nil)

// PortState says what a service run found out about one port of one name.
type PortState string

const (
	// PortOpen means a connection to the port was accepted. What is behind it is
	// in the Service: what the server said first, or the certificate it showed.
	PortOpen PortState = "open"
	// PortNoAnswer means nothing accepted a connection on the port.
	PortNoAnswer PortState = "no-answer"
	// PortRefused means the transport would not ask and nothing was sent: the
	// warrant does not cover the name, has ended, or the name points at an address
	// the warrant does not permit. It says nothing about the port.
	PortRefused PortState = "refused"
	// PortFailed means the run could not tell, for a reason of its own: the rate
	// limit, a request the transport would not build, or a name that no longer
	// has an address. It says nothing about the port.
	PortFailed PortState = "failed"
	// PortNotChecked means the port was never reached, because the run, or the
	// check of the name, ended first. Why says which.
	PortNotChecked PortState = "not-checked"
)

// Service is what a service run saw behind an open port. Everything in it that a
// server said is cleaned, bounded text: nothing a target sent is kept byte for
// byte, and nothing in it is an instruction to anything. It is a fact about one
// port at one time.
type Service struct {
	// Addr is the address the transport connected to, which it had just checked.
	// It can differ from one connection to the next for a name with several.
	Addr netip.Addr `json:"addr"`
	// Banner is what the server said before it was asked anything: the bytes it
	// sent, as printable ASCII on one line (see bannerText), at most
	// enum.max_banner_chars of them. It is empty for a server that stays silent
	// until a client speaks, which is what a TLS server does.
	Banner string `json:"banner"`
	// BannerBytes is how many bytes the server sent, up to the read limit.
	BannerBytes int `json:"banner_bytes"`
	// BannerCut reports that the server said more than Banner shows: more than
	// the read limit, or more text than the limit on the kept text.
	BannerCut bool `json:"banner_cut"`
	// TLS is set when the server stayed silent and then completed a TLS handshake.
	// A server that spoke first is not asked for one: sending a client hello to a
	// server that is already talking is not a listen, and a service that starts
	// TLS after a greeting (STARTTLS) would need a message written for it.
	TLS *TLSInfo `json:"tls"`
}

// TLSInfo is what a handshake showed.
type TLSInfo struct {
	// Addr is where the handshake connected.
	Addr netip.Addr `json:"addr"`
	// Version and CipherSuite are what was negotiated, in words ("TLS 1.3",
	// "TLS_AES_128_GCM_SHA256"). They are produced from numbers, not read from
	// the server.
	Version     string `json:"version"`
	CipherSuite string `json:"cipher_suite"`
	// ServerName is the name sent to the server (SNI), which is the name the run
	// asked about; it is empty when that is an address.
	ServerName string `json:"server_name"`
	// Trusted reports that the chain verified against the layer's roots for the
	// name. When it did not, Problem says why, in a cleaned and bounded sentence:
	// the reason can quote the certificate, so it is untrusted text too.
	Trusted bool   `json:"trusted"`
	Problem string `json:"problem"`
	// ChainLength is how many certificates the server sent.
	ChainLength int `json:"chain_length"`
	// Certificate is the first one the server sent (the leaf), or nil if it sent none.
	Certificate *CertInfo `json:"certificate"`
}

// CertInfo summarises a leaf certificate. Every text in it is cleaned and bounded.
type CertInfo struct {
	// Subject and Issuer are the common name of each, or the first organisation
	// when there is none.
	Subject string `json:"subject"`
	Issuer  string `json:"issuer"`
	// NotBefore and NotAfter are the validity window, in UTC.
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	// Names are the DNS names the certificate lists, in the order it lists them,
	// at most enum.max_cert_names of them. NamesTotal is how many it lists, so a
	// cut shows. A name here is a fact about the certificate: it is not looked up,
	// contacted or added to a scope.
	Names      []string `json:"names"`
	NamesTotal int      `json:"names_total"`
}

// PortResult is what a service run found out about one port.
type PortResult struct {
	Port  int       `json:"port"`
	State PortState `json:"state"`
	// Why explains every state except a plain open port, in words written here.
	// For an open port it says what the run could not do after the connection was
	// accepted, such as a handshake that did not complete.
	Why string `json:"why"`
	// Service is set for an open port and only then.
	Service *Service `json:"service"`
}

// HostServices is what a service run found out about one name.
type HostServices struct {
	// Name, Origin and Sources are as they are in the Host the name came from.
	Name    string             `json:"name"`
	Origin  Origin             `json:"origin"`
	Sources []discovery.Source `json:"sources"`
	// Ports has one entry for each port the run was set to read, in that order.
	// A port the run did not reach is in it as PortNotChecked.
	Ports []PortResult `json:"ports"`
	// CheckedAt is when the check of this name ended, in UTC. It is zero for a
	// name none of whose ports was reached.
	CheckedAt time.Time `json:"checked_at"`
}

// ServiceResult is what a service run found.
type ServiceResult struct {
	// Hosts is one entry per live name taken, in the order of the liveness result.
	Hosts []HostServices `json:"hosts"`
	// Cut counts the live names left out because a run may look at no more than
	// enum.max_hosts of them. Nothing was asked about them.
	Cut int `json:"cut"`
	// NotLive counts the hosts of the liveness result that were not live. They are
	// not asked about: this run reads services on names a liveness check found
	// answering, and on nothing else.
	NotLive int `json:"not_live"`
	// Invalid counts the live names that are not a plain host name or address.
	Invalid int `json:"invalid"`
	// Contacts and Handshakes count the connections the run asked the transport
	// for, a banner read each and a TLS handshake each. They count what was asked
	// for, not what was recorded: a request turned away before a decision (a form
	// of name or a port the transport never accepts, or the rate limit) writes no
	// audit record, and a refusal after a decision writes a second one.
	Contacts   int `json:"contacts"`
	Handshakes int `json:"handshakes"`
}

// Count says how many ports, over all names, are in the given state.
func (r ServiceResult) Count(s PortState) int {
	n := 0
	for _, h := range r.Hosts {
		for _, p := range h.Ports {
			if p.State == s {
				n++
			}
		}
	}
	return n
}

// ServiceConfig bounds a service run. Every field comes from the settings (see
// ServiceConfigFrom): the zero value is refused, so a run cannot start without
// limits.
type ServiceConfig struct {
	// Ports are read, in this order, on each name.
	Ports []int
	// MaxHosts is the most names one run looks at.
	MaxHosts int
	// Concurrency is the most names checked at the same time. The ports of one
	// name are read one after another.
	Concurrency int
	// MaxBannerChars bounds the text kept from a banner, MaxCertNames the names
	// kept from a certificate.
	MaxBannerChars int
	MaxCertNames   int
	// Now stamps each name with the time its check ended. Nil means time.Now. It
	// is not what a warrant's window is judged by: the transport has its own clock.
	Now func() time.Time
}

// ServiceConfigFrom takes the limits of a run from the settings.
func ServiceConfigFrom(s settings.EnumSettings) ServiceConfig {
	return ServiceConfig{
		Ports: slices.Clone(s.ServicePorts), MaxHosts: s.MaxHosts, Concurrency: s.Concurrency,
		MaxBannerChars: s.MaxBannerChars, MaxCertNames: s.MaxCertNames,
	}
}

func (c ServiceConfig) validate() error {
	switch {
	case c.MaxHosts < 1:
		return errors.New("enum: the run needs a limit on how many names it looks at (enum.max_hosts)")
	case c.Concurrency < 1:
		return errors.New("enum: the run needs a limit on how many names it checks at once (enum.concurrency)")
	case c.MaxBannerChars < 1:
		return errors.New("enum: the run needs a limit on how much banner text it keeps (enum.max_banner_chars)")
	case c.MaxCertNames < 1:
		return errors.New("enum: the run needs a limit on how many certificate names it keeps (enum.max_cert_names)")
	case len(c.Ports) < 1:
		return errors.New("enum: no service port is listed (enum.service_ports), which turns service detection off")
	case len(c.Ports) > settings.MaxServicePorts:
		return fmt.Errorf("enum: a run reads at most %d ports on a name (enum.service_ports), not %d", settings.MaxServicePorts, len(c.Ports))
	}
	if p, bad := unusablePort(c.Ports); bad {
		return fmt.Errorf("enum: %d is not a usable service port: ports are 1-65535 and listed once", p)
	}
	return nil
}

// unusablePort returns the first port that is out of range or listed before.
func unusablePort(ports []int) (int, bool) {
	seen := map[int]bool{}
	for _, p := range ports {
		if p < 1 || p > 65535 || seen[p] {
			return p, true
		}
		seen[p] = true
	}
	return 0, false
}

// DetectServices reads what runs on the names a liveness check found answering.
// For each live name it goes through the service ports in order, one after
// another, and on each port it connects and listens, sending nothing. A server
// that speaks first is a service with a banner and is left alone. A server that
// accepts and stays silent is then asked for a TLS handshake, the one thing a
// client must say first to a TLS server, and a handshake that completes shows
// the certificate and what was negotiated. A port nothing accepts on is reported
// as that. No port outside the list is tried, so this reads the services on a
// name; it does not sweep it.
//
// Only names in the live state are asked about, and every name is asked about by
// name: what a liveness check reported as addresses, and the port it found open,
// are not read. A name in scope can point at any number of machines that are not
// the operator's, and the transport looks the name up again and connects only to
// an address it has just checked. The names are taken again from the plain text
// of the result, so one that is not a plain host name is counted and skipped.
//
// Nothing here can contact anything the warrant does not cover: the prober asks
// the authorization engine before every connection and writes the record, so a
// name the warrant does not cover is refused and nothing is sent, whatever the
// liveness result says. A refusal is not a verdict on the port. One that is about
// the name (the warrant does not cover it, or it now points at an address the
// warrant does not permit), the rate limit, or a request the transport will not
// build ends the check of that name and leaves its remaining ports unchecked. Any
// other refusal (the warrant ended or was revoked, the tier or an approval does
// not fit, the audit record could not be written) applies to every name, so the
// run stops, the names not yet reached are left unchecked, and the error says why.
//
// A port is never retried. At most Config.MaxHosts names are looked at, in the
// order of the result, and at most Config.Concurrency at a time; the transport's
// rate limits apply on top. What a server said is kept only as the cleaned text
// of the first bytes it sent and, for a certificate, as the summary in CertInfo.
//
// When the context ends, what was found is in the result together with the ports
// that were not reached, and the error is the context's.
func DetectServices(ctx context.Context, p ServiceProber, live Result, cfg ServiceConfig) (ServiceResult, error) {
	if p == nil {
		return ServiceResult{}, errors.New("enum: a service run needs a prober")
	}
	if err := cfg.validate(); err != nil {
		return ServiceResult{}, err
	}
	targets, cut, invalid, notLive := selectLive(live.Hosts, cfg.MaxHosts)
	res := ServiceResult{Hosts: make([]HostServices, len(targets)), Cut: cut, NotLive: notLive, Invalid: invalid}

	d := &detector{p: p, cfg: cfg, now: cfg.Now}
	d.cfg.Ports = slices.Clone(cfg.Ports)
	if d.now == nil {
		d.now = time.Now
	}
	for i, t := range targets {
		res.Hosts[i] = d.unreached(t)
	}

	forEach(len(targets), cfg.Concurrency, d.stopped.Load, func(i int) {
		res.Hosts[i] = d.scanHost(ctx, targets[i])
	})
	res.Contacts, res.Handshakes = int(d.contacts.Load()), int(d.handshakes.Load())

	if res.Count(PortNotChecked) == 0 {
		return res, nil
	}
	// Some ports were not reached. Where the run itself ended, say so on each of
	// them, and return the cause.
	var cause error
	switch {
	case ctx.Err() != nil:
		cause = ctx.Err()
	case d.cause() != nil:
		cause = fmt.Errorf("the run stopped before every name was checked: %w", d.cause())
	}
	for i := range res.Hosts {
		for j := range res.Hosts[i].Ports {
			pr := &res.Hosts[i].Ports[j]
			if pr.State != PortNotChecked || pr.Why != whyNotReached {
				continue
			}
			switch {
			case ctx.Err() != nil:
				pr.Why = "the run was stopped before this port was reached"
			case d.cause() != nil:
				pr.Why = "the run stopped before this port was reached: " + plain(d.cause().Error())
			}
		}
	}
	return res, cause
}

// selectLive takes the names a run will look at from a liveness result: the live
// ones, each once, in the order given, up to limit. It returns how many were left
// out for the limit, how many were not a plain name, and how many hosts were not
// live. Only what the liveness result says about a name is read: its name, its
// state, its origin and the sources that named it.
func selectLive(in []Host, limit int) (out []Target, cut, invalid, notLive int) {
	seen := make(map[string]struct{}, min(len(in), limit))
	for _, h := range in {
		if h.State != StateLive {
			notLive++
			continue
		}
		key, ok := canonical(h.Name)
		if !ok {
			invalid++
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		if len(out) >= limit {
			cut++
			continue
		}
		seen[key] = struct{}{}
		out = append(out, cleanTarget(key, h.Origin, h.Sources))
	}
	return out, cut, invalid, notLive
}

// detector holds one service run's state.
type detector struct {
	p   ServiceProber
	cfg ServiceConfig
	now func() time.Time

	contacts, handshakes atomic.Int64

	stopper
}

// unreached is a name with every port not checked, which is what it stays if the
// run ends before it is reached.
func (d *detector) unreached(t Target) HostServices {
	h := HostServices{Name: t.Name, Origin: t.Origin, Sources: t.Sources, Ports: make([]PortResult, len(d.cfg.Ports))}
	for i, port := range d.cfg.Ports {
		h.Ports[i] = PortResult{Port: port, State: PortNotChecked, Why: whyNotReached}
	}
	return h
}

// readBanner is the one place a connection to listen on is asked for. It is
// always for the name, never for an address.
func (d *detector) readBanner(ctx context.Context, name string, port int) (*transport.Banner, error) {
	d.contacts.Add(1)
	b, err := d.p.Banner(ctx, name, port)
	if err == nil && b == nil {
		err = errors.New("the connection gave no result")
	}
	return b, err
}

// shakeHands is the one place a TLS handshake is asked for. It is always for the
// name, never for an address, and always with the default options: a normal
// client's offer, with the name as the server name.
func (d *detector) shakeHands(ctx context.Context, name string, port int) (*transport.Handshake, error) {
	d.handshakes.Add(1)
	hs, err := d.p.Handshake(ctx, name, port, transport.HandshakeOptions{})
	if err == nil && hs == nil {
		err = errors.New("the handshake gave no result")
	}
	return hs, err
}

// scanHost reads the ports of one name, one after another, and stamps the time
// it ended.
func (d *detector) scanHost(ctx context.Context, t Target) HostServices {
	h := d.unreached(t)
	reached := false
	for i, port := range d.cfg.Ports {
		if ctx.Err() != nil {
			// The ports left are as unreached as those of a name never started: the
			// end of the run says so on every one of them.
			break
		}
		pr, ends := d.scanPort(ctx, t.Name, port)
		h.Ports[i] = pr
		reached = reached || pr.State != PortNotChecked
		if ends {
			// The ports after this one would be the same question about the same name.
			why := plain(fmt.Sprintf("the check of this name ended at port %d: %s", port, pr.Why))
			if ctx.Err() != nil {
				why = whyStopped
			}
			for j := i + 1; j < len(h.Ports); j++ {
				h.Ports[j].Why = why
			}
			break
		}
	}
	if reached {
		h.CheckedAt = d.now().UTC()
	}
	return h
}

// scanPort reads one port: it listens, and if the server is silent it asks for a
// handshake. The second result says the failure ends the check of the name.
func (d *detector) scanPort(ctx context.Context, name string, port int) (PortResult, bool) {
	pr := PortResult{Port: port}
	b, err := d.readBanner(ctx, name, port)
	if err != nil {
		return d.failed(ctx, pr, "the connection", err)
	}
	text, cut := bannerText(b.Data, d.cfg.MaxBannerChars)
	svc := &Service{Addr: reportAddr(b.Addr), Banner: text, BannerBytes: len(b.Data), BannerCut: cut || b.Truncated}
	pr.State, pr.Service = PortOpen, svc
	if len(b.Data) > 0 {
		// The server speaks first. It has said what it will say, and a handshake
		// would be a message it did not ask for.
		return pr, false
	}

	// The port is open whatever happens next: the connection just before was
	// accepted. What the handshake can still do is add the certificate, or say in
	// Why what it could not do.
	hs, err := d.shakeHands(ctx, name, port)
	switch {
	case err == nil:
		svc.TLS = d.tlsInfo(hs)
	case ctx.Err() != nil:
		pr.Why = "the run was stopped before the TLS handshake finished"
		return pr, true
	case endsName(err):
		d.noteRefusal(err)
		pr.Why = plain("the server stayed silent and the TLS handshake was not made: " + err.Error())
		return pr, true
	default:
		// Not a TLS server, or one that would not talk to this client. The words are
		// written here: what the error says is about the connection, not a finding.
		pr.Why = "the server stayed silent and did not complete a TLS handshake"
	}
	return pr, false
}

// noteRefusal stops the run when err is a refusal that applies to every name, not
// only the one it was for.
func (d *detector) noteRefusal(err error) {
	if errors.Is(err, transport.ErrRefused) && !aboutOneName(err) {
		d.stop(err)
	}
}

// failed turns an error that ended a port's check into its state and the words
// for it. The second result says the error ends the check of the whole name. A
// refusal that is not about this name alone stops the whole run.
func (d *detector) failed(ctx context.Context, pr PortResult, what string, err error) (PortResult, bool) {
	switch {
	case ctx.Err() != nil:
		pr.State, pr.Why = PortNotChecked, whyStopped
		return pr, true
	case errors.Is(err, transport.ErrNoSuchHost):
		pr.State, pr.Why = PortFailed, "the name has no address now"
		return pr, true
	case errors.Is(err, transport.ErrRefused):
		pr.State, pr.Why = PortRefused, plain(err.Error())
		d.noteRefusal(err)
		return pr, true
	case endsName(err):
		pr.State, pr.Why = PortFailed, plain(what+" failed: "+err.Error())
		return pr, true
	default:
		// An ordinary failure to connect: nothing answers on this port.
		pr.State, pr.Why = PortNoAnswer, plain("nothing accepted a connection on this port (the attempt said: "+err.Error()+")")
		return pr, false
	}
}

// tlsInfo is the summary of a handshake. Every text in it that the server could
// have chosen goes through plainN, and every list is cut.
func (d *detector) tlsInfo(hs *transport.Handshake) *TLSInfo {
	info := &TLSInfo{
		Addr:        reportAddr(hs.Addr),
		Version:     hs.VersionName(),
		CipherSuite: hs.CipherSuiteName(),
		ServerName:  plainN(hs.ServerName, maxNameText),
		Trusted:     hs.VerifyError == nil,
		ChainLength: len(hs.PeerCertificates),
	}
	if hs.VerifyError != nil {
		info.Problem = plain(hs.VerifyError.Error())
	}
	if len(hs.PeerCertificates) == 0 || hs.PeerCertificates[0] == nil {
		return info
	}
	leaf := hs.PeerCertificates[0]
	c := &CertInfo{
		Subject:    nameText(leaf.Subject.CommonName, leaf.Subject.Organization),
		Issuer:     nameText(leaf.Issuer.CommonName, leaf.Issuer.Organization),
		NotBefore:  certTime(leaf.NotBefore),
		NotAfter:   certTime(leaf.NotAfter),
		NamesTotal: len(leaf.DNSNames),
	}
	for _, n := range leaf.DNSNames[:min(len(leaf.DNSNames), d.cfg.MaxCertNames)] {
		c.Names = append(c.Names, plainN(n, maxNameText))
	}
	info.Certificate = c
	return info
}

// The first and last moment a record can hold a time at: the years its text form
// can write.
var (
	earliestTime = time.Date(1, time.January, 1, 0, 0, 0, 0, time.UTC)
	latestTime   = time.Date(9999, time.December, 31, 23, 59, 59, 999999999, time.UTC)
)

// certTime is a time a certificate gave, in UTC and within the years a record can
// write. A certificate may carry a time with an offset that, in UTC, falls in
// year 10000; the record holds the last moment it can write instead, which is
// also what a certificate with no end date says.
func certTime(t time.Time) time.Time {
	t = t.UTC()
	switch {
	case t.Before(earliestTime):
		return earliestTime
	case t.After(latestTime):
		return latestTime
	}
	return t
}

// reportAddr is an address as a record keeps it: in its shortest form, without a
// zone. A zone is a name of the machine's own network interface, which says
// nothing about the target.
func reportAddr(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

// maxNameText bounds one name or common name taken from a certificate: the
// length of a DNS name.
const maxNameText = 253

// nameText is the text for one party of a certificate: the common name, or the
// first organisation when there is none.
func nameText(commonName string, organisation []string) string {
	if commonName == "" && len(organisation) > 0 {
		commonName = organisation[0]
	}
	return plainN(commonName, maxNameText)
}
