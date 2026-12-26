package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/settings"
)

// Audit action labels for raw connections.
const (
	actionBanner    = "tcp-banner"
	actionHandshake = "tls-handshake"
)

// The audit actions the prober's doors write, for code that reads the log back
// to see what a run did. Each door writes one record under its action for every
// call that reaches a decision. A page is a GET, so it writes ActionGet. An
// offer is a handshake of its own kind, so it writes ActionOffer.
const (
	ActionResolve   = actionResolve
	ActionBanner    = actionBanner
	ActionHandshake = actionHandshake
	ActionGet       = actionGet
	ActionOffer     = actionOffer
)

// maxHostLen is the longest host name a probe accepts.
const maxHostLen = 253

// Prober makes raw TCP and TLS probes for one check: it reads the banner a
// service volunteers and it performs a TLS handshake to see the certificate and
// the parameters the server negotiates. Like the HTTP client it only ever
// reaches a host after the rate limit, the authorization engine's decision and
// the address check, in that order.
//
// A Prober never hands out a connection. A scanner asks for one of these two
// fixed operations and gets back data about what the server showed; there is no
// way to write bytes of its own choosing to a target. It is safe for concurrent
// use.
type Prober struct {
	layer  *Layer
	check  Check
	dialer *dialer
	// web asks for front pages. It is the ordinary HTTP client with a binding that
	// admits one fixed shape of request, so a page is rate limited, decided,
	// recorded and address-checked by the code every HTTP request goes through.
	web *Client
}

// Prober returns a prober bound to the check. As with Client, the binding is
// fixed, and a passive check gets none: it sends nothing to the target.
func (l *Layer) Prober(c Check) (*Prober, error) {
	c, err := c.bind()
	if err != nil {
		return nil, err
	}
	return &Prober{
		layer: l, check: c, dialer: &dialer{layer: l, check: c},
		web: newClient(l, c, nil, &webBinding{ports: l.ports}),
	}, nil
}

// Binding is what a prober was bound to when the layer made it.
type Binding struct {
	WarrantID string
	RunID     string
	Tier      authz.Tier
}

// Binding says which warrant, run and tier the prober is bound to. A caller that
// keeps the outcome of what it asked reads the warrant and the run from here, so
// the outcome cannot claim a run the prober was not bound to. It gives no way to
// change the binding, and the approval of an intrusive run is not part of it.
func (p *Prober) Binding() Binding {
	return Binding{WarrantID: p.check.WarrantID, RunID: p.check.RunID, Tier: p.check.Tier}
}

// probePorts is the set of ports a probe may connect to: the common ports and
// the exposed-service ports from the settings. Probing is limited to what the
// operator listed, so a probe cannot become a port sweep.
func probePorts(c settings.CheckSettings) map[int]struct{} {
	ports := make(map[int]struct{}, len(c.Ports)+len(c.ExposedPorts))
	for _, list := range [][]int{c.Ports, c.ExposedPorts} {
		for _, p := range list {
			ports[p] = struct{}{}
		}
	}
	return ports
}

// Banner is what a service said when a connection was made, with nothing sent
// to it first.
type Banner struct {
	// Addr and Port are where the connection was made.
	Addr netip.Addr
	Port uint16
	// Data is what the server sent, up to the limit in the settings. It is
	// empty if the server stayed silent. It comes from the target and is
	// untrusted: it can hold any bytes, so treat it as data and sanitise it
	// before it is shown.
	Data []byte
	// Truncated reports that the server sent more than the limit.
	Truncated bool
}

// Banner connects to host on port and reads what the server volunteers. It
// sends nothing. Reading stops when a full line has arrived, when the size
// limit is reached, when the server closes the connection, or when the banner
// timeout passes, whichever comes first. A server that says nothing is not an
// error: the banner is empty and the connection itself is the finding.
//
// The port must be one the settings list (checks.ports or checks.exposed_ports).
// The probe is rate limited, then decided and recorded by the engine before the
// host is looked up, and the addresses it resolves to are checked before any
// connection is made. A refusal returns an error wrapping ErrRefused and no
// connection is made.
func (p *Prober) Banner(ctx context.Context, host string, port int) (*Banner, error) {
	var out *Banner
	err := p.probe(ctx, host, port, actionBanner, fmt.Sprintf("read the banner on port %d", port),
		func(ctx context.Context, conn net.Conn, remote netip.AddrPort) error {
			data, truncated, err := p.readBanner(ctx, conn)
			if err != nil {
				return err
			}
			out = &Banner{Addr: remote.Addr(), Port: remote.Port(), Data: data, Truncated: truncated}
			return nil
		})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// readBanner reads until a line is complete, the limit is passed, the server
// closes, or the time is up. One deadline covers the whole read, so a server
// that sends a byte at a time cannot stretch it.
func (p *Prober) readBanner(ctx context.Context, conn net.Conn) (data []byte, truncated bool, err error) {
	limit := p.layer.tcp.MaxBannerBytes
	if err := conn.SetReadDeadline(time.Now().Add(p.layer.tcp.BannerTimeout.D())); err != nil {
		return nil, false, fmt.Errorf("could not bound the banner read: %w", err)
	}
	// One byte more than the limit, to tell "exactly the limit" from "more".
	buf := make([]byte, limit+1)
	n := 0
	for n < len(buf) {
		m, rerr := conn.Read(buf[n:])
		n += m
		if rerr != nil || bytes.IndexByte(buf[:n], '\n') >= 0 {
			break
		}
	}
	if err := ctx.Err(); err != nil {
		// The caller gave up (or the whole-request time ran out): what was
		// read is not a banner worth reporting.
		return nil, false, err
	}
	if n > limit {
		return append([]byte(nil), buf[:limit]...), true, nil
	}
	return append([]byte(nil), buf[:n]...), false, nil
}

// HandshakeOptions choose what a handshake offers. The zero value is a normal
// modern client: TLS 1.2 to 1.3 and the host as the server name.
type HandshakeOptions struct {
	// ServerName is the name sent to the server (SNI) and the name the
	// certificate is judged against. Empty means the host itself; nothing is
	// sent when the host is an IP address.
	ServerName string
	// MinVersion and MaxVersion limit the TLS versions offered, as
	// tls.VersionTLS10 to tls.VersionTLS13. A zero MinVersion means TLS 1.2, or
	// the maximum if that is lower; a zero MaxVersion means TLS 1.3. Offering a
	// version a normal client would not is how a check finds out whether a
	// server still accepts it.
	MinVersion uint16
	MaxVersion uint16
}

// Handshake is what a TLS server showed in a handshake.
type Handshake struct {
	// Addr and Port are where the connection was made.
	Addr netip.Addr
	Port uint16
	// Version and CipherSuite are what was negotiated, as the tls package's
	// constants (tls.VersionTLS13, tls.TLS_AES_128_GCM_SHA256 and so on).
	Version     uint16
	CipherSuite uint16
	// ServerName is the name that was sent to the server (SNI). It is empty
	// when the host is an IP address and no name was given.
	ServerName string
	// PeerCertificates are the certificates the server sent, leaf first. They
	// come from the target and are untrusted.
	PeerCertificates []*x509.Certificate
	// VerifyError says why the chain is not trusted (unknown authority,
	// expired, wrong name and so on), or is nil if it is. The certificate is
	// judged against ServerName, or against the host's own address if no name
	// was sent. A certificate that does not verify does not stop the handshake:
	// reading it is the point.
	VerifyError error
}

// VersionName is the negotiated TLS version in words, such as "TLS 1.3". A
// value the tls package does not know is written as a hexadecimal number.
func (h *Handshake) VersionName() string { return tls.VersionName(h.Version) }

// CipherSuiteName is the negotiated cipher suite by its standard name, such as
// "TLS_AES_128_GCM_SHA256". A suite the tls package does not know is written as
// a hexadecimal number. Both names are produced here, from numbers, so nothing a
// server said is in them.
func (h *Handshake) CipherSuiteName() string { return tls.CipherSuiteName(h.CipherSuite) }

// Handshake connects to host on port, performs a TLS handshake and closes the
// connection. Nothing is sent after the handshake: no request, no data. The
// certificate is read even when it is not trusted; whether it is, and why not,
// is reported in VerifyError, judged against the layer's roots.
//
// The same rules as Banner apply to the port, the rate limit, the decision, the
// audit record and the address check.
func (p *Prober) Handshake(ctx context.Context, host string, port int, opts HandshakeOptions) (*Handshake, error) {
	cfg, name, err := p.tlsConfig(host, opts)
	if err != nil {
		return nil, err
	}
	detail := fmt.Sprintf("TLS handshake on port %d offering %s", port, versionRange(cfg.MinVersion, cfg.MaxVersion))
	if opts.ServerName != "" {
		detail += ", server name " + name
	}
	var out *Handshake
	err = p.probe(ctx, host, port, actionHandshake, detail,
		func(ctx context.Context, conn net.Conn, remote netip.AddrPort) error {
			hs, err := p.handshake(ctx, conn, cfg, name)
			if err != nil {
				return err
			}
			hs.Addr, hs.Port = remote.Addr(), remote.Port()
			out = hs
			return nil
		})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// tlsConfig turns the options into a TLS configuration, refusing any it cannot
// honour, and returns the name the certificate will be judged against. It
// refuses before anything is attempted, so nothing is recorded.
func (p *Prober) tlsConfig(host string, opts HandshakeOptions) (*tls.Config, string, error) {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", ErrInvalidRequest, fmt.Sprintf(format, a...))
	}
	for _, v := range []uint16{opts.MinVersion, opts.MaxVersion} {
		switch v {
		case 0, tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13:
		default:
			return nil, "", bad("%#04x is not a TLS version a probe can offer (TLS 1.0 to 1.3)", v)
		}
	}
	lo, hi := opts.MinVersion, opts.MaxVersion
	if lo == 0 {
		// A normal client starts at 1.2; asking for only an older maximum
		// means that older version alone.
		lo = tls.VersionTLS12
		if hi != 0 && hi < lo {
			lo = hi
		}
	}
	if hi == 0 {
		hi = tls.VersionTLS13
	}
	if lo > hi {
		return nil, "", bad("the lowest TLS version offered (%s) is above the highest (%s)", tls.VersionName(lo), tls.VersionName(hi))
	}

	sni := opts.ServerName
	if sni != "" {
		if _, err := netip.ParseAddr(sni); err == nil {
			return nil, "", bad("the server name must be a host name, not an IP address")
		}
		if err := checkHostname(sni); err != nil {
			return nil, "", bad("the server name: %v", err)
		}
	}
	// The certificate is judged against the explicit name, else the host: a
	// name for a name, an address for an address.
	verifyName := strings.TrimSuffix(host, ".")
	if sni != "" {
		verifyName = strings.TrimSuffix(sni, ".")
	}
	if sni == "" {
		if _, err := netip.ParseAddr(host); err != nil {
			sni = verifyName
		}
	}
	return &tls.Config{
		ServerName: sni,
		MinVersion: lo,
		MaxVersion: hi,
		// The point of a handshake probe is to read the certificate whatever
		// it is, including one that is expired, self-signed or for another
		// name, so the handshake must not stop at a bad one. The chain is
		// verified below instead and the verdict reported. Nothing is sent over
		// the connection after the handshake, so there is nothing for an
		// untrusted server to read or intercept.
		InsecureSkipVerify: true, //nolint:gosec // see above: verified after the handshake and reported, nothing sensitive is sent
	}, verifyName, nil
}

// handshake runs the TLS handshake on conn and closes it politely.
func (p *Prober) handshake(ctx context.Context, conn net.Conn, cfg *tls.Config, name string) (*Handshake, error) {
	hctx, cancel := context.WithTimeout(ctx, p.layer.timeouts.TLSHandshake.D())
	defer cancel()
	tc := tls.Client(conn, cfg)
	defer func() { _ = tc.Close() }()
	if err := tc.HandshakeContext(hctx); err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr
		}
		return nil, fmt.Errorf("the server did not complete a TLS handshake: %w", err)
	}
	st := tc.ConnectionState()
	return &Handshake{
		Version:          st.Version,
		CipherSuite:      st.CipherSuite,
		ServerName:       cfg.ServerName,
		PeerCertificates: st.PeerCertificates,
		VerifyError:      p.verifyChain(st.PeerCertificates, name),
	}, nil
}

// verifyChain judges the certificates the server sent against the layer's
// trusted roots and the name, at the layer's idea of now.
func (p *Prober) verifyChain(certs []*x509.Certificate, name string) error {
	if len(certs) == 0 {
		return errors.New("the server sent no certificate")
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{
		Roots:         p.layer.roots,
		Intermediates: inter,
		DNSName:       name,
		CurrentTime:   p.layer.now(),
	})
	return err
}

// versionRange describes the versions offered, for the audit record.
func versionRange(lo, hi uint16) string {
	if lo == hi {
		return tls.VersionName(lo) + " only"
	}
	return tls.VersionName(lo) + " to " + tls.VersionName(hi)
}

// probe is the one place a raw connection is made. In order it checks the
// target is one a probe may contact at all, begins (a slot under the rate
// limits, then the engine's decision and its audit record), and only then
// connects, to an address that has been checked against the warrant. use is
// given the open connection and what it is connected to; the connection is
// closed behind it.
//
// The order is the same as for HTTP and for the same reasons: the wait comes
// first so a queued probe cannot outlive its warrant, and the decision comes
// before the name is looked up so nothing is sent for a host the warrant does
// not cover. The tests read this function to keep that order.
func (p *Prober) probe(ctx context.Context, host string, port int, action, detail string,
	use func(ctx context.Context, conn net.Conn, remote netip.AddrPort) error) error {
	if err := p.layer.checkProbeTarget(host, port); err != nil {
		return err
	}
	ctx, cancel, err := p.begin(ctx, host, action, detail)
	if err != nil {
		return err
	}
	defer cancel()
	conn, err := p.dialer.open(ctx, host, uint16(port)) //nolint:gosec // port was checked against the settings' lists, all 1-65535
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	// Whatever use is blocked on, the end of the context ends it.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	remote, err := netip.ParseAddrPort(conn.RemoteAddr().String())
	if err != nil {
		return fmt.Errorf("connected, but the address connected to cannot be read: %w", err)
	}
	return use(ctx, conn, remote)
}

// begin is how every operation of a prober starts, the raw connections and the
// name lookups alike: one budget for the whole operation, a slot under the rate
// limits, and then the engine's decision, which it records in the audit log. It
// returns the context to work under and the function that releases it. Nothing
// that reaches past the layer happens before begin has returned, and when it
// returns an error nothing may.
//
// The slot is taken before the decision, so the decision is made right before
// the operation: a decision followed by a wait could be carried past the end of
// the warrant's window or its revocation. The price is that an operation the
// engine then refuses has used up a slot, which only ever slows scanning down.
// The tests read this function to keep that order.
func (p *Prober) begin(ctx context.Context, host, action, detail string) (context.Context, context.CancelFunc, error) {
	l := p.layer
	if err := ctx.Err(); err != nil {
		// Nothing can be sent, so nothing is recorded as allowed.
		return nil, nil, err
	}
	// One budget for the whole operation, as for an HTTP request.
	ctx, cancel := context.WithTimeout(ctx, l.timeouts.Request.D())
	if err := l.limiter.wait(ctx, host); err != nil {
		cancel()
		return nil, nil, err
	}
	err := l.engine.Decide(authz.Request{
		WarrantID: p.check.WarrantID,
		RunID:     p.check.RunID,
		Tier:      p.check.Tier,
		Approval:  p.check.Approval,
		Host:      host,
		Action:    action,
		Detail:    detail,
	}, l.now())
	if err != nil {
		cancel()
		return nil, nil, refusal(err)
	}
	return ctx, cancel, nil
}

// checkProbeTarget refuses what a probe never connects to, whatever the
// warrant says: a host that is not a plain name or address, and a port the
// settings do not list. It only ever refuses; passing it permits nothing, as
// the engine still has to agree. Nothing was attempted, so nothing is recorded.
func (l *Layer) checkProbeTarget(host string, port int) error {
	if err := checkProbeHost(host); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	if _, ok := l.ports[port]; !ok {
		return fmt.Errorf("%w: port %d is not one the settings list for probing (checks.ports and checks.exposed_ports)", ErrInvalidRequest, port)
	}
	return nil
}

// checkProbeHost accepts a plain host name or an IP address and nothing else:
// no port, scheme, path, brackets, zone or spaces. A name that is made only of
// digits and dots, or starts like a number, is refused too, because systems
// disagree about whether "127.1" or "0x7f.1" is a name or an address, and an
// address must be written the one way Go reads it.
func checkProbeHost(host string) error {
	if host == "" {
		return errors.New("no host was given")
	}
	if len(host) > maxHostLen+1 {
		return errors.New("the host name is too long")
	}
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" {
			return errors.New("an address with a zone cannot be probed")
		}
		return nil
	}
	if err := checkHostname(host); err != nil {
		return fmt.Errorf("%q is not a host name or an IP address: %w", host, err)
	}
	return nil
}

// checkHostname checks an ASCII (punycode) host name: labels of letters,
// digits, hyphens and underscores, a final label that starts with a letter, and
// at most one trailing dot.
func checkHostname(h string) error {
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > maxHostLen {
		return errors.New("not a valid host name")
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("not a valid host name")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return errors.New("only ASCII letters, digits and hyphens are allowed (use punycode for other scripts); no ports, paths or spaces")
			}
		}
	}
	if last := labels[len(labels)-1][0]; (last < 'a' || last > 'z') && (last < 'A' || last > 'Z') {
		return errors.New("a name must end in a label that starts with a letter; write an address in its usual form")
	}
	return nil
}
