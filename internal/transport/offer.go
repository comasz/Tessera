package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"syscall"

	"github.com/comasz/tessera/internal/settings"
)

// actionOffer is the audit action of a TLS offer: one handshake in which a
// client offers a fixed set of protocol versions and cipher suites. It has its
// own label so that the log tells it from the one handshake a service read makes
// to see the certificate.
const actionOffer = "tls-offer"

// An offer is a fixed question put to a TLS server: "do you complete a handshake
// if this is all I offer?" It is how Tessera learns which old protocol versions
// and which weak cipher suites a server still accepts, and it is the only way a
// scanner gets a handshake that offers anything but the normal client's list.
//
// Everything an offer contains lives in offerSpecs, in this package, written in
// code from the tls package's own constants. A scanner names an offer; it can
// never give a version range, a list of suites or any byte of the hello. The
// settings choose which of the names may be asked (tcp.tls_offers), so the most
// handshakes one port can cost is the length of that list.
type offerSpec struct {
	// name is how the offer is written in the settings and asked for.
	name string
	// min and max are the protocol versions offered, as the tls package's
	// constants.
	min, max uint16
	// suites are the TLS 1.0 to 1.2 cipher suites offered. A TLS 1.3 offer has
	// none, since a TLS 1.3 client has no say in them.
	suites []uint16
	// curves are the key exchange groups offered, as the tls package's constants.
	// It is nil for every offer but the one that asks about a group, and then the
	// client offers its usual groups. A group offer lists the one group it asks
	// about, so a completed handshake means the server took that group: the client
	// holds a key share for it and for nothing else.
	curves []tls.CurveID
	// what says in words what is offered. It goes into the audit record, so it is
	// fixed text and holds nothing from the target.
	what string
}

// offerSpecs lists every offer, in the order of settings.KnownTLSOffers. It
// builds the list afresh on each call, so nobody holds a list that something else
// could change.
//
// A protocol version is offered with every cipher suite the client has for it,
// not with the tls package's default list. The default leaves out the suites
// that are weak, and a server that speaks TLS 1.0 only through one of those would
// otherwise answer "no" to the version it does accept. The weak families are
// offered from TLS 1.0 to 1.2 with nothing else, so a server that completes the
// handshake has accepted one of them. The group offer is TLS 1.3 with a single key
// exchange group, the hybrid of X25519 and ML-KEM-768: the client offers no other
// group and holds a key share for that one only, so a server that completes the
// handshake has used it, and one that has no such group has nothing to agree on.
func offerSpecs() []offerSpec {
	return []offerSpec{
		{settings.TLSOffer10, tls.VersionTLS10, tls.VersionTLS10, suitesBeforeTLS13(), nil, "TLS 1.0 alone, with every cipher suite for it"},
		{settings.TLSOffer11, tls.VersionTLS11, tls.VersionTLS11, suitesBeforeTLS13(), nil, "TLS 1.1 alone, with every cipher suite for it"},
		{settings.TLSOffer12, tls.VersionTLS12, tls.VersionTLS12, suitesBeforeTLS13(), nil, "TLS 1.2 alone, with every cipher suite for it"},
		{settings.TLSOffer13, tls.VersionTLS13, tls.VersionTLS13, nil, nil, "TLS 1.3 alone"},
		{settings.TLSOfferRC4, tls.VersionTLS10, tls.VersionTLS12, []uint16{
			tls.TLS_RSA_WITH_RC4_128_SHA,
			tls.TLS_ECDHE_RSA_WITH_RC4_128_SHA,
			tls.TLS_ECDHE_ECDSA_WITH_RC4_128_SHA,
		}, nil, "TLS 1.0 to 1.2 with only the cipher suites that use RC4"},
		{settings.TLSOffer3DES, tls.VersionTLS10, tls.VersionTLS12, []uint16{
			tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA,
		}, nil, "TLS 1.0 to 1.2 with only the cipher suites that use Triple DES"},
		{settings.TLSOfferRSAKex, tls.VersionTLS10, tls.VersionTLS12, []uint16{
			tls.TLS_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_RSA_WITH_AES_256_CBC_SHA,
			tls.TLS_RSA_WITH_AES_128_CBC_SHA256,
			tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
		}, nil, "TLS 1.0 to 1.2 with only the cipher suites that use RSA key exchange"},
		{settings.TLSOfferX25519MLKEM768, tls.VersionTLS13, tls.VersionTLS13, nil, []tls.CurveID{tls.X25519MLKEM768},
			"TLS 1.3 alone, with X25519MLKEM768 as its only key exchange group"},
	}
}

// suitesBeforeTLS13 is every cipher suite the tls package can offer for TLS 1.0
// to 1.2, the weak ones included, as the package itself lists them.
func suitesBeforeTLS13() []uint16 {
	var ids []uint16
	for _, list := range [][]*tls.CipherSuite{tls.CipherSuites(), tls.InsecureCipherSuites()} {
		for _, s := range list {
			for _, v := range s.SupportedVersions {
				if v < tls.VersionTLS13 {
					ids = append(ids, s.ID)
					break
				}
			}
		}
	}
	return ids
}

// offerNames is the set of offers the settings allow.
func offerNames(t settings.TCPSettings) map[string]struct{} {
	names := make(map[string]struct{}, len(t.TLSOffers))
	for _, n := range t.TLSOffers {
		names[n] = struct{}{}
	}
	return names
}

// offerNamed returns the offer the settings allow under that name. A name that
// is not an offer, or that the operator has not listed, is refused before
// anything is attempted, so nothing is recorded. The match is exact: no case
// folding, no trimming.
func (l *Layer) offerNamed(name string) (offerSpec, error) {
	for _, o := range offerSpecs() {
		if o.name != name {
			continue
		}
		if _, ok := l.offers[name]; !ok {
			return offerSpec{}, fmt.Errorf("%w: the TLS offer %q is not one the settings list (tcp.tls_offers)", ErrInvalidRequest, name)
		}
		return o, nil
	}
	return offerSpec{}, fmt.Errorf("%w: %q is not a TLS offer (the names are %s)", ErrInvalidRequest, shorten(name, 40), strings.Join(settings.KnownTLSOffers(), ", "))
}

// shorten cuts s to at most n bytes for an error message, so a long string from
// a caller does not fill one.
func shorten(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// Answer is how a server answered an offer. Its zero value is no answer at all,
// so a result that was never filled in claims nothing: it is not read as an
// acceptance.
type Answer uint8

const (
	// AnswerNone is the zero value: nothing is known. The door never returns it
	// in a result.
	AnswerNone Answer = iota
	// AnswerAccepted means the server completed a TLS handshake under the offer.
	AnswerAccepted
	// AnswerDeclinedByAlert means the server answered with a TLS alert that says
	// it cannot agree to what was offered: handshake failure, protocol version or
	// insufficient security.
	AnswerDeclinedByAlert
	// AnswerDeclinedByClose means the server ended the connection after the
	// hello, without a TLS alert. Servers and middleboxes that refuse an old
	// protocol often do this, but so does a server that is overloaded, so it is
	// weaker evidence than an alert.
	AnswerDeclinedByClose
	// AnswerDeclinedByVersion means the server answered the hello with a ServerHello
	// that names a protocol version below the lowest the offer held, and the client
	// ended the handshake. It is how a server written to RFC 5246 appendix E says
	// no: it picks the highest version it has that is not above the client's, so a
	// TLS 1.0 server that is offered TLS 1.2 alone says it will speak TLS 1.0. The
	// version it named is in OfferResult.Named.
	AnswerDeclinedByVersion
)

// String says in words how the server answered.
func (a Answer) String() string {
	switch a {
	case AnswerNone:
		return "no answer"
	case AnswerAccepted:
		return "the server accepted"
	case AnswerDeclinedByAlert:
		return "the server answered with an alert that says it cannot agree"
	case AnswerDeclinedByClose:
		return "the server closed the connection without an alert"
	case AnswerDeclinedByVersion:
		return "the server named a protocol version below the lowest the offer held"
	}
	return "unknown"
}

// OfferResult is a server's answer to one offer.
type OfferResult struct {
	// Offer is the name of the offer that was made, as in the settings.
	Offer string
	// Addr and Port are where the connection was made.
	Addr netip.Addr
	Port uint16
	// Answer is what the server did. The door always sets it to one of the three
	// answers; the zero value, AnswerNone, means a result nobody filled in.
	Answer Answer
	// Version and CipherSuite are what the handshake negotiated, as the tls
	// package's constants. They are zero unless the server accepted, and they are
	// always within what the offer held.
	Version     uint16
	CipherSuite uint16
	// Named is the protocol version a server said it would speak, as the number it
	// sent. It is set only when the answer is AnswerDeclinedByVersion, and then it is
	// one of SSL 3.0 to TLS 1.2 and below the lowest version the offer held. It is a
	// version the server named and not one it negotiated: no handshake was made at it.
	Named uint16
}

// Accepted reports that the server completed a handshake under the offer.
//
// A server that did not is only known not to have accepted this offer from this
// client at this time. It is not proof that the server would never accept it.
func (r *OfferResult) Accepted() bool { return r.Answer == AnswerAccepted }

// VersionName is the negotiated TLS version in words, such as "TLS 1.0", or empty
// if the server did not accept.
func (r *OfferResult) VersionName() string {
	if !r.Accepted() {
		return ""
	}
	return tls.VersionName(r.Version)
}

// CipherSuiteName is the negotiated cipher suite by its standard name, or empty
// if the server did not accept. It is produced here from a number, so nothing a
// server said is in it.
func (r *OfferResult) CipherSuiteName() string {
	if !r.Accepted() {
		return ""
	}
	return tls.CipherSuiteName(r.CipherSuite)
}

// versionSSL30 is the number SSL 3.0 goes by on the wire. The tls package keeps a
// constant for it that is marked deprecated, since it speaks nothing older than TLS
// 1.0, but a server may still name it.
const versionSSL30 uint16 = 0x0300

// NamedVersionName is the version a server named, in words, such as "TLS 1.0" or
// "SSL 3.0". It is empty unless the answer is a decline by version, and for a number
// that no server of that kind names. It is produced here from a number, so nothing a
// server said is in it.
func (r *OfferResult) NamedVersionName() string {
	if r.Answer != AnswerDeclinedByVersion {
		return ""
	}
	switch r.Named {
	case versionSSL30:
		return "SSL 3.0"
	case tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12:
		return tls.VersionName(r.Named)
	}
	return ""
}

// Offer puts one fixed offer to the TLS server on host and port and reports
// whether it completed a handshake. Nothing is sent after the handshake: no
// request, no data. A server that completed it is asked nothing more, and a
// server that did not is told nothing more.
//
// The offer is named and not described: it must be one of settings.KnownTLSOffers
// and one the operator listed in tcp.tls_offers. A scanner cannot give versions,
// cipher suites or bytes of its own. The host and the port are held to the same
// rules as for every probe (a plain name or address, a port from checks.ports or
// checks.exposed_ports), and the offer is rate limited, then decided and recorded
// by the engine (action tls-offer, one record per offer), and the name is looked
// up and its answer checked, before any connection is made. A refusal returns an
// error wrapping ErrRefused and no connection is made.
//
// A server that says it cannot agree answers with a result whose Answer says
// how; that is an answer, not an error. One way is to name a version below the
// lowest the offer held, which the client takes as a no and ends the handshake
// with an alert; the version it named is in the result. An error means the question was not
// answered: the connection could not be made, the server is not TLS, it did not
// finish in time, it answered with an alert that is not a refusal of the offer, or
// the context ended. Callers must not read an error as "declined".
//
// Two of those errors are facts about the target and carry their own error, as
// they do for a front page: a name that has no address gives ErrNoSuchHost, and a
// port nothing accepts on gives ErrNoConnection. Neither is a refusal. A caller
// that sees ErrNoConnection knows the offer never reached a server, and may stop
// asking that port; any other error leaves the next offer a fair question.
func (p *Prober) Offer(ctx context.Context, host string, port int, offer string) (*OfferResult, error) {
	spec, err := p.layer.offerNamed(offer)
	if err != nil {
		return nil, err
	}
	// The same configuration as every handshake (the server name is the host, and
	// the one place that skips verification), with the offer's suites and key
	// exchange groups added.
	cfg, name, err := p.tlsConfig(host, HandshakeOptions{MinVersion: spec.min, MaxVersion: spec.max})
	if err != nil {
		return nil, err
	}
	cfg.CipherSuites = spec.suites
	cfg.CurvePreferences = spec.curves
	detail := fmt.Sprintf("TLS offer %s on port %d: %s", spec.name, port, spec.what)
	var out *OfferResult
	err = p.probe(ctx, host, port, actionOffer, detail,
		func(ctx context.Context, conn net.Conn, remote netip.AddrPort) error {
			res := &OfferResult{Offer: spec.name, Addr: remote.Addr(), Port: remote.Port()}
			hs, err := p.handshake(ctx, conn, cfg, name)
			if err != nil {
				a, ok := declineOf(err)
				if !ok {
					var named uint16
					if named, ok = lowerVersionOf(err, spec.min); !ok {
						return err
					}
					a, res.Named = AnswerDeclinedByVersion, named
				}
				res.Answer = a
			} else {
				res.Answer = AnswerAccepted
				res.Version, res.CipherSuite = hs.Version, hs.CipherSuite
			}
			out = res
			return nil
		})
	if err != nil {
		if remote, ok := resetWhileOpening(err); ok {
			// The server accepted the connection and reset it before the dial returned.
			// That is the ending of a connection the server accepted, read the same as
			// when the reset reaches the client a moment later, after the hello. Which of
			// the two a client sees depends on timing, and an answer must not.
			return &OfferResult{Offer: spec.name, Addr: remote.Addr(), Port: remote.Port(), Answer: AnswerDeclinedByClose}, nil
		}
		return nil, targetError(host, err)
	}
	return out, nil
}

// resetWhileOpening says whether err is a dial that ended because a server
// accepted the connection and reset it before the dial returned, and gives the
// address that did. The connection was made, unlike one to a closed port, which is
// refused outright. Any refusal in err wins: an address the warrant does not
// permit is never read as a server that answered. Of the attempts a dial made
// (one for each address of the name), the first reset is the one reported.
func resetWhileOpening(err error) (netip.AddrPort, bool) {
	if errors.Is(err, ErrRefused) || errors.Is(err, ErrRateLimited) || errors.Is(err, ErrInvalidRequest) {
		return netip.AddrPort{}, false
	}
	return firstDialReset(err)
}

// firstDialReset looks through err, which may hold the errors of several
// attempts, for the first dial that was reset. It walks the errors itself because
// errors.As stops at the first dial error, which may be a refused connection to
// another address.
func firstDialReset(err error) (netip.AddrPort, bool) {
	switch e := err.(type) { //nolint:errorlint // the walk is the point: each error of a joined one is looked at
	case nil:
	case *net.OpError:
		if e.Op == "dial" && e.Addr != nil && errors.Is(e.Err, syscall.ECONNRESET) {
			if ap, perr := netip.ParseAddrPort(e.Addr.String()); perr == nil {
				return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
			}
		}
	case interface{ Unwrap() []error }:
		for _, c := range e.Unwrap() {
			if ap, ok := firstDialReset(c); ok {
				return ap, true
			}
		}
	case interface{ Unwrap() error }:
		return firstDialReset(e.Unwrap())
	}
	return netip.AddrPort{}, false
}

// TLS alert numbers that mean "I cannot agree to what you offered", from RFC
// 8446 section 6 and RFC 5246 section 7.2.2. Any other alert (an internal error, a
// name it does not know, a message out of order) says nothing about the offer.
const (
	alertHandshakeFailure     = 40
	alertProtocolVersion      = 70
	alertInsufficientSecurity = 71
)

// declineOf says whether a failed handshake is a server declining the offer, and
// how. Only a server's answer counts: an alert that says it cannot agree, or the
// connection ended from the other side straight after the hello. A timeout, a
// server that is not TLS, a local failure and any other alert are not answers, so
// the caller gets an error and no claim is made.
func declineOf(err error) (Answer, bool) {
	if code, ok := alertFrom(err); ok {
		switch code {
		case alertHandshakeFailure, alertProtocolVersion, alertInsufficientSecurity:
			return AnswerDeclinedByAlert, true
		}
		return AnswerNone, false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return AnswerDeclinedByClose, true
	}
	return AnswerNone, false
}

// versionErrorText is how the tls package starts the error it makes when a server
// names a protocol version the client did not offer. The number follows, as the
// digits of a hexadecimal number, and nothing follows it.
const versionErrorText = "tls: server selected unsupported protocol version "

// lowerVersionOf says whether err is the client ending a handshake because the
// server named a protocol version below lowest, the lowest version the offer held,
// and gives the version it named.
//
// The tls package reports this as a plain error that holds only the number, and
// there is no other way to get it from there: the client has already decided
// before it gives anything back. So the number is read out of that one message,
// and only if the message is exactly the one the package writes, from an error the
// client made and not one that came from the network, and the number is written
// the way the package writes it (lower case digits, no zeros in front, no more
// than four digits). Any other error, or another wording after a change of the tls
// package, is not read, so the offer ends as one that was not answered, which is
// the safe side. A test makes a real handshake against a server that names a
// lower version, so a change of wording is seen the day the toolchain moves.
//
// A server names a version for itself and nothing in the message is its text. A
// number counts only if it is SSL 3.0 or a TLS version below the lowest offered: a
// server that names one above what the client offered, or a number that is no
// version, did not say it would speak something older.
func lowerVersionOf(err error, lowest uint16) (uint16, bool) {
	if err == nil {
		return 0, false
	}
	var oe *net.OpError
	if errors.As(err, &oe) {
		return 0, false
	}
	root := err
	for u := errors.Unwrap(root); u != nil; u = errors.Unwrap(root) {
		root = u
	}
	digits, ok := strings.CutPrefix(root.Error(), versionErrorText)
	if !ok {
		return 0, false
	}
	// Sixteen bits keeps it to four digits and refuses an empty string and a sign;
	// writing it back keeps it to the form the package writes.
	n, perr := strconv.ParseUint(digits, 16, 16)
	if perr != nil || strconv.FormatUint(n, 16) != digits {
		return 0, false
	}
	named := uint16(n) //nolint:gosec // parsed with 16 bits, so it fits
	if named < versionSSL30 || named >= lowest {
		return 0, false
	}
	return named, true
}

// alertFrom returns the number of the TLS alert the server sent, if err says it
// sent one. The tls package reports an alert from the peer as a net.OpError with
// the operation "remote error" and an alert value it does not export; that value
// is a number, which is read here and never its text.
func alertFrom(err error) (uint8, bool) {
	var oe *net.OpError
	if !errors.As(err, &oe) || oe.Op != "remote error" {
		return 0, false
	}
	v := reflect.ValueOf(oe.Err)
	if v.Kind() != reflect.Uint8 {
		return 0, false
	}
	return uint8(v.Uint()), true //nolint:gosec // the kind is Uint8, so the value fits
}
