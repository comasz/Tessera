package enum

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/comasz/tessera/internal/discovery"
	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

// OfferProber is everything a TLS offers run may ask of the network: put one
// named offer to a port. *transport.Prober is the real one. The call takes the
// name of an offer and nothing else about it, so a run cannot choose a protocol
// version, a cipher suite or a byte of the hello; it cannot look a name up on
// its own, and it cannot choose a tier, because the prober was bound to a
// warrant, a run and a tier before the run saw it.
type OfferProber interface {
	// Offer connects to host on port, offers the TLS versions and cipher suites
	// the offer of that name stands for, and reports whether the server completed
	// a handshake. Nothing is sent after it.
	Offer(ctx context.Context, host string, port int, offer string) (*transport.OfferResult, error)
}

var _ OfferProber = (*transport.Prober)(nil)

// OfferState says what a TLS offers run found out about one offer on one port.
type OfferState string

const (
	// OfferAccepted means the server completed a handshake under the offer, so it
	// still takes what the offer holds. Version and CipherSuite say what it chose.
	OfferAccepted OfferState = "accepted"
	// OfferDeclinedByAlert means the server answered the offer with a TLS alert that
	// says it cannot agree to it. It is the plain "no" of a TLS server.
	OfferDeclinedByAlert OfferState = "declined-alert"
	// OfferDeclinedByClose means the server ended the connection after the hello
	// without an alert. Servers and middleboxes that refuse an old protocol often do
	// this, and so does a server that is overloaded, so it is weaker evidence than an
	// alert.
	OfferDeclinedByClose OfferState = "declined-closed"
	// OfferDeclinedByVersion means the server answered the offer by naming a protocol
	// version below the lowest the offer held, and the client ended the handshake.
	// It is how a server that speaks only an older version says no, instead of with an
	// alert, so it is as plain a no as an alert is. Named says which version the
	// server named. The server did not complete a handshake at it, so it is a version
	// the server said it would speak, not one it was seen to accept.
	OfferDeclinedByVersion OfferState = "declined-version"
	// OfferNoAnswer means nothing accepted a connection on the port. The offer never
	// reached a server.
	OfferNoAnswer OfferState = "no-answer"
	// OfferRefused means the transport would not ask and nothing was sent: the
	// warrant does not cover the name, has ended, or the name points at an address
	// the warrant does not permit. It says nothing about the port.
	OfferRefused OfferState = "refused"
	// OfferFailed means the offer was not answered, for a reason Why gives: the
	// server was reached but did not speak TLS, was too slow, or answered with
	// something that is not a reply to an offer; or the rate limit held the offer
	// back. It says nothing about what the server accepts, and it is never read as a
	// decline.
	OfferFailed OfferState = "failed"
	// OfferNotChecked means the offer was never put, because the run, or the check
	// of the name or the port, ended first. Why says which.
	OfferNotChecked OfferState = "not-checked"
)

// OfferResult is what a TLS offers run found out about one offer on one port. It
// is a fact about one server at one time: a server that did not accept is only
// known not to have accepted this offer from this client then, which is not proof
// it never would.
type OfferResult struct {
	// Offer is the name of the offer, as in the settings (tcp.tls_offers).
	Offer string     `json:"offer"`
	State OfferState `json:"state"`
	// Why explains every state except a plain accepted or declined offer, in words
	// written here.
	Why string `json:"why"`
	// Addr is the address the transport connected to, which it had just checked. It
	// is set when the server answered the offer, accepted or not, and is zero
	// otherwise. It can differ from one offer to the next for a name with several
	// addresses.
	Addr netip.Addr `json:"addr"`
	// Version and CipherSuite are what the server chose, in words ("TLS 1.0",
	// "TLS_RSA_WITH_RC4_128_SHA"). They are set only for an accepted offer, and they
	// are produced from numbers, not read from the server.
	Version     string `json:"version"`
	CipherSuite string `json:"cipher_suite"`
	// Named is the protocol version a server named when it declined the offer, in
	// words ("SSL 3.0", "TLS 1.0"). It is set only for an offer declined by version, it
	// is always below the lowest version the offer held, and it is produced from a
	// number, not read from the server. It is never a version the server accepted:
	// Version is empty for such an offer.
	Named string `json:"named_version"`
}

// PortOffers is what a TLS offers run found out about one port of one name.
type PortOffers struct {
	Port int `json:"port"`
	// TLSSeen says that the service run completed a TLS handshake on this port with
	// the usual offer. When it is not set, the server was silent and did not
	// complete one, and the port was asked only as far as the first answer showed it
	// to be a TLS server at all (see PutOffers).
	TLSSeen bool `json:"tls_seen"`
	// Offers has one entry for each offer the run was set to put, in that order. One
	// the run did not reach is in it as OfferNotChecked.
	Offers []OfferResult `json:"offers"`
}

// HostOffers is what a TLS offers run found out about one name.
type HostOffers struct {
	// Name, Origin and Sources are as they are in the HostServices the name came from.
	Name    string             `json:"name"`
	Origin  Origin             `json:"origin"`
	Sources []discovery.Source `json:"sources"`
	// Ports has one entry for each port of the name the run asked about, in the
	// order of the service result.
	Ports []PortOffers `json:"ports"`
	// CheckedAt is when the check of this name ended, in UTC. It is zero for a name
	// none of whose offers was reached.
	CheckedAt time.Time `json:"checked_at"`
}

// OffersResult is what a TLS offers run found.
type OffersResult struct {
	// Hosts is one entry per name taken, in the order of the service result.
	Hosts []HostOffers `json:"hosts"`
	// Cut counts the names left out because a run may look at no more than
	// enum.max_hosts of them. Nothing was asked about them.
	Cut int `json:"cut"`
	// NoPorts counts the names of the service result that had no port to put an
	// offer to: no open port whose server stayed silent.
	NoPorts int `json:"no_ports"`
	// Invalid counts the names that are not a plain host name or address, and
	// BadPorts the ports that are not a port number or are listed twice for a name.
	Invalid  int `json:"invalid"`
	BadPorts int `json:"bad_ports"`
	// Offers counts the offers the run asked the transport to put. It counts what was
	// asked for, not what was recorded: an offer turned away before a decision (a
	// form of name or a port the transport never accepts, an offer it does not list,
	// or the rate limit) writes no audit record, and a refusal after a decision writes
	// a second one.
	Offers int `json:"offers"`
}

// Count says how many offers, over all names and ports, are in the given state.
func (r OffersResult) Count(s OfferState) int {
	n := 0
	for _, h := range r.Hosts {
		for _, p := range h.Ports {
			for _, o := range p.Offers {
				if o.State == s {
					n++
				}
			}
		}
	}
	return n
}

// versionsOf lists the version words an accepted offer may report, by offer: a
// version offer is accepted at that version, a family of weak suites at any of the
// three versions it is offered at, and the offer of a key exchange group at TLS 1.3,
// the only version that has the group. They are words and not the tls
// package's constants, so that the record is checked by what it says and not by
// what a library calls things.
var versionsOf = map[string][]string{
	settings.TLSOffer10:     {"TLS 1.0"},
	settings.TLSOffer11:     {"TLS 1.1"},
	settings.TLSOffer12:     {"TLS 1.2"},
	settings.TLSOffer13:     {"TLS 1.3"},
	settings.TLSOfferRC4:    {"TLS 1.0", "TLS 1.1", "TLS 1.2"},
	settings.TLSOffer3DES:   {"TLS 1.0", "TLS 1.1", "TLS 1.2"},
	settings.TLSOfferRSAKex: {"TLS 1.0", "TLS 1.1", "TLS 1.2"},

	settings.TLSOfferX25519MLKEM768: {"TLS 1.3"},
}

// versionRanks lists the versions a server can name, from the oldest, in words. An
// offer holds versions from the one it starts at, which is the first in its list in
// versionsOf.
var versionRanks = []string{"SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"}

// namedFits says whether a version, in words, is one a server can have named when
// it declined the offer by version: one the offer did not hold, below the lowest it
// did. A server that names a version above the offer, or a word that is no version,
// has not said it will speak something older.
func namedFits(offer, named string) bool {
	held := versionsOf[offer]
	if len(held) == 0 {
		return false
	}
	got := slices.Index(versionRanks, named)
	return got >= 0 && got < slices.Index(versionRanks, held[0])
}

// showsTLS says whether an offer in this state shows that a TLS server is on the
// port: a completed handshake, an alert and a version named in a hello are each a
// TLS server speaking. A close and every state where nothing was answered are not.
// The run uses it to decide whether to go on asking a port nobody saw TLS on, and
// the stored record is held to the same rule.
func showsTLS(s OfferState) bool {
	return s == OfferAccepted || s == OfferDeclinedByAlert || s == OfferDeclinedByVersion
}

// tls13Suites are the only cipher suites TLS 1.3 has. They are the ones an
// accepted TLS 1.3 offer reports (the offer of a key exchange group too, since it
// is TLS 1.3), and the ones no earlier version reports.
var tls13Suites = []string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"}

// suiteFits says whether a cipher suite, by its standard name, is one a server
// can have chosen when it accepted the offer. A weak family is told by its name
// (RC4, Triple DES, a key exchange that is plain RSA), so a suite added to a family
// later is still told as one of it. The versions up to 1.2 take any suite that is
// not one of TLS 1.3's.
func suiteFits(offer, suite string) bool {
	switch offer {
	case settings.TLSOffer13, settings.TLSOfferX25519MLKEM768:
		return slices.Contains(tls13Suites, suite)
	case settings.TLSOfferRC4:
		return strings.HasPrefix(suite, "TLS_") && strings.Contains(suite, "_RC4_")
	case settings.TLSOffer3DES:
		return strings.HasPrefix(suite, "TLS_") && strings.Contains(suite, "_3DES_")
	case settings.TLSOfferRSAKex:
		return strings.HasPrefix(suite, "TLS_RSA_WITH_")
	}
	return strings.HasPrefix(suite, "TLS_") && !slices.Contains(tls13Suites, suite)
}

// SuiteInFamily says whether a cipher suite, by its standard name, belongs to the
// weak family the offer of that name puts (suites-rc4, suites-3des or
// suites-rsa-kex). It is false for any other offer name, so a version offer or an
// offer Tessera does not know says nothing. A family is told by the suite's name,
// the way an accepted offer is held to it: a suite that is both RC4 and plain RSA
// key exchange belongs to both. It is for a check that has to say which weakness a
// suite a server chose carries, whichever offer the server chose it under.
func SuiteInFamily(offer, suite string) bool {
	switch offer {
	case settings.TLSOfferRC4, settings.TLSOffer3DES, settings.TLSOfferRSAKex:
		return suiteFits(offer, suite)
	}
	return false
}

// OfferConfig bounds a TLS offers run. Every field comes from the settings (see
// OfferConfigFrom): the zero value is refused, so a run cannot start without limits.
type OfferConfig struct {
	// Offers are put, in this order, on each port. Each is the name of an offer the
	// transport knows.
	Offers []string
	// MaxHosts is the most names one run looks at.
	MaxHosts int
	// Concurrency is the most names checked at the same time. The ports of one name,
	// and the offers on one port, are put one after another.
	Concurrency int
	// Now stamps each name with the time its check ended. Nil means time.Now. It is
	// not what a warrant's window is judged by: the transport has its own clock.
	Now func() time.Time
}

// OfferConfigFrom takes the limits of a run from the settings: the offers the
// operator listed (tcp.tls_offers), in the order written, and the limits on names
// that every enumeration step shares.
func OfferConfigFrom(e settings.EnumSettings, t settings.TCPSettings) OfferConfig {
	return OfferConfig{Offers: slices.Clone(t.TLSOffers), MaxHosts: e.MaxHosts, Concurrency: e.Concurrency}
}

func (c OfferConfig) validate() error {
	switch {
	case c.MaxHosts < 1:
		return errors.New("enum: the run needs a limit on how many names it looks at (enum.max_hosts)")
	case c.Concurrency < 1:
		return errors.New("enum: the run needs a limit on how many names it checks at once (enum.concurrency)")
	case len(c.Offers) < 1:
		return errors.New("enum: no TLS offer is listed (tcp.tls_offers), which turns the offers run off")
	}
	// Every offer is a known one and none is listed twice, so a run puts at most as
	// many offers on a port as there are kinds of offer.
	seen := map[string]bool{}
	for _, o := range c.Offers {
		switch {
		case !slices.Contains(settings.KnownTLSOffers(), o):
			return fmt.Errorf("enum: %q is not a TLS offer Tessera knows (tcp.tls_offers)", plainN(o, 40))
		case seen[o]:
			return fmt.Errorf("enum: the TLS offer %q is listed twice (tcp.tls_offers)", o)
		}
		seen[o] = true
	}
	return nil
}

// offerPort is a port a TLS offer may be put to, as a run takes it from a service
// result.
type offerPort struct {
	port    int
	tlsSeen bool
}

// offerTarget is a name and the ports an offers run will ask on it.
type offerTarget struct {
	Target
	ports []offerPort
}

// PutOffers asks the TLS servers a service run found what they still accept. On
// each port where a server stayed silent and the service run therefore asked for a
// handshake, it puts the listed offers one after another, in order, each on its
// own connection: TLS 1.0 alone, TLS 1.1 alone, and so on, and the weak cipher
// suite families. A server that completes a handshake under an offer has accepted
// it; one that says it cannot agree has declined it. Nothing is sent after the
// handshake and nothing is asked that is not on the list, so this reads what a
// server still allows; it does not try to break it.
//
// The ports and the names come from the plain text of the service result, and
// every offer is asked of the name, never of an address the service run reported.
// A name in scope can point at any number of machines that are not the operator's,
// and the transport looks the name up again and connects only to an address it has
// just checked. A port is asked about only if the service run found it open and
// found its server silent, which is the one kind of port a service run sent a TLS
// hello to; a server that spoke first is never sent one. A name that is not a plain
// host name, or a port that is not a port number or is listed twice, is counted and
// skipped.
//
// A port where the service run did complete a handshake (TLSSeen) is asked every
// offer. A silent port where it did not may be a TLS server that takes only an old
// protocol, which the service run's usual offer does not include, or it may not be
// a TLS server at all (a web server on a plain port is silent too). Such a port is
// asked the first offer, and the run goes on only if the answer shows a TLS server:
// the handshake completed, or the server answered with a TLS alert. A server that
// closes the connection, speaks something else or does not answer is left alone
// after that one offer.
//
// Nothing here can contact anything the warrant does not cover: the prober asks
// the authorization engine before every offer and writes the record, so a name the
// warrant does not cover is refused and nothing is sent, whatever the service
// result says. A refusal is not a verdict on the server. One that is about the
// name (the warrant does not cover it, or it now points at an address the warrant
// does not permit), the rate limit, or an offer the transport will not build ends
// the check of that name and leaves the rest unchecked. Any other refusal (the
// warrant ended or was revoked, the tier or an approval does not fit, the audit
// record could not be written) applies to every name, so the run stops, the names
// not yet reached are left unchecked, and the error says why. A port nothing
// accepts a connection on ends the check of that port, not of the name.
//
// An offer is never retried. An error from the transport is never read as a
// decline: only the server's own answer is. At most Config.MaxHosts names are looked
// at, in the order of the result, and at most Config.Concurrency at a time; the
// transport's rate limits apply on top.
//
// When the context ends, what was found is in the result together with the offers
// that were not reached, and the error is the context's.
func PutOffers(ctx context.Context, p OfferProber, services ServiceResult, cfg OfferConfig) (OffersResult, error) {
	if p == nil {
		return OffersResult{}, errors.New("enum: an offers run needs a prober")
	}
	if err := cfg.validate(); err != nil {
		return OffersResult{}, err
	}
	targets, sel := selectSilent(services.Hosts, cfg.MaxHosts)
	res := OffersResult{Hosts: make([]HostOffers, len(targets)), Cut: sel.cut, NoPorts: sel.noPorts, Invalid: sel.invalid, BadPorts: sel.badPorts}

	o := &offerer{p: p, cfg: cfg, now: cfg.Now}
	o.cfg.Offers = slices.Clone(cfg.Offers)
	if o.now == nil {
		o.now = time.Now
	}
	for i, t := range targets {
		res.Hosts[i] = o.unreached(t)
	}

	forEach(len(targets), cfg.Concurrency, o.stopped.Load, func(i int) {
		res.Hosts[i] = o.putHost(ctx, targets[i])
	})
	res.Offers = int(o.asked.Load())

	if res.Count(OfferNotChecked) == 0 {
		return res, nil
	}
	// Some offers were not reached. Where the run itself ended, say so on each of
	// them, and return the cause.
	var cause error
	switch {
	case ctx.Err() != nil:
		cause = ctx.Err()
	case o.cause() != nil:
		cause = fmt.Errorf("the run stopped before every name was checked: %w", o.cause())
	}
	for i := range res.Hosts {
		for j := range res.Hosts[i].Ports {
			for k := range res.Hosts[i].Ports[j].Offers {
				of := &res.Hosts[i].Ports[j].Offers[k]
				if of.State != OfferNotChecked || of.Why != whyNotReached {
					continue
				}
				switch {
				case ctx.Err() != nil:
					of.Why = "the run was stopped before this offer was reached"
				case o.cause() != nil:
					of.Why = plain("the run stopped before this offer was reached: " + o.cause().Error())
				}
			}
		}
	}
	return res, cause
}

// selection counts what selectSilent left out.
type selection struct {
	cut, noPorts, invalid, badPorts int
}

// selectSilent takes the names and ports an offers run will ask about from a
// service result: each name once, in the order given, with the open ports whose
// server stayed silent, each once, up to limit names. Only what the service result
// says about a name and a port is read: the name, its origin and sources, and for
// each port its number, its state and whether the server said anything or
// completed a TLS handshake. The address a service run connected to, the banner
// text and the certificate are never read.
func selectSilent(in []HostServices, limit int) (out []offerTarget, sel selection) {
	seen := make(map[string]struct{}, min(len(in), limit))
	for _, h := range in {
		key, ok := canonical(h.Name)
		if !ok {
			sel.invalid++
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		var ports []offerPort
		listed := map[int]bool{}
		for _, p := range h.Ports {
			if p.State != PortOpen || p.Service == nil || p.Service.BannerBytes != 0 || p.Service.Banner != "" || p.Service.BannerCut {
				// Not open, or the server spoke first: there is nothing to put an offer to.
				continue
			}
			if p.Port < 1 || p.Port > 65535 || listed[p.Port] {
				sel.badPorts++
				continue
			}
			listed[p.Port] = true
			ports = append(ports, offerPort{port: p.Port, tlsSeen: p.Service.TLS != nil})
		}
		switch {
		case len(ports) == 0:
			sel.noPorts++
		case len(out) >= limit:
			sel.cut++
		default:
			out = append(out, offerTarget{Target: cleanTarget(key, h.Origin, h.Sources), ports: ports})
		}
	}
	return out, sel
}

// offerer holds one offers run's state.
type offerer struct {
	p   OfferProber
	cfg OfferConfig
	now func() time.Time

	asked atomic.Int64

	stopper
}

// reach says how far a result ends the checking.
type reach int

const (
	// reachNone means the next offer on the port is still a fair question.
	reachNone reach = iota
	// reachPort means the rest of the port's offers would be the same question
	// about the same port. The next port of the name is still a fair question.
	reachPort
	// reachName means the rest of the name would be the same question about the
	// same name.
	reachName
)

// unreached is a name with every offer not checked, which is what it stays if the
// run ends before it is reached.
func (o *offerer) unreached(t offerTarget) HostOffers {
	h := HostOffers{Name: t.Name, Origin: t.Origin, Sources: t.Sources, Ports: make([]PortOffers, len(t.ports))}
	for i, p := range t.ports {
		h.Ports[i] = o.unreachedPort(p)
	}
	return h
}

func (o *offerer) unreachedPort(p offerPort) PortOffers {
	pr := PortOffers{Port: p.port, TLSSeen: p.tlsSeen, Offers: make([]OfferResult, len(o.cfg.Offers))}
	for i, name := range o.cfg.Offers {
		pr.Offers[i] = OfferResult{Offer: name, State: OfferNotChecked, Why: whyNotReached}
	}
	return pr
}

// putOffer is the one place an offer is put. It is always for the name, never for
// an address; the port comes from the service result and the offer from the settings.
func (o *offerer) putOffer(ctx context.Context, name string, port int, offer string) (*transport.OfferResult, error) {
	o.asked.Add(1)
	r, err := o.p.Offer(ctx, name, port, offer)
	if err == nil && r == nil {
		err = errors.New("the offer gave no result")
	}
	return r, err
}

// putHost puts the offers on the ports of one name, one port after another, and
// stamps the time it ended.
func (o *offerer) putHost(ctx context.Context, t offerTarget) HostOffers {
	h := o.unreached(t)
	reached := false
	for i, p := range t.ports {
		// The end of the run is seen by putPort before each offer, so the ports left
		// are as unreached as those of a name never started: the end of the run says
		// so on every offer of them.
		pr, nameEnds := o.putPort(ctx, t.Name, p)
		h.Ports[i] = pr
		for _, res := range pr.Offers {
			reached = reached || res.State != OfferNotChecked
		}
		if nameEnds {
			// The offers left on this port and the ports after it would be the same
			// question about the same name.
			why := plain(fmt.Sprintf("the check of this name ended at port %d: %s", p.port, endedBecause(pr)))
			if ctx.Err() != nil {
				why = whyStopped
			}
			for j := i; j < len(h.Ports); j++ {
				for k := range h.Ports[j].Offers {
					if of := &h.Ports[j].Offers[k]; of.State == OfferNotChecked && of.Why == whyNotReached {
						of.Why = why
					}
				}
			}
			break
		}
	}
	if reached {
		h.CheckedAt = o.now().UTC()
	}
	return h
}

// endedBecause is the reason of the last offer of a port that was put, which is
// the one that ended the check.
func endedBecause(pr PortOffers) string {
	for _, of := range slices.Backward(pr.Offers) {
		if of.State != OfferNotChecked {
			return of.Why
		}
	}
	return ""
}

// putPort puts the offers on one port, one after another, in order. The second
// result says that the check of the whole name ends here, and not only that of the port.
func (o *offerer) putPort(ctx context.Context, name string, p offerPort) (PortOffers, bool) {
	pr := o.unreachedPort(p)
	confirmed := p.tlsSeen
	for i, offer := range o.cfg.Offers {
		if ctx.Err() != nil {
			// The offers left are as unreached as those of a port never started.
			break
		}
		res, r := o.putOne(ctx, name, p.port, offer)
		pr.Offers[i] = res
		if r == reachName {
			return pr, true
		}
		if showsTLS(res.State) {
			// A completed handshake, a TLS alert and a version named in a hello are each a
			// TLS server speaking.
			confirmed = true
		}
		var why string
		switch {
		case r == reachPort:
			why = fmt.Sprintf("the check of this port ended at offer %s: %s", offer, res.Why)
		case !confirmed:
			// A silent port that the service run did not find to be TLS has had its one
			// question. What came back does not show a TLS server, so the rest are not put.
			why = fmt.Sprintf("the server did not answer offer %s like a TLS server, so no more offers were put to this port", offer)
		default:
			continue
		}
		for j := i + 1; j < len(pr.Offers); j++ {
			pr.Offers[j].Why = plain(why)
		}
		return pr, false
	}
	return pr, false
}

// putOne puts one offer and turns what came back into a result.
func (o *offerer) putOne(ctx context.Context, name string, port int, offer string) (OfferResult, reach) {
	res := OfferResult{Offer: offer}
	a, err := o.putOffer(ctx, name, port, offer)
	if err != nil {
		return o.failed(ctx, res, err)
	}
	if a.Offer != offer {
		// An answer to another question is not an answer to this one.
		res.State, res.Why = OfferFailed, "the transport answered a different offer than the one asked"
		return res, reachNone
	}
	switch a.Answer {
	case transport.AnswerAccepted:
		// A server can only choose from what the offer held. An answer that names
		// another version or suite is not an answer to this offer, and is not read as
		// one that was accepted, whatever put it there.
		if !slices.Contains(versionsOf[offer], a.VersionName()) || !suiteFits(offer, a.CipherSuiteName()) {
			res.State, res.Why = OfferFailed, "the transport reported a version or a cipher suite that this offer does not hold"
			return res, reachNone
		}
		res.State = OfferAccepted
		res.Version = plainN(a.VersionName(), maxNameText)
		res.CipherSuite = plainN(a.CipherSuiteName(), maxNameText)
	case transport.AnswerDeclinedByAlert:
		res.State = OfferDeclinedByAlert
	case transport.AnswerDeclinedByClose:
		res.State = OfferDeclinedByClose
	case transport.AnswerDeclinedByVersion:
		// A server can only name a version below what the offer held. A word for one
		// that is not is not a decline of this offer, whatever put it there.
		named := a.NamedVersionName()
		if !namedFits(offer, named) {
			res.State, res.Why = OfferFailed, "the transport reported a version that this offer cannot have been declined with"
			return res, reachNone
		}
		res.State = OfferDeclinedByVersion
		res.Named = named
	default:
		// The transport never returns this; a result nobody filled in claims nothing.
		res.State, res.Why = OfferFailed, "the transport gave no answer to this offer"
		return res, reachNone
	}
	res.Addr = reportAddr(a.Addr)
	return res, reachNone
}

// noteRefusal stops the run when err is a refusal that applies to every name, not
// only the one it was for.
func (o *offerer) noteRefusal(err error) {
	if errors.Is(err, transport.ErrRefused) && !aboutOneName(err) {
		o.stop(err)
	}
}

// failed turns an error that ended an offer into its state and the words for it.
// The second result says how far the error ends the check. A refusal that is not
// about this name alone stops the whole run.
func (o *offerer) failed(ctx context.Context, res OfferResult, err error) (OfferResult, reach) {
	switch {
	case ctx.Err() != nil:
		res.State, res.Why = OfferNotChecked, whyStopped
		return res, reachName
	case errors.Is(err, transport.ErrNoSuchHost):
		res.State, res.Why = OfferFailed, "the name has no address now"
		return res, reachName
	case errors.Is(err, transport.ErrRefused):
		res.State, res.Why = OfferRefused, plain(err.Error())
		o.noteRefusal(err)
		return res, reachName
	case errors.Is(err, transport.ErrNoConnection):
		// The offer never reached a server, so the others to this port would not either.
		res.State, res.Why = OfferNoAnswer, plain("nothing accepted a connection on this port (the attempt said: "+err.Error()+")")
		return res, reachPort
	case endsName(err):
		res.State, res.Why = OfferFailed, plain("the offer could not be put: "+err.Error())
		return res, reachName
	default:
		// Reached, but no answer to the offer: not a TLS server, one that did not
		// finish in time, a reply that is not a refusal of the offer. The words say what
		// the attempt said. It is not a decline, and a different offer may be answered.
		res.State, res.Why = OfferFailed, plain("the server did not answer this offer (the attempt said: "+err.Error()+")")
		return res, reachNone
	}
}
