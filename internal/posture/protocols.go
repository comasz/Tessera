package posture

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/settings"
)

// TLSProtocolsName is the name of the TLS versions and cipher suites check.
const TLSProtocolsName = "tls-protocols"

// The words a run keeps for a TLS version, as the transport spells them.
const (
	versionTLS10 = "TLS 1.0"
	versionTLS11 = "TLS 1.1"
	versionTLS12 = "TLS 1.2"
	versionTLS13 = "TLS 1.3"
)

// ProtocolConfig is what the TLS versions and suites check is built from. Every
// field comes from the settings (see ProtocolConfigFrom); the zero value is
// refused, so a check cannot be made without its limits. The check has no
// threshold of its own: what it reports is which offers a server accepted.
type ProtocolConfig struct {
	// MaxEvidence and MaxFactChars are the limits the registry holds a note to
	// (posture.max_evidence and posture.max_fact_chars), kept inside by the check
	// itself for the reason given at HeaderConfig.
	MaxEvidence  int
	MaxFactChars int
}

// ProtocolConfigFrom reads the config from the settings.
func ProtocolConfigFrom(p settings.PostureSettings) ProtocolConfig {
	return ProtocolConfig{MaxEvidence: p.MaxEvidence, MaxFactChars: p.MaxFactChars}
}

// TLSProtocols is the check of the TLS versions and cipher suites a server
// accepted when the offers step put them to it. It reads that step, and the
// services step for the handshake the usual offer completed, and sends nothing.
//
// What it says is about what a server did when asked: an offer that was accepted
// is a fact, and an offer that was declined is only "not seen to be accepted". It
// never says a server does not support something, and it makes no claim from an
// offer that was not answered (an error, a refusal, a port nothing accepted on, an
// offer the run did not reach): those are not declines. Claims that set one answer
// against another are made only when the answers can be about one server.
type TLSProtocols struct{ cfg ProtocolConfig }

var _ Check = (*TLSProtocols)(nil)

// NewTLSProtocols makes the check, or says which limit is missing.
func NewTLSProtocols(cfg ProtocolConfig) (*TLSProtocols, error) {
	if cfg.MaxEvidence < 1 || cfg.MaxFactChars < minFactChars {
		return nil, fmt.Errorf("posture: the TLS protocols check needs posture.max_evidence of at least 1 and posture.max_fact_chars of at least %d", minFactChars)
	}
	return &TLSProtocols{cfg: cfg}, nil
}

// Declare says what the check is: it reads the offers step and the services step,
// from active-safe asks. A run whose offers step was off or never ran skips it.
func (*TLSProtocols) Declare() Declaration {
	return Declaration{Name: TLSProtocolsName, Tier: authz.TierActiveSafe, Needs: []enum.StepName{enum.StepServices, enum.StepTLS}}
}

// usualKey names a port of a name in the services step.
type usualKey struct {
	name string
	port int
}

// Examine judges every port the offers step put offers to. A port at least one
// of whose offers was answered (accepted, or declined) is examined, and one none
// of whose offers was is unreached: the run holds nothing to judge it by.
func (c *TLSProtocols) Examine(run enum.Run) (Outcome, error) {
	usual := usualHandshakes(run.Services.Result)
	var out Outcome
	seen := map[string]bool{}
	for _, h := range run.TLS.Result.Hosts {
		for _, p := range h.Ports {
			j := newPortJudge(c.cfg, h, p, usual[usualKey{h.Name, p.Port}])
			if !j.reached() {
				out.Unreached++
				continue
			}
			out.Examined++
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

// usualHandshakes lists the handshakes the service run completed, by name and
// port. A name or port listed twice keeps the first.
func usualHandshakes(r enum.ServiceResult) map[usualKey]*enum.TLSInfo {
	m := map[usualKey]*enum.TLSInfo{}
	for _, h := range r.Hosts {
		for _, p := range h.Ports {
			if p.State != enum.PortOpen || p.Service == nil || p.Service.TLS == nil {
				continue
			}
			k := usualKey{h.Name, p.Port}
			if _, dup := m[k]; !dup {
				m[k] = p.Service.TLS
			}
		}
	}
	return m
}

// answered says the server replied to the offer, one way or the other.
func answered(o enum.OfferResult) bool {
	switch o.State {
	case enum.OfferAccepted, enum.OfferDeclinedByAlert, enum.OfferDeclinedByClose, enum.OfferDeclinedByVersion:
		return true
	}
	return false
}

// declined says the server replied to the offer with a no: by an alert, by naming
// a version below the offer, or by closing the connection. An offer that was not
// answered is not a decline.
func declined(o enum.OfferResult) bool {
	return o.State == enum.OfferDeclinedByAlert || o.State == enum.OfferDeclinedByClose || o.State == enum.OfferDeclinedByVersion
}

// closed says the offer was declined by closing the connection, which is weaker
// evidence than an alert.
func closed(o enum.OfferResult) bool { return o.State == enum.OfferDeclinedByClose }

// portJudge judges the offers put to one port.
type portJudge struct {
	cfg   ProtocolConfig
	name  string
	at    time.Time
	port  enum.PortOffers
	usual *enum.TLSInfo // what the service run's handshake showed, nil when none completed
	// offers are the port's offers in the order they were put, each name once: a
	// record is held to listing each offer once, and a second one is not read.
	offers []enum.OfferResult
	named  map[string]enum.OfferResult
	notes  []Note
}

func newPortJudge(cfg ProtocolConfig, h enum.HostOffers, p enum.PortOffers, usual *enum.TLSInfo) *portJudge {
	j := &portJudge{cfg: cfg, name: h.Name, at: h.CheckedAt, port: p, usual: usual, named: make(map[string]enum.OfferResult, len(p.Offers))}
	for _, o := range p.Offers {
		if _, dup := j.named[o.Offer]; !dup {
			j.named[o.Offer] = o
			j.offers = append(j.offers, o)
		}
	}
	return j
}

// reached says at least one offer was answered.
func (j *portJudge) reached() bool { return slices.ContainsFunc(j.offers, answered) }

func (j *portJudge) fact(step enum.StepName, label, value string) Fact {
	return Fact{Step: step, Label: label, Value: clean(value, j.cfg.MaxFactChars)}
}

func (j *portJudge) offerFact(label, value string) Fact { return j.fact(enum.StepTLS, label, value) }

// add records a note. The facts the caller gives come first and the time the name
// was checked comes last, and the list is cut to the limit, so the most telling
// fact survives a limit of one.
func (j *portJudge) add(n protocolNote, facts ...Fact) {
	if !j.at.IsZero() {
		facts = append(facts, j.offerFact("Checked at", j.at.UTC().Format(time.RFC3339)))
	}
	if len(facts) > j.cfg.MaxEvidence {
		facts = facts[:j.cfg.MaxEvidence]
	}
	j.notes = append(j.notes, Note{Name: j.name, Port: j.port.Port, Title: n.title, Detail: n.detail, Evidence: facts})
}

// accepted finds the offer that showed what fits asks for: the offer called
// prefer when it was accepted and fits, and otherwise the first accepted offer, in
// the order they were put, that fits. A server shows a version or a suite through
// any offer it took, so the check does not need the offer made for it.
func (j *portJudge) accepted(prefer string, fits func(enum.OfferResult) bool) (enum.OfferResult, bool) {
	if o, ok := j.named[prefer]; ok && o.State == enum.OfferAccepted && fits(o) {
		return o, true
	}
	for _, o := range j.offers {
		if o.State == enum.OfferAccepted && fits(o) {
			return o, true
		}
	}
	return enum.OfferResult{}, false
}

// anyOffer fits every offer: with it, accepted finds the first one that was accepted.
func anyOffer(enum.OfferResult) bool { return true }

// shown lists the facts of an accepted offer: the ones the caller names first, in
// the order it gives them, then the offer and the address that answered it.
func (j *portJudge) shown(o enum.OfferResult, first ...string) []Fact {
	all := map[string]string{"Version negotiated": o.Version, "Cipher suite": o.CipherSuite, "Offer": o.Offer}
	var facts []Fact
	for _, label := range first {
		facts = append(facts, j.offerFact(label, all[label]))
	}
	facts = append(facts, j.from(o)...)
	return facts
}

// from says which address answered the offer.
func (j *portJudge) from(o enum.OfferResult) []Fact {
	if !o.Addr.IsValid() {
		return nil
	}
	return []Fact{j.offerFact("Answered from", o.Addr.String())}
}

func (j *portJudge) judge() {
	j.legacyVersions()
	j.weakSuites()
	j.usualDidNotComplete()
	j.versionsAgainstEachOther()
}

// legacyVersions reports each retired version the server completed a handshake at,
// through the offer made for it or through any other offer it took.
func (j *portJudge) legacyVersions() {
	for _, v := range []struct{ word, offer string }{{versionTLS10, settings.TLSOffer10}, {versionTLS11, settings.TLSOffer11}} {
		o, ok := j.accepted(v.offer, func(o enum.OfferResult) bool { return o.Version == v.word })
		if !ok {
			continue
		}
		j.add(wording(v.offer), j.shown(o, "Version negotiated", "Cipher suite", "Offer")...)
	}
}

// weakSuites reports each weak family of cipher suites the server chose a suite
// of, whether it was offered only that family or chose such a suite among others.
func (j *portJudge) weakSuites() {
	for _, family := range []string{settings.TLSOfferRC4, settings.TLSOffer3DES, settings.TLSOfferRSAKex} {
		o, ok := j.accepted(family, func(o enum.OfferResult) bool { return enum.SuiteInFamily(family, o.CipherSuite) })
		if !ok {
			continue
		}
		j.add(wording(family), j.shown(o, "Cipher suite", "Version negotiated", "Offer")...)
	}
}

// usualDidNotComplete reports a port where an offer was accepted although the
// service run's usual handshake did not complete. The certificate check reads only
// completed usual handshakes, so a server like this has not had its certificate
// looked at.
func (j *portJudge) usualDidNotComplete() {
	if j.port.TLSSeen {
		return
	}
	o, ok := j.accepted("", anyOffer)
	if !ok {
		return
	}
	facts := append([]Fact{j.offerFact("Usual handshake", "did not complete")}, j.shown(o, "Offer", "Version negotiated")...)
	j.add(wording(noteUsual), facts...)
}

// versionsAgainstEachOther makes the two claims that set one answer against
// another: that only older versions were accepted, and that TLS 1.2 was but TLS 1.3
// was not. Each rests on declines, so each needs the offers to have been put and
// declined, and each needs the answers to be about one server: when the answers
// came from several addresses, or the record does not say what the service run's
// handshake negotiated, a version one server took says nothing about another's.
func (j *portJudge) versionsAgainstEachOther() {
	seen, oneServer := j.versionsSeen()
	if !oneServer {
		return
	}
	d12, d13 := j.named[settings.TLSOffer12], j.named[settings.TLSOffer13]
	legacy := seen[versionTLS10] || seen[versionTLS11]
	switch {
	// Only older versions: none of TLS 1.2 or 1.3 was taken through any offer, and the service
	// run's own handshake did not take one either. That handshake cannot give less than
	// TLS 1.2, so a port where one completed has it in seen and is left out here. A
	// server that named TLS 1.2 in declining an offer said it would speak it, and the
	// claim is not made of it.
	case legacy && !seen[versionTLS12] && !seen[versionTLS13] && declined(d12) && declined(d13) && !j.namedModern():
		o, _ := j.accepted("", anyOffer)
		facts := []Fact{
			j.offerFact("Offer "+settings.TLSOffer13, answerWords(d13)),
			j.offerFact("Offer "+settings.TLSOffer12, answerWords(d12)),
			j.offerFact("Accepted at", o.Version+" (offer "+o.Offer+")"),
		}
		facts = append(facts, j.from(o)...)
		n := wording(noteOnlyOlder)
		if closed(d12) || closed(d13) {
			n.detail += closeWeaker
		}
		j.add(n, facts...)
	case seen[versionTLS12] && !seen[versionTLS13] && declined(d13):
		facts := []Fact{j.offerFact("Offer "+settings.TLSOffer13, answerWords(d13)), j.offerFact("Accepted at", j.whereTLS12())}
		facts = append(facts, j.from(d13)...)
		n := wording(noteNo13)
		if closed(d13) {
			n.detail += closeWeaker
		}
		j.add(n, facts...)
	}
}

// versionsSeen says which versions a handshake was completed at on this port, from
// every accepted offer and from the service run's handshake, and whether every
// answer, those included, came from one address.
func (j *portJudge) versionsSeen() (seen map[string]bool, oneServer bool) {
	seen = map[string]bool{}
	addrs := map[netip.Addr]bool{}
	for _, o := range j.offers {
		if !answered(o) {
			continue
		}
		addrs[o.Addr] = true
		if o.State == enum.OfferAccepted {
			seen[o.Version] = true
		}
	}
	if !j.port.TLSSeen {
		return seen, len(addrs) <= 1
	}
	// The service run completed a handshake here, with an offer that cannot give less
	// than TLS 1.2. Which one it gave must be known to be read; a record that says a
	// handshake completed and holds no such version is not read for these claims.
	u := j.usual
	if u == nil || (u.Version != versionTLS12 && u.Version != versionTLS13) {
		return seen, false
	}
	seen[u.Version] = true
	addrs[u.Addr] = true
	return seen, len(addrs) <= 1
}

// whereTLS12 says how TLS 1.2 was seen: through an accepted offer, or through the
// handshake of the service run.
func (j *portJudge) whereTLS12() string {
	if o, ok := j.accepted(settings.TLSOffer12, func(o enum.OfferResult) bool { return o.Version == versionTLS12 }); ok {
		return versionTLS12 + " (offer " + o.Offer + ")"
	}
	return versionTLS12 + " (the handshake of the service run)"
}

// answerWords says how an offer was declined. It is only asked of offers that were.
func answerWords(o enum.OfferResult) string {
	switch {
	case closed(o):
		return "declined by closing the connection"
	case o.State == enum.OfferDeclinedByVersion:
		// The version is one of a short list of words written in the enum package. A
		// record the registry refused could hold anything, and nothing of it is repeated.
		if slices.Contains([]string{"SSL 3.0", versionTLS10, versionTLS11, versionTLS12, versionTLS13}, o.Named) {
			return "declined by naming an older version (" + o.Named + ")"
		}
		return "declined by naming an older version"
	}
	return "declined with a TLS alert"
}

// namedModern says that a server, in declining an offer, named TLS 1.2 or 1.3: it
// said it would speak a version that current clients can use. A validated record
// cannot hold TLS 1.3 here, since a server names a version below the offer's, but a
// check that is handed one reads it the same way.
func (j *portJudge) namedModern() bool {
	return slices.ContainsFunc(j.offers, func(o enum.OfferResult) bool {
		return o.State == enum.OfferDeclinedByVersion && (o.Named == versionTLS12 || o.Named == versionTLS13)
	})
}

// protocolNote is the fixed wording of one observation. Tessera writes every
// title and detail itself, so nothing a server said is in either.
type protocolNote struct{ title, detail string }

// The keys of wording that are not an offer's name.
const (
	noteUsual     = "usual-handshake"
	noteOnlyOlder = "only-older-versions"
	noteNo13      = "tls-1.3-not-seen"
)

// closeWeaker is added to a claim that rests on a decline by closing the connection.
const closeWeaker = " A server that closes the connection without an alert gives weaker evidence than one that sends an alert, because a busy server or a device in the path can do the same."

// wording is the wording of an observation by what it is about: the offer for a
// version or a family of suites, or one of the keys above. It is a function and not
// a table so that the package keeps no variable of its own.
func wording(key string) protocolNote {
	switch key {
	case settings.TLSOffer10:
		return protocolNote{
			"The server accepted a TLS 1.0 handshake",
			"TLS 1.0 was retired by RFC 8996 and current browsers no longer use it. A server that still completes handshakes with it leaves open weaknesses the newer versions fixed. This is what the server accepted when it was offered the version, which does not mean it prefers it.",
		}
	case settings.TLSOffer11:
		return protocolNote{
			"The server accepted a TLS 1.1 handshake",
			"TLS 1.1 was retired by RFC 8996 and current browsers no longer use it. A server that still completes handshakes with it leaves open weaknesses the newer versions fixed. This is what the server accepted when it was offered the version, which does not mean it prefers it.",
		}
	case settings.TLSOfferRC4:
		return protocolNote{
			"The server accepted an RC4 cipher suite",
			"The server completed a handshake using an RC4 cipher suite. RC4 has known biases that weaken it, and RFC 7465 forbids using it in TLS. Traffic protected with it is not safe from an attacker who can watch many connections.",
		}
	case settings.TLSOffer3DES:
		return protocolNote{
			"The server accepted a Triple DES cipher suite",
			"The server completed a handshake using a Triple DES cipher suite. Triple DES works on 64-bit blocks, which makes a long connection that carries a lot of data open to the Sweet32 attack, and standards bodies have retired it.",
		}
	case settings.TLSOfferRSAKex:
		return protocolNote{
			"The server accepted a key exchange without forward secrecy",
			"The server completed a handshake using a cipher suite whose key exchange is plain RSA. Traffic recorded today can be read later by anyone who gets the server's private key, because no fresh key is made for each connection. TLS 1.3 removed this key exchange.",
		}
	case noteUsual:
		return protocolNote{
			"The usual TLS handshake did not complete, but another offer was accepted",
			"A handshake with the usual offer of the service run (TLS 1.2 or 1.3 with the default cipher suites) did not complete on this port, yet the server accepted another offer. A client that offers only the usual set may not be able to connect, and the certificate check judges only a completed usual handshake, so this server's certificate has not been looked at.",
		}
	case noteOnlyOlder:
		return protocolNote{
			"No TLS 1.2 or 1.3 handshake was accepted, only older versions",
			"The server completed a handshake with an older TLS version, and it declined both TLS 1.2 and TLS 1.3 when it was offered each. Current browsers need TLS 1.2 at least, so they cannot connect to it. Only what the server declined is counted here: an offer it did not answer is not read as a no.",
		}
	case noteNo13:
		return protocolNote{
			"TLS 1.3 was not seen to be accepted",
			"The server completed a TLS 1.2 handshake and declined TLS 1.3 when it was offered. TLS 1.2 is still sound when it is configured well, so this is for information: TLS 1.3 removes old features and is the version current clients prefer.",
		}
	}
	return protocolNote{}
}
