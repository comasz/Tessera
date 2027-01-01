package posture

import (
	"fmt"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/settings"
)

// PQKeyExchangeName is the name of the post-quantum key exchange check.
const PQKeyExchangeName = "pq-key-exchange"

// KeyExchangeConfig is what the post-quantum key exchange check is built from. It
// holds the same two limits as the TLS protocols check and is read from the same
// settings: the check has no threshold of its own, since what it reports is what a
// server did when it was offered one group.
type KeyExchangeConfig = ProtocolConfig

// KeyExchangeConfigFrom reads the config from the settings.
func KeyExchangeConfigFrom(p settings.PostureSettings) KeyExchangeConfig {
	return ProtocolConfigFrom(p)
}

// PQKeyExchange is the check of whether a server took the post-quantum hybrid key
// exchange X25519MLKEM768 when that was the only group it was offered. It reads the
// offers step and sends nothing.
//
// It makes one observation for each port where the offer for the group was
// answered, and none for a port where it was not: an offer that failed, was
// refused, found no server or was never put is not an answer, and a port with no
// answer is counted as unreached. An acceptance is a fact, since the client offered
// no other group and the handshake completed. A decline is only what the server did
// with this one group, and the words say so: a server that takes another hybrid
// group would decline it too.
type PQKeyExchange struct{ cfg KeyExchangeConfig }

var _ Check = (*PQKeyExchange)(nil)

// NewPQKeyExchange makes the check, or says which limit is missing.
func NewPQKeyExchange(cfg KeyExchangeConfig) (*PQKeyExchange, error) {
	if cfg.MaxEvidence < 1 || cfg.MaxFactChars < minFactChars {
		return nil, fmt.Errorf("posture: the post-quantum key exchange check needs posture.max_evidence of at least 1 and posture.max_fact_chars of at least %d", minFactChars)
	}
	return &PQKeyExchange{cfg: cfg}, nil
}

// Declare says what the check is: it reads the offers step, from active-safe asks.
// A run whose offers step was off or never ran skips it, and so does a run whose
// settings left the group offer out of tcp.tls_offers, which leaves every port
// unreached.
func (*PQKeyExchange) Declare() Declaration {
	return Declaration{Name: PQKeyExchangeName, Tier: authz.TierActiveSafe, Needs: []enum.StepName{enum.StepTLS}}
}

// Examine judges every port the offers step put offers to. A port whose offer for
// the group was answered is examined and one where it was not is unreached. A name
// and port the record lists twice are judged once, at the first entry, since two
// entries could disagree and the registry refuses a note made twice.
func (c *PQKeyExchange) Examine(run enum.Run) (Outcome, error) {
	var out Outcome
	done := map[usualKey]bool{}
	for _, h := range run.TLS.Result.Hosts {
		for _, p := range h.Ports {
			k := usualKey{h.Name, p.Port}
			if done[k] {
				continue
			}
			done[k] = true
			j := newPortJudge(c.cfg, h, p, nil)
			if !j.groupOffer() {
				out.Unreached++
				continue
			}
			out.Examined++
			out.Notes = append(out.Notes, j.notes...)
		}
	}
	return out, nil
}

// groupOffer says what became of the offer for the hybrid group on this port. It
// returns false, and makes no note, when the offer has no answer that can be read:
// it was not put, it was not answered, or it says it was accepted at a version the
// group does not exist in, which no server's answer can be.
func (j *portJudge) groupOffer() bool {
	g, ok := j.named[settings.TLSOfferX25519MLKEM768]
	if !ok || !answered(g) {
		return false
	}
	switch {
	case g.State == enum.OfferAccepted:
		if g.Version != versionTLS13 {
			return false
		}
		j.add(pqWording(pqAccepted), j.shown(g, "Version negotiated", "Cipher suite", "Offer")...)
	case closed(g):
		facts := []Fact{j.offerFact("Offer "+settings.TLSOfferX25519MLKEM768, answerWords(g))}
		more, _ := j.withTLS13(g)
		facts = append(append(facts, more...), j.from(g)...)
		j.add(pqWording(pqClosed), facts...)
	default:
		n := pqWording(pqDeclined)
		facts := []Fact{j.offerFact("Offer "+settings.TLSOfferX25519MLKEM768, answerWords(g))}
		more, sentence := j.withTLS13(g)
		n.detail += sentence
		facts = append(append(facts, more...), j.from(g)...)
		j.add(n, facts...)
	}
	return true
}

// withTLS13 says what the offer for TLS 1.3 did, as a fact and, when it sets the
// group against the version, as a sentence for the detail. It is read only when the
// same address answered both offers: a name with several addresses can be answered
// by different servers, and one server's TLS 1.3 says nothing about another's group.
// An offer that was not answered, or that says it was accepted at another version,
// is not read.
func (j *portJudge) withTLS13(g enum.OfferResult) ([]Fact, string) {
	d, ok := j.named[settings.TLSOffer13]
	if !ok || !answered(d) || !g.Addr.IsValid() || d.Addr != g.Addr {
		return nil, ""
	}
	label := "Offer " + settings.TLSOffer13
	switch {
	case d.State == enum.OfferAccepted:
		if d.Version != versionTLS13 {
			return nil, ""
		}
		return []Fact{j.offerFact(label, "accepted")}, pqSameServerTookTLS13
	case closed(d):
		return []Fact{j.offerFact(label, answerWords(d))}, ""
	}
	return []Fact{j.offerFact(label, answerWords(d))}, pqServerDeclinedTLS13
}

// The keys of pqWording.
const (
	pqAccepted = "pq-accepted"
	pqDeclined = "pq-declined"
	pqClosed   = "pq-closed"
)

// Sentences added to the detail of a decline, when the same address answered the
// offer for TLS 1.3 as well.
const (
	pqSameServerTookTLS13 = " The same server completed a TLS 1.3 handshake when it was offered TLS 1.3 with the usual groups."
	pqServerDeclinedTLS13 = " It also declined TLS 1.3 when that was offered alone, which a post-quantum key exchange needs."
)

// pqWording is the fixed wording of an observation of this check, by what it is
// about. It is a function and not a table so that the package keeps no variable of
// its own, and nothing a server said is in any of it.
func pqWording(key string) protocolNote {
	switch key {
	case pqAccepted:
		return protocolNote{
			"The server accepted the post-quantum hybrid key exchange X25519MLKEM768",
			"The client offered TLS 1.3 with X25519MLKEM768, a hybrid of X25519 and ML-KEM-768 (FIPS 203), as its only key exchange group, and the server completed the handshake. The key of that connection was therefore agreed with the hybrid, which keeps it safe from an attacker who records the traffic now and breaks the classical part with a quantum computer later, as long as ML-KEM-768 holds. This is what the server did when offered only that group, which does not mean it prefers it. Certificates and signatures are judged separately.",
		}
	case pqDeclined:
		return protocolNote{
			"The server did not accept the post-quantum hybrid key exchange X25519MLKEM768",
			"The client offered TLS 1.3 with X25519MLKEM768, the hybrid of X25519 and ML-KEM-768 that current browsers offer, as its only key exchange group, and the server did not complete a handshake. Clients that offer it are left with a classical key exchange, which could be read later from traffic recorded now if a quantum computer breaks it. Another hybrid group would be declined too, so this shows this group was not taken, not that no post-quantum exchange is available.",
		}
	case pqClosed:
		return protocolNote{
			"The server closed the connection when offered the post-quantum hybrid key exchange X25519MLKEM768",
			"The server ended the connection without a TLS alert when the client offered TLS 1.3 with X25519MLKEM768, the hybrid of X25519 and ML-KEM-768, as its only key exchange group. The hello that carries this group is longer than an ordinary one, and some servers and devices on the path cannot read one that long, while a busy server also closes connections, so this does not show whether the group was taken. It is weaker evidence than an alert.",
		}
	}
	return protocolNote{}
}
