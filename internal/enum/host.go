package enum

import (
	"net/netip"
	"time"

	"github.com/comasz/tessera/internal/discovery"
)

// Origin says why a name was asked about.
type Origin string

const (
	// OriginWarrant marks a host the warrant itself lists, by name or by address.
	OriginWarrant Origin = "warrant"
	// OriginDiscovered marks a name a passive source published and the warrant's
	// scope covers. The source's say-so is a lead: the scope decides.
	OriginDiscovered Origin = "discovered"
)

// State says what a liveness check found out about a name. It is a fact about
// one name at one time, and only the states Live and NoAnswer and NoSuchName
// say anything about the machine or the name; the others say what happened to
// the check.
type State string

const (
	// StateLive means the name resolved and a connection to one of the liveness
	// ports was accepted. Nothing was sent over it, and nothing is claimed about
	// what is behind it: a firewall or a proxy can accept a connection for a
	// machine that is not there.
	StateLive State = "live"
	// StateNoAnswer means the name resolved, but no connection was accepted on the
	// ports tried. The name exists; whether a machine runs behind it, or answers
	// somewhere else, is not known.
	StateNoAnswer State = "no-answer"
	// StateNoSuchName means the resolver said the name has no address.
	StateNoSuchName State = "no-such-name"
	// StateRefused means the transport would not do what the check asked, and
	// nothing was sent: the warrant does not cover the name, has ended, or the
	// name points at an address the warrant does not permit. It says nothing about
	// whether the name is live.
	StateRefused State = "refused"
	// StateFailed means the check could not tell, for a reason of its own: a
	// timeout, a resolver failure, the rate limit or a request the transport
	// would not build. It says nothing about whether the name is live.
	StateFailed State = "failed"
	// StateNotChecked means the name was never reached, because the run stopped.
	StateNotChecked State = "not-checked"
)

// Host is what a liveness check found out about one name. Everything in it that
// came from outside is either an address the transport parsed or text this
// package wrote itself: nothing a target said, byte for byte, is kept.
type Host struct {
	// Name is the host name, lower case, or the address as the warrant lists it.
	Name string `json:"name"`
	// Origin says why the name was asked about.
	Origin Origin `json:"origin"`
	// Sources are the passive sources that named the host, sorted. It is empty
	// for a host only the warrant lists.
	Sources []discovery.Source `json:"sources"`
	// State is what the check found out.
	State State `json:"state"`
	// Why explains every state except StateLive in plain language. It is built
	// here, cleaned and bounded, so it is safe to show.
	Why string `json:"why"`
	// Addrs is what the lookup reported, in order. It is a report and not a
	// permit: nothing contacts an address from it, because a name in scope
	// vouches for whatever public address it points at (see the note on
	// transport.Resolution). It is empty when no lookup answered.
	Addrs []netip.Addr `json:"addrs"`
	// AddrsTruncated reports that the answer held more addresses than were
	// reported. They were all judged against the warrant.
	AddrsTruncated bool `json:"addrs_truncated"`
	// Tried lists the ports a connection was asked for, in order, including the
	// one that answered. A port the transport turned away before sending anything
	// is listed too, and Why says why it stopped.
	Tried []int `json:"tried"`
	// Port and Addr say where the accepted connection was made, for StateLive
	// only. The address is the one the transport checked when it connected; it
	// can differ from Addrs when the answer changed between the two lookups.
	Port int        `json:"port"`
	Addr netip.Addr `json:"addr"`
	// CheckedAt is when the check of this name ended, in UTC. It is zero for a name
	// that was not reached.
	CheckedAt time.Time `json:"checked_at"`
}

// Result is what a liveness run found.
type Result struct {
	// Hosts is one entry per name that was selected, in the order of the plan:
	// the warrant's hosts first, then the discovered names in name order. A name
	// the run did not reach is in it with StateNotChecked.
	Hosts []Host `json:"hosts"`
	// Cut counts the names left out because the run may look at no more than
	// enum.max_hosts of them. They are not in Hosts and nothing was asked about them.
	Cut int `json:"cut"`
	// NotInScope counts the candidates the scope does not cover. They are never
	// asked about.
	NotInScope int `json:"not_in_scope"`
	// Invalid counts the names that are not a plain host name or address, which
	// no check is made for.
	Invalid int `json:"invalid"`
	// Lookups and Contacts count the calls the run made to the prober: a name
	// lookup each, and a connection attempt each. They count what was asked for,
	// not what was recorded: a call turned away before a decision (a form of name
	// or a port the transport never accepts, or the rate limit) writes no audit
	// record, and a call refused after its decision writes a second one.
	Lookups  int `json:"lookups"`
	Contacts int `json:"contacts"`
}

// Count says how many hosts are in the given state.
func (r Result) Count(s State) int {
	n := 0
	for _, h := range r.Hosts {
		if h.State == s {
			n++
		}
	}
	return n
}
