package enum

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/discovery"
	"github.com/comasz/tessera/internal/settings"
)

// A corruption is one change to one field of a valid record, which the check must
// refuse by naming the field. field is the field's place in the shape of a record
// (see TestEveryFieldOfARecordHasACorruptionThatIsRefused), and want is what the
// error must say, which is where the change was made.
type corruption struct {
	field  string
	why    string
	from   string // which run to start from: "rich" (the default), "liveness", "services" or "tls" for one cut short, or "offers" for the one that shows every state of an offer
	change func(r *Run)
	want   string
}

// stepOf gives the four steps of a run to a test that treats them alike.
var stepOf = []struct {
	name string
	step StepName
	info func(r *Run) *StepInfo
}{
	{"liveness", StepLiveness, func(r *Run) *StepInfo { return &r.Liveness.StepInfo }},
	{"services", StepServices, func(r *Run) *StepInfo { return &r.Services.StepInfo }},
	{"web", StepWeb, func(r *Run) *StepInfo { return &r.Web.StepInfo }},
	{"tls", StepTLS, func(r *Run) *StepInfo { return &r.TLS.StepInfo }},
}

func tooLong(n int) string { return strings.Repeat("x", n) }

// corruptions lists the changes. The valid run they start from is richRun (or
// one cut short), in which the indexes mean: liveness hosts 0 to 6 as listed
// there; service and web hosts 0 to 3 are a, mail, old and self, with their one
// service port 443 and their two web ports 443 (https) and 80 (http).
func corruptions() []corruption {
	var cs []corruption
	add := func(field, why string, change func(r *Run), want string) {
		cs = append(cs, corruption{field: field, why: why, change: change, want: want})
	}
	addFrom := func(from, field, why string, change func(r *Run), want string) {
		cs = append(cs, corruption{field: field, why: why, from: from, change: change, want: want})
	}

	// The run.
	add("id", "empty", func(r *Run) { r.ID = "" }, "id")
	add("id", "a line break", func(r *Run) { r.ID = "a\nb" }, "id")
	add("id", "too long", func(r *Run) { r.ID = tooLong(maxIDChars + 1) }, "id")
	add("warrant_id", "empty", func(r *Run) { r.WarrantID = "" }, "warrant_id")
	add("warrant_id", "a control character", func(r *Run) { r.WarrantID = "w\x00" }, "warrant_id")
	add("warrant_id", "spaces at the ends", func(r *Run) { r.WarrantID = " w-1 " }, "warrant_id")
	add("tier", "unset", func(r *Run) { r.Tier = 0 }, "tier")
	add("tier", "passive: a run asks at active-safe or above", func(r *Run) { r.Tier = authz.TierPassive }, "tier")
	add("tier", "not a tier", func(r *Run) { r.Tier = 17 }, "tier")
	add("started_at", "unset", func(r *Run) { r.StartedAt = time.Time{} }, "started_at")
	add("started_at", "not in UTC", func(r *Run) { r.StartedAt = r.StartedAt.In(time.FixedZone("x", 3600)) }, "started_at")
	add("ended_at", "unset", func(r *Run) { r.EndedAt = time.Time{} }, "ended_at")
	add("ended_at", "year 10000", func(r *Run) { r.EndedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }, "ended_at")
	add("state", "unknown", func(r *Run) { r.State = "done" }, "state")
	add("state", "says the run ended early when no step did", func(r *Run) { r.State, r.Why = RunStopped, "x" }, "no step was stopped")
	addFrom("services", "state", "says complete when a step was stopped", func(r *Run) { r.State, r.Why = RunComplete, "" }, "a step was stopped")
	add("why", "a reason for a complete run", func(r *Run) { r.Why = "because" }, "why")
	addFrom("services", "why", "not plain", func(r *Run) { r.Why = "two\nlines" }, "why")
	addFrom("services", "why", "too long", func(r *Run) { r.Why = tooLong(maxWhy + 2) }, "why")
	add("records", "negative", func(r *Run) { r.Records = -1 }, "records")
	add("unattributed", "more than the records", func(r *Run) { r.Unattributed = r.Records + 1 }, "unattributed")
	add("unattributed", "negative", func(r *Run) { r.Unattributed = -1 }, "unattributed")

	// What every step says about itself, and the accounting against the log.
	for i, st := range stepOf {
		name, info := st.name, st.info
		add(name+".name", "the name of another step", func(r *Run) { info(r).Name = stepOf[(i+1)%len(stepOf)].step }, name+".name")
		add(name+".state", "unknown", func(r *Run) { info(r).State = "paused" }, name+".state")
		add(name+".why", "a reason for a step that is done", func(r *Run) { info(r).Why = "because" }, name+".why")
		add(name+".started_at", "unset for a step that ran", func(r *Run) { info(r).StartedAt = time.Time{} }, name+".started_at")
		add(name+".ended_at", "unset for a step that ran", func(r *Run) { info(r).EndedAt = time.Time{} }, name+".ended_at")
		add(name+".ended_at", "not in UTC", func(r *Run) { info(r).EndedAt = info(r).EndedAt.In(time.FixedZone("x", -3600)) }, name+".ended_at")
		add(name+".audit.lines.action", "the action of another kind of ask", func(r *Run) { info(r).Audit.Lines[0].Action = "tcp-scan" }, name+".audit.lines[0].action")
		add(name+".audit.lines", "a line too few", func(r *Run) { a := &info(r).Audit; a.Lines = a.Lines[:len(a.Lines)-1] }, name+".audit.lines")
		add(name+".audit.lines.asked", "negative", func(r *Run) { info(r).Audit.Lines[0].Asked = -1 }, name+".audit.lines[0].asked")
		add(name+".audit.lines.recorded", "negative", func(r *Run) { info(r).Audit.Lines[0].Recorded = -1 }, name+".audit.lines[0].recorded")
		add(name+".audit.lines.turned_away", "more than were asked", func(r *Run) { l := &info(r).Audit.Lines[0]; l.TurnedAway = l.Asked + 1 }, name+".audit.lines[0].turned_away")
		add(name+".audit.lines.recorded", "more than were asked, and no problem says so", func(r *Run) { info(r).Audit.Lines[0].Recorded += 5 }, "names no problem")
		add(name+".audit.lines.asked", "not what the step counted, and no problem says so", func(r *Run) {
			l := &info(r).Audit.Lines[0]
			l.Asked, l.Recorded = l.Asked+1, l.Recorded+1
		}, "names no problem")
		add(name+".audit.rechecks", "negative", func(r *Run) { info(r).Audit.Rechecks = -1 }, name+".audit.rechecks")
		add(name+".audit.problems", "more than a step can list", func(r *Run) {
			info(r).Audit.Problems = make([]string, maxProblems+1)
		}, name+".audit.problems")
		add(name+".audit.problems", "text that is not plain", func(r *Run) { info(r).Audit.Problems = []string{"a\nb"} }, name+".audit.problems[0]")
		add(name+".audit.problems", "text that is too long", func(r *Run) { info(r).Audit.Problems = []string{tooLong(maxProblemChars + 2)} }, name+".audit.problems[0]")
	}
	// A step that did not run.
	for _, st := range stepOf[1:] {
		name, info := st.name, st.info
		addFrom("liveness", name+".started_at", "set for a step that did not run", func(r *Run) { info(r).StartedAt = r.StartedAt }, name+".started_at")
		addFrom("liveness", name+".audit.rechecks", "accounting for a step that did not run", func(r *Run) { info(r).Audit.Rechecks = 1 }, name+".audit")
		addFrom("liveness", name+".audit.lines", "lines for a step that did not run", func(r *Run) { info(r).Audit.Lines = []AuditLine{{Action: "x"}} }, name+".audit")
	}
	addFrom("liveness", "services.result", "findings of a step that did not run", func(r *Run) { r.Services.Result.Cut = 1 }, "services.result")
	addFrom("liveness", "web.result", "findings of a step that did not run", func(r *Run) { r.Web.Result.Requests = 1 }, "web.result")
	addFrom("liveness", "services.result.hosts", "hosts of a step that did not run", func(r *Run) { r.Services.Result.Hosts = []HostServices{{Name: "a.example.com"}} }, "services.result")
	addFrom("liveness", "tls.result", "findings of a step that did not run", func(r *Run) { r.TLS.Result.Offers = 1 }, "tls.result")
	addFrom("liveness", "tls.result.hosts", "hosts of a step that did not run", func(r *Run) { r.TLS.Result.Hosts = []HostOffers{{Name: "a.example.com"}} }, "tls.result")
	// Every count of a step that did not run is nought, so none of them can be used to
	// carry a number through a record that says the step asked nothing.
	addFrom("liveness", "tls.result.cut", "names left out by a step that did not run", func(r *Run) { r.TLS.Result.Cut = 1 }, "tls.result")
	addFrom("liveness", "tls.result.no_ports", "names with no open silent port found by a step that did not run", func(r *Run) { r.TLS.Result.NoPorts = 1 }, "tls.result")
	addFrom("liveness", "tls.result.invalid", "names that were not plain found by a step that did not run", func(r *Run) { r.TLS.Result.Invalid = 1 }, "tls.result")
	addFrom("liveness", "tls.result.bad_ports", "ports that were not plain found by a step that did not run", func(r *Run) { r.TLS.Result.BadPorts = 1 }, "tls.result")
	add("liveness.result", "findings of a step that is off", func(r *Run) {
		r.Liveness.State, r.Liveness.Why, r.Liveness.StartedAt, r.Liveness.EndedAt, r.Liveness.Audit = StepOff, "off", time.Time{}, time.Time{}, AuditCheck{}
		r.Services.State, r.Services.Why, r.Services.StartedAt, r.Services.EndedAt, r.Services.Audit = StepOff, "off", time.Time{}, time.Time{}, AuditCheck{}
		r.Web.State, r.Web.Why, r.Web.StartedAt, r.Web.EndedAt, r.Web.Audit = StepOff, "off", time.Time{}, time.Time{}, AuditCheck{}
		r.TLS.State, r.TLS.Why, r.TLS.StartedAt, r.TLS.EndedAt, r.TLS.Audit = StepOff, "off", time.Time{}, time.Time{}, AuditCheck{}
	}, "result")

	// The states of the steps tell one story.
	add("state", "a step not run though none was stopped", func(r *Run) {
		r.Web.State, r.Web.Why, r.Web.StartedAt, r.Web.EndedAt, r.Web.Audit, r.Web.Result = StepNotRun, "x", time.Time{}, time.Time{}, AuditCheck{}, WebResult{}
	}, "did not run though none before it was stopped")
	addFrom("liveness", "state", "a step done after one was stopped", func(r *Run) {
		r.Services.State, r.Services.Why, r.Services.StartedAt, r.Services.EndedAt = StepDone, "", r.StartedAt, r.EndedAt
		r.Services.Audit = AuditCheck{Lines: []AuditLine{{Action: "tcp-banner"}, {Action: "tls-handshake"}}}
	}, "ran to the end after one was stopped")
	addFrom("services", "state", "two steps stopped", func(r *Run) {
		r.Web.State, r.Web.StartedAt, r.Web.EndedAt = StepStopped, r.StartedAt, r.EndedAt
		r.Web.Audit = AuditCheck{Lines: []AuditLine{{Action: "http-get"}}}
	}, "two steps")
	add("liveness.state", "off while a step that depends on it is on", func(r *Run) {
		r.Liveness.State, r.Liveness.Why, r.Liveness.StartedAt, r.Liveness.EndedAt, r.Liveness.Audit, r.Liveness.Result = StepOff, "off", time.Time{}, time.Time{}, AuditCheck{}, Result{}
	}, "off while a step that depends on it is not")

	// The liveness result.
	for _, f := range []struct {
		name string
		set  func(r *Run, n int)
	}{
		{"cut", func(r *Run, n int) { r.Liveness.Result.Cut = n }},
		{"not_in_scope", func(r *Run, n int) { r.Liveness.Result.NotInScope = n }},
		{"invalid", func(r *Run, n int) { r.Liveness.Result.Invalid = n }},
	} {
		add("liveness.result."+f.name, "negative", func(r *Run) { f.set(r, -1) }, "liveness.result."+f.name)
	}
	add("liveness.result.lookups", "more than there are names", func(r *Run) { r.Liveness.Result.Lookups = 8 }, "liveness.result.lookups")
	add("liveness.result.contacts", "more than the most ports allow", func(r *Run) { r.Liveness.Result.Contacts = 7*4 + 1 }, "liveness.result.contacts")
	add("liveness.result.hosts", "more than the most names a run looks at", func(r *Run) {
		h := r.Liveness.Result.Hosts[0]
		r.Liveness.Result.Hosts = make([]Host, settings.EnumCeilings().Hosts+1)
		for i := range r.Liveness.Result.Hosts {
			r.Liveness.Result.Hosts[i] = h
		}
	}, "liveness.result.hosts")
	add("liveness.result.hosts.name", "a name twice", func(r *Run) { r.Liveness.Result.Hosts[2].Name = r.Liveness.Result.Hosts[1].Name }, "is a name that is in the result already")
	for _, bad := range []string{"", "A.example.com", "a.example.com.", "a b.example.com", "a..example.com", "exämple.com", "[2001:db8::1]", "fe80::1%eth0", "::ffff:192.0.2.1", tooLong(254)} {
		add("liveness.result.hosts.name", fmt.Sprintf("not a plain name in its one spelling (%q)", bad), func(r *Run) { r.Liveness.Result.Hosts[1].Name = bad }, "liveness.result.hosts[1].name")
	}
	add("liveness.result.hosts.origin", "unknown", func(r *Run) { r.Liveness.Result.Hosts[1].Origin = "guessed" }, "liveness.result.hosts[1].origin")
	add("liveness.result.hosts.sources", "a source nobody knows", func(r *Run) { r.Liveness.Result.Hosts[1].Sources = []discovery.Source{"rumour"} }, "liveness.result.hosts[1].sources[0]")
	add("liveness.result.hosts.sources", "not sorted", func(r *Run) {
		r.Liveness.Result.Hosts[1].Sources = []discovery.Source{discovery.SourcePassiveDNS, discovery.SourceCT}
	}, "liveness.result.hosts[1].sources[1]")
	add("liveness.result.hosts.sources", "listed twice", func(r *Run) {
		r.Liveness.Result.Hosts[1].Sources = []discovery.Source{discovery.SourceCT, discovery.SourceCT}
	}, "liveness.result.hosts[1].sources[1]")
	add("liveness.result.hosts.sources", "more than there are sources", func(r *Run) {
		r.Liveness.Result.Hosts[1].Sources = make([]discovery.Source, maxSources+1)
	}, "liveness.result.hosts[1].sources")
	add("liveness.result.hosts.state", "unknown", func(r *Run) { r.Liveness.Result.Hosts[1].State = "up" }, "liveness.result.hosts[1].state")
	add("liveness.result.hosts.why", "a reason for a live name", func(r *Run) { r.Liveness.Result.Hosts[1].Why = "because" }, "liveness.result.hosts[1].why")
	add("liveness.result.hosts.why", "not plain", func(r *Run) { r.Liveness.Result.Hosts[0].Why = "a\tb" }, "liveness.result.hosts[0].why")
	add("liveness.result.hosts.addrs", "more than a lookup reports", func(r *Run) {
		r.Liveness.Result.Hosts[1].Addrs = make([]netip.Addr, settings.EnumCeilings().ResolvedAddresses+1)
	}, "liveness.result.hosts[1].addrs")
	for _, bad := range []netip.Addr{{}, netip.MustParseAddr("fe80::1%eth0"), netip.MustParseAddr("::ffff:192.0.2.1")} {
		add("liveness.result.hosts.addrs", fmt.Sprintf("an address that is not in its shortest form without a zone (%v)", bad), func(r *Run) {
			r.Liveness.Result.Hosts[1].Addrs = []netip.Addr{bad}
		}, "liveness.result.hosts[1].addrs[0]")
	}
	add("liveness.result.hosts.tried", "a port twice", func(r *Run) { r.Liveness.Result.Hosts[0].Tried = []int{443, 443} }, "liveness.result.hosts[0].tried[1]")
	add("liveness.result.hosts.tried", "not a port", func(r *Run) { r.Liveness.Result.Hosts[0].Tried = []int{0} }, "liveness.result.hosts[0].tried[0]")
	add("liveness.result.hosts.tried", "more than a run tries on one name", func(r *Run) {
		r.Liveness.Result.Hosts[0].Tried = []int{1, 2, 3, 4, 5}
	}, "liveness.result.hosts[0].tried")
	add("liveness.result.hosts.tried", "connections for a name with no address", func(r *Run) { r.Liveness.Result.Hosts[0].Addrs = nil }, "liveness.result.hosts[0].tried")
	add("liveness.result.hosts.tried", "none for a name that did not answer", func(r *Run) { r.Liveness.Result.Hosts[0].Tried = nil }, "liveness.result.hosts[0].tried")
	add("liveness.result.hosts.port", "not the last port tried", func(r *Run) { r.Liveness.Result.Hosts[1].Port = 80 }, "liveness.result.hosts[1].port")
	add("liveness.result.hosts.port", "set for a name that was not live", func(r *Run) { r.Liveness.Result.Hosts[0].Port = 443 }, "liveness.result.hosts[0].port")
	add("liveness.result.hosts.addr", "unset for a live name", func(r *Run) { r.Liveness.Result.Hosts[1].Addr = netip.Addr{} }, "liveness.result.hosts[1].addr")
	add("liveness.result.hosts.addr", "set for a name that was not live", func(r *Run) { r.Liveness.Result.Hosts[0].Addr = docAddr }, "liveness.result.hosts[0].port")
	add("liveness.result.hosts.checked_at", "unset for a name that was checked", func(r *Run) { r.Liveness.Result.Hosts[1].CheckedAt = time.Time{} }, "liveness.result.hosts[1].checked_at")
	add("liveness.result.hosts.checked_at", "not in UTC", func(r *Run) {
		r.Liveness.Result.Hosts[1].CheckedAt = r.Liveness.Result.Hosts[1].CheckedAt.In(time.FixedZone("x", 60))
	}, "liveness.result.hosts[1].checked_at")
	addFrom("liveness", "liveness.result.hosts.checked_at", "set for a name that was not reached", func(r *Run) {
		for i := range r.Liveness.Result.Hosts {
			if r.Liveness.Result.Hosts[i].State == StateNotChecked {
				r.Liveness.Result.Hosts[i].CheckedAt = r.StartedAt
				return
			}
		}
		panic("no name was left unreached")
	}, "is set where the name was not reached")

	// What the service and web steps took from the liveness result.
	type after struct {
		step  string
		set   func(r *Run, field string, n int)
		names func(r *Run) []string
	}
	for _, a := range []after{
		{"services", func(r *Run, f string, n int) {
			switch f {
			case "cut":
				r.Services.Result.Cut = n
			case "invalid":
				r.Services.Result.Invalid = n
			case "not_live":
				r.Services.Result.NotLive = n
			}
		}, nil},
		{"web", func(r *Run, f string, n int) {
			switch f {
			case "cut":
				r.Web.Result.Cut = n
			case "invalid":
				r.Web.Result.Invalid = n
			case "not_live":
				r.Web.Result.NotLive = n
			}
		}, nil},
	} {
		p := a.step + ".result."
		add(p+"cut", "negative", func(r *Run) { a.set(r, "cut", -1) }, p+"cut")
		add(p+"cut", "names left out that were never found live", func(r *Run) { a.set(r, "cut", 1) }, p+"hosts")
		add(p+"invalid", "names that were not plain, though the liveness result holds only plain ones", func(r *Run) { a.set(r, "invalid", 1) }, p+"invalid")
		add(p+"not_live", "not the number of names that were not live", func(r *Run) { a.set(r, "not_live", 4) }, p+"not_live")
		add(p+"not_live", "negative", func(r *Run) { a.set(r, "not_live", -1) }, p+"not_live")
	}
	add("services.result.hosts.name", "not the live name in its place", func(r *Run) {
		h := r.Services.Result.Hosts
		h[0], h[1] = h[1], h[0]
	}, "services.result.hosts[0].name")
	add("services.result.hosts.name", "a name the liveness result did not find live", func(r *Run) { r.Services.Result.Hosts[1].Name = "gone.example.com" }, "services.result.hosts[1].name")
	add("services.result.hosts.origin", "different from the liveness result's", func(r *Run) { r.Services.Result.Hosts[0].Origin = OriginWarrant }, "services.result.hosts[0].origin")
	add("services.result.hosts.sources", "different from the liveness result's", func(r *Run) { r.Services.Result.Hosts[0].Sources = nil }, "services.result.hosts[0].origin")
	add("web.result.hosts.name", "not the live name in its place", func(r *Run) {
		h := r.Web.Result.Hosts
		h[2], h[3] = h[3], h[2]
	}, "web.result.hosts[2].name")
	add("web.result.hosts.origin", "different from the liveness result's", func(r *Run) { r.Web.Result.Hosts[3].Origin = OriginWarrant }, "web.result.hosts[3].origin")
	add("web.result.hosts.sources", "different from the liveness result's", func(r *Run) { r.Web.Result.Hosts[0].Sources = []discovery.Source{discovery.SourceCT} }, "web.result.hosts[0].origin")
	add("services.result.hosts", "a name missing: the others and the cut do not make the names found live", func(r *Run) {
		r.Services.Result.Hosts = r.Services.Result.Hosts[:3]
	}, "services.result.hosts")

	// The service step.
	add("services.result.contacts", "more than hosts times ports", func(r *Run) { r.Services.Result.Contacts = 5 }, "services.result.contacts")
	add("services.result.contacts", "negative", func(r *Run) { r.Services.Result.Contacts = -1 }, "services.result.contacts")
	add("services.result.handshakes", "more than the connections", func(r *Run) {
		r.Services.Result.Contacts, r.Services.Result.Handshakes = 1, 2
	}, "services.result.handshakes")
	add("services.result.hosts.ports", "another list from the first name's", func(r *Run) {
		r.Services.Result.Hosts[2].Ports = append(r.Services.Result.Hosts[2].Ports, PortResult{Port: 80, State: PortNotChecked})
	}, "services.result.hosts[2].ports")
	add("services.result.hosts.ports", "more ports than a run reads on one name", func(r *Run) {
		for i := range r.Services.Result.Hosts {
			h := &r.Services.Result.Hosts[i]
			h.Ports = h.Ports[:1]
			for p := 2; p <= 17; p++ {
				h.Ports = append(h.Ports, PortResult{Port: p, State: PortNotChecked})
			}
		}
	}, "services.result.hosts[0].ports")
	add("services.result.hosts.ports", "none", func(r *Run) {
		for i := range r.Services.Result.Hosts {
			r.Services.Result.Hosts[i].Ports = nil
		}
	}, "services.result.hosts[0].ports")
	add("services.result.hosts.ports.port", "not a port", func(r *Run) {
		for i := range r.Services.Result.Hosts {
			r.Services.Result.Hosts[i].Ports[0].Port = 70000
		}
	}, "services.result.hosts[0].ports[0].port")
	add("services.result.hosts.ports.port", "not the first name's port", func(r *Run) { r.Services.Result.Hosts[3].Ports[0].Port = 8443 }, "services.result.hosts[3].ports[0].port")
	add("services.result.hosts.checked_at", "unset for a name whose ports were reached", func(r *Run) { r.Services.Result.Hosts[0].CheckedAt = time.Time{} }, "services.result.hosts[0].checked_at")
	add("services.result.hosts.checked_at", "set for a name no port of which was reached", func(r *Run) {
		h := &r.Services.Result.Hosts[2]
		h.Ports[0].State, h.Ports[0].Why = PortNotChecked, "x"
	}, "services.result.hosts[2].checked_at")
	add("services.result.hosts.ports.state", "unknown", func(r *Run) { r.Services.Result.Hosts[2].Ports[0].State = "closed" }, "services.result.hosts[2].ports[0].state")
	add("services.result.hosts.ports.why", "not plain", func(r *Run) { r.Services.Result.Hosts[2].Ports[0].Why = "a\nb" }, "services.result.hosts[2].ports[0].why")
	add("services.result.hosts.ports.service", "set for a port that is not open", func(r *Run) {
		r.Services.Result.Hosts[2].Ports[0].Service = &Service{Addr: docAddr}
	}, "services.result.hosts[2].ports[0].service")
	add("services.result.hosts.ports.service", "missing for a port that is open", func(r *Run) { r.Services.Result.Hosts[1].Ports[0].Service = nil }, "services.result.hosts[1].ports[0].service")
	const svc = "services.result.hosts[1].ports[0].service"
	add("services.result.hosts.ports.service.addr", "not an address", func(r *Run) { r.Services.Result.Hosts[1].Ports[0].Service.Addr = netip.Addr{} }, svc+".addr")
	for _, bad := range []string{"two  spaces", " leading", "trailing ", "line\nbreak", "café", "tab\there", tooLong(201 + 1024)} {
		add("services.result.hosts.ports.service.banner", fmt.Sprintf("text that is not what the banner cleaner makes (%q)", bad), func(r *Run) {
			s := r.Services.Result.Hosts[1].Ports[0].Service
			s.Banner, s.BannerBytes = bad, 1<<20
		}, svc+".banner")
	}
	add("services.result.hosts.ports.service.banner", "longer than the bytes it was made from", func(r *Run) {
		r.Services.Result.Hosts[1].Ports[0].Service.BannerBytes = 3
	}, svc+".banner")
	add("services.result.hosts.ports.service.banner_bytes", "negative", func(r *Run) { r.Services.Result.Hosts[1].Ports[0].Service.BannerBytes = -1 }, svc+".banner_bytes")
	add("services.result.hosts.ports.service.banner_bytes", "more than a banner read can be", func(r *Run) {
		r.Services.Result.Hosts[1].Ports[0].Service.BannerBytes = settings.EnumCeilings().BannerBytes + 1
	}, svc+".banner_bytes")
	const tlsP = "services.result.hosts[0].ports[0].service.tls"
	add("services.result.hosts.ports.service.tls", "a handshake after a server that spoke first", func(r *Run) {
		s := r.Services.Result.Hosts[1].Ports[0].Service
		s.TLS = r.Services.Result.Hosts[0].Ports[0].Service.TLS
	}, svc+".tls")
	add("services.result.hosts.ports.service.tls.addr", "not an address", func(r *Run) { r.Services.Result.Hosts[0].Ports[0].Service.TLS.Addr = netip.Addr{} }, tlsP+".addr")
	add("services.result.hosts.ports.service.tls.version", "not ASCII", func(r *Run) { r.Services.Result.Hosts[0].Ports[0].Service.TLS.Version = "TLS é" }, tlsP+".version")
	add("services.result.hosts.ports.service.tls.cipher_suite", "too long", func(r *Run) {
		r.Services.Result.Hosts[0].Ports[0].Service.TLS.CipherSuite = tooLong(maxVersionText + 1)
	}, tlsP+".cipher_suite")
	add("services.result.hosts.ports.service.tls.server_name", "not plain", func(r *Run) { r.Services.Result.Hosts[0].Ports[0].Service.TLS.ServerName = "a\nb" }, tlsP+".server_name")
	add("services.result.hosts.ports.service.tls.problem", "not plain", func(r *Run) { r.Services.Result.Hosts[3].Ports[0].Service.TLS.Problem = "a\nb" }, "services.result.hosts[3].ports[0].service.tls.problem")
	add("services.result.hosts.ports.service.tls.trusted", "a problem given for a chain that is trusted", func(r *Run) {
		r.Services.Result.Hosts[0].Ports[0].Service.TLS.Problem = "it is fine"
	}, tlsP+".problem")
	add("services.result.hosts.ports.service.tls.chain_length", "negative", func(r *Run) { r.Services.Result.Hosts[0].Ports[0].Service.TLS.ChainLength = -1 }, tlsP+".chain_length")
	add("services.result.hosts.ports.service.tls.chain_length", "none, though a certificate is given", func(r *Run) { r.Services.Result.Hosts[0].Ports[0].Service.TLS.ChainLength = 0 }, tlsP+".certificate")
	add("services.result.hosts.ports.service.tls.chain_length", "more than a handshake can carry", func(r *Run) { r.Services.Result.Hosts[0].Ports[0].Service.TLS.ChainLength = maxChain + 1 }, tlsP+".chain_length")
	const certP = tlsP + ".certificate"
	cert := func(r *Run) *CertInfo { return r.Services.Result.Hosts[0].Ports[0].Service.TLS.Certificate }
	add("services.result.hosts.ports.service.tls.certificate.subject", "not plain", func(r *Run) { cert(r).Subject = "a\x00b" }, certP+".subject")
	add("services.result.hosts.ports.service.tls.certificate.issuer", "too long", func(r *Run) { cert(r).Issuer = tooLong(maxNameText + 2) }, certP+".issuer")
	add("services.result.hosts.ports.service.tls.certificate.not_before", "not in UTC", func(r *Run) { cert(r).NotBefore = cert(r).NotBefore.In(time.FixedZone("x", 1)) }, certP+".not_before")
	add("services.result.hosts.ports.service.tls.certificate.not_after", "past year 9999", func(r *Run) { cert(r).NotAfter = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }, certP+".not_after")
	add("services.result.hosts.ports.service.tls.certificate.names", "more than a run keeps", func(r *Run) {
		cert(r).Names = make([]string, settings.EnumCeilings().CertNames+1)
		cert(r).NamesTotal = 1000
	}, certP+".names")
	add("services.result.hosts.ports.service.tls.certificate.names", "a name that is not plain", func(r *Run) { cert(r).Names[1] = "a\nb" }, certP+".names[1]")
	add("services.result.hosts.ports.service.tls.certificate.names_total", "less than the names kept", func(r *Run) { cert(r).NamesTotal = 1 }, certP+".names_total")
	add("services.result.hosts.ports.service.tls.certificate.names_total", "negative", func(r *Run) { cert(r).NamesTotal = -1 }, certP+".names_total")

	// The web step.
	add("web.result.requests", "more than names times ports", func(r *Run) { r.Web.Result.Requests = 9 }, "web.result.requests")
	add("web.result.requests", "negative", func(r *Run) { r.Web.Result.Requests = -1 }, "web.result.requests")
	add("web.result.hosts.endpoints", "another list from the first name's", func(r *Run) {
		h := &r.Web.Result.Hosts[1]
		h.Endpoints = h.Endpoints[:1]
	}, "web.result.hosts[1].endpoints")
	add("web.result.hosts.endpoints", "more ports than a run asks about on one name", func(r *Run) {
		for i := range r.Web.Result.Hosts {
			h := &r.Web.Result.Hosts[i]
			h.Endpoints = h.Endpoints[:1]
			for p := 2; p <= 9; p++ {
				h.Endpoints = append(h.Endpoints, EndpointResult{Port: p, State: WebNotChecked})
			}
		}
	}, "web.result.hosts[0].endpoints")
	add("web.result.hosts.endpoints", "none", func(r *Run) {
		for i := range r.Web.Result.Hosts {
			r.Web.Result.Hosts[i].Endpoints = nil
		}
	}, "web.result.hosts[0].endpoints")
	add("web.result.hosts.endpoints.port", "not a port", func(r *Run) {
		for i := range r.Web.Result.Hosts {
			r.Web.Result.Hosts[i].Endpoints[1].Port = 0
		}
	}, "web.result.hosts[0].endpoints[1].port")
	add("web.result.hosts.endpoints.port", "a port twice", func(r *Run) {
		for i := range r.Web.Result.Hosts {
			r.Web.Result.Hosts[i].Endpoints[1].Port = 443
		}
	}, "web.result.hosts[0].endpoints[1].port")
	add("web.result.hosts.endpoints.secure", "not the first name's scheme", func(r *Run) { r.Web.Result.Hosts[2].Endpoints[1].Secure = true }, "web.result.hosts[2].endpoints[1].port")
	add("web.result.hosts.checked_at", "set for a name no port of which was reached", func(r *Run) {
		h := &r.Web.Result.Hosts[1]
		for i := range h.Endpoints {
			h.Endpoints[i].State, h.Endpoints[i].Why = WebNotChecked, "x"
		}
	}, "web.result.hosts[1].checked_at")
	add("web.result.hosts.checked_at", "unset for a name whose ports were reached", func(r *Run) { r.Web.Result.Hosts[0].CheckedAt = time.Time{} }, "web.result.hosts[0].checked_at")
	add("web.result.hosts.endpoints.state", "unknown", func(r *Run) { r.Web.Result.Hosts[1].Endpoints[0].State = "up" }, "web.result.hosts[1].endpoints[0].state")
	add("web.result.hosts.endpoints.why", "not plain", func(r *Run) { r.Web.Result.Hosts[1].Endpoints[0].Why = "a\u202eb" }, "web.result.hosts[1].endpoints[0].why")
	add("web.result.hosts.endpoints.page", "set for a port that did not answer", func(r *Run) {
		r.Web.Result.Hosts[1].Endpoints[0].Page = &WebPage{Status: 200}
	}, "web.result.hosts[1].endpoints[0].page")
	add("web.result.hosts.endpoints.page", "missing for a port that answered", func(r *Run) { r.Web.Result.Hosts[0].Endpoints[0].Page = nil }, "web.result.hosts[0].endpoints[0].page")
	const pg = "web.result.hosts[0].endpoints[0].page"
	page := func(r *Run) *WebPage { return r.Web.Result.Hosts[0].Endpoints[0].Page }
	add("web.result.hosts.endpoints.page.status", "below 100", func(r *Run) { page(r).Status = 99 }, pg+".status")
	add("web.result.hosts.endpoints.page.status", "above 999", func(r *Run) { page(r).Status = 1000 }, pg+".status")
	add("web.result.hosts.endpoints.page.proto", "not ASCII", func(r *Run) { page(r).Proto = "HTTP/é" }, pg+".proto")
	add("web.result.hosts.endpoints.page.proto", "too long", func(r *Run) { page(r).Proto = tooLong(maxProtoText + 1) }, pg+".proto")
	add("web.result.hosts.endpoints.page.headers.name", "not one of the kept headers", func(r *Run) { page(r).Headers[0].Name = "Set-Cookie" }, pg+".headers[0].name")
	add("web.result.hosts.endpoints.page.headers.name", "out of order", func(r *Run) { h := page(r).Headers; h[0], h[1] = h[1], h[0] }, pg+".headers[1].name")
	add("web.result.hosts.endpoints.page.headers.name", "listed twice", func(r *Run) { h := page(r).Headers; h[1].Name = h[0].Name }, pg+".headers[1].name")
	add("web.result.hosts.endpoints.page.headers.value", "not what the cleaner makes", func(r *Run) { page(r).Headers[0].Value = "a\nb" }, pg+".headers[0].value")
	add("web.result.hosts.endpoints.page.headers.value", "longer than a value can be", func(r *Run) { page(r).Headers[0].Value = tooLong(settings.EnumCeilings().HeaderChars + 1) }, pg+".headers[0].value")
	add("web.result.hosts.endpoints.page.headers.count", "none, for a header that was sent", func(r *Run) { page(r).Headers[0].Count = 0 }, pg+".headers[0].count")
	add("web.result.hosts.endpoints.page.headers.count", "negative", func(r *Run) { page(r).Headers[0].Count = -3 }, pg+".headers[0].count")
	add("web.result.hosts.endpoints.page.headers", "more than the list holds", func(r *Run) {
		page(r).Headers = make([]HeaderFact, len(webHeaders)+1)
	}, pg+".headers")
	const rd = "web.result.hosts[0].endpoints[1].page.redirect"
	redirect := func(r *Run) *RedirectFact { return r.Web.Result.Hosts[0].Endpoints[1].Page.Redirect }
	add("web.result.hosts.endpoints.page.redirect", "on a page that is not a redirect", func(r *Run) {
		r.Web.Result.Hosts[0].Endpoints[0].Page.Redirect = &RedirectFact{Status: 200}
	}, pg+".redirect.status")
	add("web.result.hosts.endpoints.page.redirect.status", "not the status of the page", func(r *Run) { redirect(r).Status = 302 }, rd+".status")
	add("web.result.hosts.endpoints.page.redirect.status", "not a redirect status", func(r *Run) {
		redirect(r).Status = 200
		r.Web.Result.Hosts[0].Endpoints[1].Page.Status = 200
	}, rd+".status")
	add("web.result.hosts.endpoints.page.redirect.readable", "false with an address filled in", func(r *Run) { redirect(r).Readable = false }, rd)
	add("web.result.hosts.endpoints.page.redirect.scheme", "not ASCII", func(r *Run) { redirect(r).Scheme = "hé" }, rd+".scheme")
	add("web.result.hosts.endpoints.page.redirect.host", "too long", func(r *Run) { redirect(r).Host = tooLong(maxNameText + 1) }, rd+".host")
	add("web.result.hosts.endpoints.page.redirect.port", "not a port", func(r *Run) { redirect(r).Port = 65536 }, rd+".port")
	add("web.result.hosts.endpoints.page.redirect.port", "negative", func(r *Run) { redirect(r).Port = -1 }, rd+".port")
	add("web.result.hosts.endpoints.page.redirect.path", "a query", func(r *Run) { redirect(r).Path = "/home?x=1" }, rd+".path")
	add("web.result.hosts.endpoints.page.redirect.path", "a fragment", func(r *Run) { redirect(r).Path = "/home#top" }, rd+".path")
	add("web.result.hosts.endpoints.page.redirect.path", "not ASCII", func(r *Run) { redirect(r).Path = "/hôme" }, rd+".path")
	add("web.result.hosts.endpoints.page.redirect.same_name", "true for a host that is not the name", func(r *Run) {
		redirect(r).Host = "other.example.com"
	}, rd+".same_name")
	// The edges of each bound, and each rule on its own: a table of changes that all
	// break something is not enough to show that every rule is there.
	add("started_at", "year 0", func(r *Run) { r.StartedAt = time.Date(0, 12, 31, 0, 0, 0, 0, time.UTC) }, "started_at")
	add("liveness.result.hosts.tried", "port 65536", func(r *Run) { r.Liveness.Result.Hosts[0].Tried = []int{65536} }, "liveness.result.hosts[0].tried[0]")
	add("services.result.hosts.ports.port", "port 65536", func(r *Run) {
		for i := range r.Services.Result.Hosts {
			r.Services.Result.Hosts[i].Ports[0].Port = 65536
		}
	}, "services.result.hosts[0].ports[0].port")
	add("web.result.hosts.endpoints.port", "port 65536", func(r *Run) {
		for i := range r.Web.Result.Hosts {
			r.Web.Result.Hosts[i].Endpoints[0].Port = 65536
		}
	}, "web.result.hosts[0].endpoints[0].port")
	add("liveness.result.hosts.port", "a live name with no port tried", func(r *Run) { r.Liveness.Result.Hosts[1].Tried = nil }, "is not the last port tried")
	add("tls.state", "on while the services step it reads is off", func(r *Run) {
		r.Services.State, r.Services.Why, r.Services.StartedAt, r.Services.EndedAt, r.Services.Audit, r.Services.Result = StepOff, "off", time.Time{}, time.Time{}, AuditCheck{}, ServiceResult{}
		r.Web.State, r.Web.Why, r.Web.StartedAt, r.Web.EndedAt, r.Web.Audit, r.Web.Result = StepOff, "off", time.Time{}, time.Time{}, AuditCheck{}, WebResult{}
	}, "is not off while the services step it reads is")
	add("state", "the offers step not run though none was stopped", func(r *Run) {
		r.TLS.State, r.TLS.Why, r.TLS.StartedAt, r.TLS.EndedAt, r.TLS.Audit, r.TLS.Result = StepNotRun, "x", time.Time{}, time.Time{}, AuditCheck{}, OffersResult{}
	}, "did not run though none before it was stopped")
	addFrom("services", "state", "the offers step done after a step was stopped", func(r *Run) {
		r.TLS.State, r.TLS.Why, r.TLS.StartedAt, r.TLS.EndedAt = StepDone, "", r.StartedAt, r.EndedAt
		r.TLS.Audit = AuditCheck{Lines: []AuditLine{{Action: "tls-offer"}}}
	}, "ran to the end after one was stopped")
	addFrom("services", "state", "the offers step stopped after a step was stopped", func(r *Run) {
		r.TLS.State, r.TLS.StartedAt, r.TLS.EndedAt = StepStopped, r.StartedAt, r.EndedAt
		r.TLS.Audit = AuditCheck{Lines: []AuditLine{{Action: "tls-offer"}}}
	}, "two steps")
	add("liveness.state", "off while only the web step is on", func(r *Run) {
		r.Liveness.State, r.Liveness.Why, r.Liveness.StartedAt, r.Liveness.EndedAt, r.Liveness.Audit, r.Liveness.Result = StepOff, "off", time.Time{}, time.Time{}, AuditCheck{}, Result{}
		r.Services.State, r.Services.Why, r.Services.StartedAt, r.Services.EndedAt, r.Services.Audit, r.Services.Result = StepOff, "off", time.Time{}, time.Time{}, AuditCheck{}, ServiceResult{}
	}, "off while a step that depends on it is not")
	add("liveness.state", "off while only the service step is on", func(r *Run) {
		r.Liveness.State, r.Liveness.Why, r.Liveness.StartedAt, r.Liveness.EndedAt, r.Liveness.Audit, r.Liveness.Result = StepOff, "off", time.Time{}, time.Time{}, AuditCheck{}, Result{}
		r.Web.State, r.Web.Why, r.Web.StartedAt, r.Web.EndedAt, r.Web.Audit, r.Web.Result = StepOff, "off", time.Time{}, time.Time{}, AuditCheck{}, WebResult{}
	}, "off while a step that depends on it is not")
	addFrom("liveness", "services.audit.problems", "a problem for a step that did not run", func(r *Run) { r.Services.Audit.Problems = []string{"x"} }, "services.audit")
	add("liveness.audit.lines.recorded", "fewer than were asked less those turned away, and no problem says so", func(r *Run) {
		l := &r.Liveness.Audit.Lines[0]
		l.Recorded = l.Asked - l.TurnedAway - 1
	}, "names no problem")
	add("services.result.hosts.ports", "fewer ports than the first name's", func(r *Run) { r.Services.Result.Hosts[2].Ports = nil }, "does not list the same ports as the first name")
	add("services.result.hosts.ports.port", "a port listed twice", func(r *Run) {
		for i := range r.Services.Result.Hosts {
			h := &r.Services.Result.Hosts[i]
			h.Ports = append(h.Ports, PortResult{Port: 443, State: PortNotChecked, Why: "x"})
		}
	}, "is a port listed before")
	add("services.result.hosts.ports.service.banner", "one character over the most a banner keeps", func(r *Run) {
		s := r.Services.Result.Hosts[1].Ports[0].Service
		s.Banner, s.BannerBytes = tooLong(settings.EnumCeilings().BannerChars+1), 5000
	}, svc+".banner")
	add("services.result.hosts.ports.service.banner", "one more than the bytes it was made from", func(r *Run) {
		s := r.Services.Result.Hosts[1].Ports[0].Service
		s.Banner, s.BannerBytes = "abcd", 3
	}, "is longer than the bytes it was made from")
	add("services.result.hosts.ports.service.tls.version", "one character over", func(r *Run) {
		r.Services.Result.Hosts[0].Ports[0].Service.TLS.Version = tooLong(maxVersionText + 1)
	}, tlsP+".version")
	add("services.result.hosts.ports.service.tls.certificate.names_total", "one less than the names kept", func(r *Run) {
		c := cert(r)
		c.NamesTotal = len(c.Names) - 1
	}, "is less than the names kept")
	add("web.result.hosts.endpoints.port", "not the first name's port with the same scheme", func(r *Run) { r.Web.Result.Hosts[2].Endpoints[0].Port = 8443 }, "web.result.hosts[2].endpoints[0].port")
	add("web.result.hosts.endpoints.page.headers.name", "a header that is not kept, in the place of one that is", func(r *Run) { page(r).Headers[0].Name = "X-Unlisted" }, "is not one of the headers a run keeps")
	add("web.result.hosts.endpoints.page.redirect.scheme", "a scheme on a redirect that points nowhere readable", func(r *Run) {
		r.Web.Result.Hosts[3].Endpoints[1].Page.Redirect = &RedirectFact{Status: 302, Scheme: "https"}
	}, "says where an unreadable address points")
	add("web.result.hosts.endpoints.page.redirect.same_name", "true for a redirect that points nowhere readable", func(r *Run) {
		r.Web.Result.Hosts[3].Endpoints[1].Page.Redirect = &RedirectFact{Status: 302, SameName: true}
	}, "says where an unreadable address points")

	// The TLS offers step. The run they start from is richRun, in which the hosts are
	// a and self (each with one port, 443, that completed a handshake) and the offers
	// tls-1.0, tls-1.1, tls-1.2 and suites-rc4, answered in turn:
	//
	//	a     accepted, declined by an alert, accepted, declined by closing
	//	self  declined by an alert, failed, accepted, no server
	//
	// or offersRun and stoppedRun, said where a row starts from them.
	const tlsH0, tlsH1 = "tls.result.hosts[0]", "tls.result.hosts[1]"
	of := func(r *Run, h, k int) *OfferResult { return &r.TLS.Result.Hosts[h].Ports[0].Offers[k] }
	allPorts := func(r *Run, fn func(p *PortOffers)) {
		for i := range r.TLS.Result.Hosts {
			for j := range r.TLS.Result.Hosts[i].Ports {
				fn(&r.TLS.Result.Hosts[i].Ports[j])
			}
		}
	}
	add("tls.result.cut", "negative", func(r *Run) { r.TLS.Result.Cut = -1 }, "tls.result.cut")
	add("tls.result.cut", "names left out that the services result found nothing to ask on", func(r *Run) { r.TLS.Result.Cut = 1 }, "tls.result.hosts")
	add("tls.result.no_ports", "negative", func(r *Run) { r.TLS.Result.NoPorts = -1 }, "tls.result.no_ports")
	add("tls.result.no_ports", "not the number of names with no open silent port", func(r *Run) { r.TLS.Result.NoPorts++ }, "tls.result.no_ports")
	add("tls.result.invalid", "negative", func(r *Run) { r.TLS.Result.Invalid = -1 }, "tls.result.invalid")
	add("tls.result.invalid", "names that were not plain, though the services result holds only plain ones", func(r *Run) { r.TLS.Result.Invalid = 1 }, "tls.result.invalid")
	add("tls.result.bad_ports", "negative", func(r *Run) { r.TLS.Result.BadPorts = -1 }, "tls.result.bad_ports")
	add("tls.result.bad_ports", "ports that were listed twice, though the services result holds each once", func(r *Run) { r.TLS.Result.BadPorts = 1 }, "tls.result.bad_ports")
	add("tls.result.offers", "negative", func(r *Run) { r.TLS.Result.Offers = -1 }, "tls.result.offers")
	add("tls.result.offers", "more than the offers there are", func(r *Run) { r.TLS.Result.Offers = 99 }, "tls.result.offers")
	addFrom("tls", "tls.result.offers", "more than the offers there are, in a step that was stopped", func(r *Run) {
		n := 0
		for _, h := range r.TLS.Result.Hosts {
			for _, p := range h.Ports {
				n += len(p.Offers)
			}
		}
		r.TLS.Result.Offers = n + 1
	}, "tls.result.offers")
	addFrom("offers", "tls.result.offers", "fewer than the offers that have an answer", func(r *Run) { r.TLS.Result.Offers-- }, "is less than the number of offers that have an answer")
	addFrom("offers", "tls.result.offers", "more than the offers put, in a step that ran to the end", func(r *Run) { r.TLS.Result.Offers++ }, "in a step that ran to the end")

	add("tls.result.hosts", "a name missing: the others and the cut do not make the names with an open silent port", func(r *Run) {
		r.TLS.Result.Hosts = r.TLS.Result.Hosts[:1]
	}, "tls.result.hosts")
	add("tls.result.hosts", "more than the most names a run looks at", func(r *Run) {
		h := r.TLS.Result.Hosts[0]
		r.TLS.Result.Hosts = make([]HostOffers, settings.EnumCeilings().Hosts+1)
		for i := range r.TLS.Result.Hosts {
			r.TLS.Result.Hosts[i] = h
		}
	}, "tls.result.hosts")
	add("tls.result.hosts.name", "not the name in its place", func(r *Run) {
		h := r.TLS.Result.Hosts
		h[0], h[1] = h[1], h[0]
	}, tlsH0+".name")
	add("tls.result.hosts.name", "a name the services result found no open silent port on", func(r *Run) { r.TLS.Result.Hosts[1].Name = "mail.example.com" }, tlsH1+".name")
	add("tls.result.hosts.origin", "different from the services result's", func(r *Run) { r.TLS.Result.Hosts[0].Origin = OriginWarrant }, tlsH0+".origin")
	add("tls.result.hosts.sources", "different from the services result's", func(r *Run) { r.TLS.Result.Hosts[0].Sources = nil }, tlsH0+".origin")
	add("tls.result.hosts.checked_at", "unset for a name whose offers were put", func(r *Run) { r.TLS.Result.Hosts[0].CheckedAt = time.Time{} }, tlsH0+".checked_at")
	add("tls.result.hosts.checked_at", "not in UTC", func(r *Run) {
		r.TLS.Result.Hosts[0].CheckedAt = r.TLS.Result.Hosts[0].CheckedAt.In(time.FixedZone("x", 60))
	}, tlsH0+".checked_at")
	addFrom("tls", "tls.result.hosts.checked_at", "set for a name no offer of which was put", func(r *Run) { r.TLS.Result.Hosts[1].CheckedAt = r.StartedAt }, "tls.result.hosts[1].checked_at")

	add("tls.result.hosts.ports", "none, where the services result found an open silent port", func(r *Run) { r.TLS.Result.Hosts[0].Ports = nil }, tlsH0+".ports")
	add("tls.result.hosts.ports", "one more than the services result found an open silent port for", func(r *Run) {
		h := &r.TLS.Result.Hosts[0]
		h.Ports = append(h.Ports, h.Ports[0])
	}, tlsH0+".ports")
	add("tls.result.hosts.ports.port", "not the port in its place", func(r *Run) { r.TLS.Result.Hosts[0].Ports[0].Port = 8443 }, tlsH0+".ports[0].port")
	add("tls.result.hosts.ports.tls_seen", "not what the services result says about the handshake", func(r *Run) { r.TLS.Result.Hosts[0].Ports[0].TLSSeen = false }, tlsH0+".ports[0].tls_seen")
	add("tls.result.hosts.ports.offers", "another list from the first port's", func(r *Run) {
		p := &r.TLS.Result.Hosts[1].Ports[0]
		p.Offers = p.Offers[:3]
	}, tlsH1+".ports[0].offers")
	add("tls.result.hosts.ports.offers", "none", func(r *Run) { allPorts(r, func(p *PortOffers) { p.Offers = nil }) }, tlsH0+".ports[0].offers")
	add("tls.result.hosts.ports.offers", "a later port that lists more offers than the first", func(r *Run) {
		p := &r.TLS.Result.Hosts[1].Ports[0]
		p.Offers = append(p.Offers, OfferResult{Offer: settings.TLSOffer3DES, State: OfferNotChecked, Why: "x"})
	}, tlsH1+".ports[0].offers")
	add("tls.result.hosts.ports.offers", "more than there are offers", func(r *Run) {
		allPorts(r, func(p *PortOffers) { p.Offers = make([]OfferResult, len(settings.KnownTLSOffers())+1) })
	}, tlsH0+".ports[0].offers")
	add("tls.result.hosts.ports.offers.offer", "not the first port's offer in its place", func(r *Run) { of(r, 1, 1).Offer = settings.TLSOffer12 }, tlsH1+".ports[0].offers[1].offer")
	add("tls.result.hosts.ports.offers.offer", "an offer nobody knows", func(r *Run) { allPorts(r, func(p *PortOffers) { p.Offers[1].Offer = "tls-0.9" }) }, tlsH0+".ports[0].offers[1].offer")
	add("tls.result.hosts.ports.offers.offer", "an offer listed twice", func(r *Run) {
		allPorts(r, func(p *PortOffers) { p.Offers[1].Offer = p.Offers[0].Offer })
	}, tlsH0+".ports[0].offers[1].offer")

	add("tls.result.hosts.ports.offers.state", "unknown", func(r *Run) { of(r, 0, 1).State = "maybe" }, tlsH0+".ports[0].offers[1].state")
	add("tls.result.hosts.ports.offers.why", "a reason for an offer that was accepted", func(r *Run) { of(r, 0, 0).Why = "because" }, tlsH0+".ports[0].offers[0].why")
	add("tls.result.hosts.ports.offers.why", "a reason for an offer that was declined by an alert", func(r *Run) { of(r, 0, 1).Why = "because" }, tlsH0+".ports[0].offers[1].why")
	add("tls.result.hosts.ports.offers.why", "a reason for an offer that was declined by closing", func(r *Run) { of(r, 0, 3).Why = "because" }, tlsH0+".ports[0].offers[3].why")
	add("tls.result.hosts.ports.offers.why", "none for an offer that failed", func(r *Run) { of(r, 1, 1).Why = "" }, tlsH1+".ports[0].offers[1].why")
	add("tls.result.hosts.ports.offers.why", "none for an offer that found no server", func(r *Run) { of(r, 1, 3).Why = "" }, tlsH1+".ports[0].offers[3].why")
	add("tls.result.hosts.ports.offers.why", "not plain", func(r *Run) { of(r, 1, 1).Why = "a\nb" }, tlsH1+".ports[0].offers[1].why")
	add("tls.result.hosts.ports.offers.why", "too long", func(r *Run) { of(r, 1, 1).Why = tooLong(maxWhy + 2) }, tlsH1+".ports[0].offers[1].why")
	addFrom("offers", "tls.result.hosts.ports.offers.why", "none for an offer that was refused", func(r *Run) { of(r, 0, 1).Why = "" }, tlsH0+".ports[0].offers[1].why")
	addFrom("offers", "tls.result.hosts.ports.offers.why", "none for an offer that was not checked", func(r *Run) { of(r, 0, 2).Why = "" }, tlsH0+".ports[0].offers[2].why")

	add("tls.result.hosts.ports.offers.addr", "unset for an offer that was accepted", func(r *Run) { of(r, 0, 0).Addr = netip.Addr{} }, tlsH0+".ports[0].offers[0].addr")
	add("tls.result.hosts.ports.offers.addr", "unset for an offer that was declined", func(r *Run) { of(r, 0, 1).Addr = netip.Addr{} }, tlsH0+".ports[0].offers[1].addr")
	for _, bad := range []netip.Addr{netip.MustParseAddr("fe80::1%eth0"), netip.MustParseAddr("::ffff:192.0.2.1")} {
		add("tls.result.hosts.ports.offers.addr", fmt.Sprintf("an address that is not in its shortest form without a zone (%v)", bad), func(r *Run) { of(r, 0, 0).Addr = bad }, tlsH0+".ports[0].offers[0].addr")
	}
	add("tls.result.hosts.ports.offers.addr", "given for an offer that failed", func(r *Run) { of(r, 1, 1).Addr = docAddr }, tlsH1+".ports[0].offers[1].addr")
	add("tls.result.hosts.ports.offers.addr", "given for an offer that found no server", func(r *Run) { of(r, 1, 3).Addr = docAddr }, tlsH1+".ports[0].offers[3].addr")
	addFrom("offers", "tls.result.hosts.ports.offers.addr", "given for an offer that was refused", func(r *Run) { of(r, 0, 1).Addr = docAddr }, tlsH0+".ports[0].offers[1].addr")
	addFrom("offers", "tls.result.hosts.ports.offers.addr", "given for an offer that was not checked", func(r *Run) { of(r, 0, 2).Addr = docAddr }, tlsH0+".ports[0].offers[2].addr")

	add("tls.result.hosts.ports.offers.version", "none for an accepted offer", func(r *Run) { of(r, 0, 0).Version = "" }, tlsH0+".ports[0].offers[0].version")
	add("tls.result.hosts.ports.offers.version", "not the version the offer is for", func(r *Run) { of(r, 0, 0).Version = "TLS 1.2" }, tlsH0+".ports[0].offers[0].version")
	add("tls.result.hosts.ports.offers.version", "TLS 1.3 for an offer of an older version", func(r *Run) { of(r, 0, 2).Version = "TLS 1.3" }, tlsH0+".ports[0].offers[2].version")
	add("tls.result.hosts.ports.offers.version", "not ASCII", func(r *Run) { of(r, 0, 0).Version = "TLS 1.0 \u00e9" }, tlsH0+".ports[0].offers[0].version")
	add("tls.result.hosts.ports.offers.version", "too long", func(r *Run) { of(r, 0, 0).Version = tooLong(maxVersionText + 1) }, tlsH0+".ports[0].offers[0].version")
	add("tls.result.hosts.ports.offers.version", "given for an offer that was declined", func(r *Run) { of(r, 0, 1).Version = "TLS 1.1" }, tlsH0+".ports[0].offers[1].version")
	add("tls.result.hosts.ports.offers.version", "given for an offer that failed", func(r *Run) { of(r, 1, 1).Version = "TLS 1.0" }, tlsH1+".ports[0].offers[1].version")
	add("tls.result.hosts.ports.offers.cipher_suite", "none for an accepted offer", func(r *Run) { of(r, 0, 0).CipherSuite = "" }, tlsH0+".ports[0].offers[0].cipher_suite")
	add("tls.result.hosts.ports.offers.cipher_suite", "a TLS 1.3 suite for an older version", func(r *Run) { of(r, 0, 0).CipherSuite = "TLS_AES_128_GCM_SHA256" }, tlsH0+".ports[0].offers[0].cipher_suite")
	add("tls.result.hosts.ports.offers.cipher_suite", "not the name of a TLS suite", func(r *Run) { of(r, 0, 0).CipherSuite = "RC4" }, tlsH0+".ports[0].offers[0].cipher_suite")
	add("tls.result.hosts.ports.offers.cipher_suite", "not ASCII", func(r *Run) { of(r, 0, 0).CipherSuite = "TLS_\u00e9" }, tlsH0+".ports[0].offers[0].cipher_suite")
	add("tls.result.hosts.ports.offers.cipher_suite", "too long", func(r *Run) { of(r, 0, 0).CipherSuite = "TLS_" + tooLong(maxVersionText) }, tlsH0+".ports[0].offers[0].cipher_suite")
	add("tls.result.hosts.ports.offers.cipher_suite", "given for an offer that was declined", func(r *Run) { of(r, 0, 1).CipherSuite = "TLS_RSA_WITH_AES_128_CBC_SHA" }, tlsH0+".ports[0].offers[1].cipher_suite")

	// A version a server named when it declined an offer. The run is versionsRun, in
	// which host 0 (a) has its offers accepted, declined naming TLS 1.0, TLS 1.1 and
	// SSL 3.0, and host 1 (e) has all four declined naming SSL 3.0.
	vsn := func(r *Run, h, k int) *OfferResult { return &r.TLS.Result.Hosts[h].Ports[0].Offers[k] }
	const vsnH0, vsnH1 = "tls.result.hosts[0].ports[0].offers", "tls.result.hosts[1].ports[0].offers"
	for _, c := range []struct{ why, named string }{
		{"none", ""},
		{"not a version", "TLS 1.9"},
		{"a version with a line break", "TLS 1.0\n"},
		{"in other case", "tls 1.0"},
		{"the version the offer starts at", "TLS 1.1"},
		{"a version above the offer", "TLS 1.2"},
		{"TLS 1.3", "TLS 1.3"},
	} {
		addFrom("versions", "tls.result.hosts.ports.offers.named_version", c.why+", for an offer declined by version", func(r *Run) { vsn(r, 0, 1).Named = c.named }, vsnH0+"[1].named_version")
	}
	addFrom("versions", "tls.result.hosts.ports.offers.named_version", "a version a family of offers held", func(r *Run) { vsn(r, 0, 3).Named = "TLS 1.0" }, vsnH0+"[3].named_version")
	addFrom("versions", "tls.result.hosts.ports.offers.named_version", "given for an offer that was accepted", func(r *Run) { vsn(r, 0, 0).Named = "SSL 3.0" }, vsnH0+"[0].named_version")
	add("tls.result.hosts.ports.offers.named_version", "given for an offer that was declined by an alert", func(r *Run) { of(r, 0, 1).Named = "SSL 3.0" }, tlsH0+".ports[0].offers[1].named_version")
	add("tls.result.hosts.ports.offers.named_version", "given for an offer that was declined by closing", func(r *Run) { of(r, 0, 3).Named = "SSL 3.0" }, tlsH0+".ports[0].offers[3].named_version")
	add("tls.result.hosts.ports.offers.named_version", "given for an offer that failed", func(r *Run) { of(r, 1, 1).Named = "SSL 3.0" }, tlsH1+".ports[0].offers[1].named_version")
	addFrom("versions", "tls.result.hosts.ports.offers.version", "given for an offer declined by version", func(r *Run) { vsn(r, 0, 1).Version = "TLS 1.0" }, vsnH0+"[1].version")
	addFrom("versions", "tls.result.hosts.ports.offers.cipher_suite", "given for an offer declined by version", func(r *Run) { vsn(r, 0, 1).CipherSuite = "TLS_RSA_WITH_AES_128_CBC_SHA" }, vsnH0+"[1].cipher_suite")
	addFrom("versions", "tls.result.hosts.ports.offers.why", "a reason for an offer declined by version", func(r *Run) { vsn(r, 0, 1).Why = "because" }, vsnH0+"[1].why")
	addFrom("versions", "tls.result.hosts.ports.offers.addr", "unset for an offer declined by version", func(r *Run) { vsn(r, 0, 1).Addr = netip.Addr{} }, vsnH0+"[1].addr")
	addFrom("versions", "tls.result.hosts.ports.offers.state", "an offer put after an offer that was not reached", func(r *Run) {
		*vsn(r, 1, 1) = OfferResult{Offer: vsn(r, 1, 1).Offer, State: OfferNotChecked, Why: "x"}
	}, vsnH1+"[2].state")
	addFrom("versions", "tls.result.offers", "fewer than the offers that have an answer, among those declined by version", func(r *Run) { r.TLS.Result.Offers-- }, "tls.result.offers")

	// Where the checking of a port or a name ends, nothing is put after it.
	add("tls.result.hosts.ports.offers.state", "an offer answered after one that was not reached", func(r *Run) {
		*of(r, 0, 1) = OfferResult{Offer: of(r, 0, 1).Offer, State: OfferNotChecked, Why: "x"}
	}, tlsH0+".ports[0].offers[2].state")
	add("tls.result.hosts.ports.offers.state", "an offer answered after one that found no server", func(r *Run) {
		*of(r, 1, 2) = OfferResult{Offer: of(r, 1, 2).Offer, State: OfferNoAnswer, Why: "x"}
	}, tlsH1+".ports[0].offers[3].state")
	addFrom("offers", "tls.result.hosts.ports.offers.state", "an offer put after one that was refused", func(r *Run) {
		*of(r, 0, 2) = OfferResult{Offer: of(r, 0, 2).Offer, State: OfferDeclinedByAlert, Addr: docAddr}
	}, tlsH0+".ports[0].offers[2].state")
	addFrom("offers", "tls.result.hosts.ports.offers.state", "an offer put on the next port after a refusal ended the check of the name", func(r *Run) {
		o := &r.TLS.Result.Hosts[0].Ports[1].Offers[0]
		*o = OfferResult{Offer: o.Offer, State: OfferDeclinedByAlert, Addr: docAddr}
	}, tlsH0+".ports[1].offers[0].state")
	addFrom("offers", "tls.result.hosts.ports.offers.state", "an offer put after the only one a silent port with no TLS was asked was not answered like a TLS server", func(r *Run) {
		o := of(r, 2, 1)
		*o = OfferResult{Offer: o.Offer, State: OfferDeclinedByAlert, Addr: docAddr}
	}, "tls.result.hosts[2].ports[0].offers[1].state")
	addFrom("offers", "tls.result.hosts.ports.offers.state", "an offer put after the only one a silent port with no TLS was asked was declined by a close", func(r *Run) {
		o := &r.TLS.Result.Hosts[5].Ports[1].Offers[1]
		*o = OfferResult{Offer: o.Offer, State: OfferDeclinedByAlert, Addr: docAddr}
	}, "tls.result.hosts[5].ports[1].offers[1].state")
	addFrom("offers", "tls.result.hosts.ports.offers.state", "an offer put on a port after the first found no server", func(r *Run) {
		o := &r.TLS.Result.Hosts[2].Ports[1].Offers[1]
		*o = OfferResult{Offer: o.Offer, State: OfferDeclinedByAlert, Addr: docAddr}
	}, "tls.result.hosts[2].ports[1].offers[1].state")
	return cs
}

func TestEveryCorruptionOfARecordIsRefusedAndNamesTheField(t *testing.T) {
	sources := map[string]Run{"": richRun(t), "liveness": stoppedRun(t, "liveness"), "services": stoppedRun(t, "services"),
		"tls": stoppedRun(t, "tls"), "offers": offersRun(t), "versions": versionsRun(t)}
	cs := corruptions()
	if len(cs) < 200 {
		t.Fatalf("only %d corruptions: the table has been cut down", len(cs))
	}
	for i, c := range cs {
		// A fresh copy each time, read back through the stored form so that nothing
		// is shared with the run the tests started from.
		r, err := DecodeRun(encoded(t, sources[c.from]))
		if err != nil {
			t.Fatal(err)
		}
		c.change(&r)
		err = r.Validate()
		if !errors.Is(err, ErrBadRecord) {
			t.Errorf("#%d %s (%s): got %v, want ErrBadRecord", i, c.field, c.why, err)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("#%d %s (%s): the error does not say %q: %v", i, c.field, c.why, c.want, err)
		}
		// The same change is refused when the record is written, and a record that
		// holds it is refused when it is read.
		if _, err := EncodeRun(r); !errors.Is(err, ErrBadRecord) {
			t.Errorf("#%d %s (%s): EncodeRun accepted it: %v", i, c.field, c.why, err)
		}
	}
}

// exempt lists the fields of a record for which every value is acceptable by
// itself, with the reason. They are flags that say something about the data and
// nothing that could contradict another field.
var exempt = map[string]string{
	"liveness.result.hosts.addrs_truncated":                           "a flag: any answer may have been cut",
	"services.result.hosts.ports.service.banner_cut":                  "a flag: any banner may have been cut",
	"web.result.hosts.endpoints.page.headers.cut":                     "a flag: any header may have been cut",
	"web.result.hosts.endpoints.page.redirect.path_cut":               "a flag: any path may have been cut",
	"services.result.hosts.ports.service.tls.certificate.names_total": "covered by the negative and the less-than-kept cases under the same path",
}

// schemaPaths lists the place of every field of a record that holds a value, as
// the names of its keys joined with dots, the lists and the optional parts left
// out of the path.
func schemaPaths() []string {
	var out []string
	seen := map[reflect.Type]bool{}
	var walk func(path string, typ reflect.Type)
	walk = func(path string, typ reflect.Type) {
		for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice {
			typ = typ.Elem()
		}
		if typ.Kind() != reflect.Struct || typ == reflect.TypeOf(time.Time{}) || typ == reflect.TypeOf(netip.Addr{}) {
			out = append(out, path)
			return
		}
		_ = seen
		for i := range typ.NumField() {
			f := typ.Field(i)
			if f.Anonymous {
				walk(path, f.Type)
				continue
			}
			p := f.Tag.Get("json")
			if path != "" {
				p = path + "." + p
			}
			walk(p, f.Type)
		}
	}
	walk("", reflect.TypeOf(Run{}))
	sort.Strings(out)
	return out
}

func TestEveryFieldOfARecordHasACorruptionThatIsRefused(t *testing.T) {
	// A field added to a record and not checked is a way to get unchecked text into
	// a screen. This fails until the new field has a case in the table above, or a
	// reason to be left out.
	covered := map[string]bool{}
	for _, c := range corruptions() {
		covered[c.field] = true
	}
	known := map[string]bool{}
	for _, p := range schemaPaths() {
		known[p] = true
		if covered[p] {
			continue
		}
		if _, ok := exempt[p]; !ok {
			t.Errorf("the field %s has no corruption in the table, and is not on the list of fields any value of which is fine", p)
		}
	}
	// And the other way: a case for a field that does not exist, or an exemption
	// left behind, is a typo or a record that changed.
	for p := range covered {
		if !known[p] && !isStructPath(p) {
			t.Errorf("a corruption is listed for %s, which is not a field of a record", p)
		}
	}
	for p := range exempt {
		if !known[p] {
			t.Errorf("%s is exempt but is not a field of a record", p)
		}
	}
}

// isStructPath says whether p names a part of a record that holds fields (such as
// the result of a step) rather than one value: a corruption may be filed under it
// when it is about the part as a whole.
func isStructPath(p string) bool {
	for _, s := range schemaPaths() {
		if strings.HasPrefix(s, p+".") {
			return true
		}
	}
	return false
}
