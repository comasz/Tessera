package enum

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/discovery"
	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

// A finished run is kept as a record: the JSON form of Run, written by
// EncodeRun and read back by DecodeRun. The record is read as untrusted input.
// It sits in a file that something else may have written, edited or filled with
// nonsense, and what it says is shown to an operator and may drive what a later
// stage reports, so nothing in it is believed because it was once written here.
//
// Reading a record is therefore strict in four ways. The size of every list is
// bounded before the record is decoded, so a small file cannot become a large
// allocation. The record is decoded with no unknown field allowed. Every value is
// then checked (see Run.Validate): states come from the known sets, text has the
// shape the cleaners in this package give it, numbers are in range and the parts
// agree with one another. And finally the record is written out again and must
// come out as exactly the bytes that were read, which refuses a key spelled
// another way, a key given twice, a value written another way, and anything left
// over after the record, so there is one way to write a record and one reading of
// it.
//
// The checks refuse only what Enumerate cannot produce, and Enumerate takes care
// to produce nothing they refuse, so a run that has finished can always be kept.

// ErrBadRecord means a run, or the stored form of one, is not what Enumerate
// could have produced. The error says where and what is wrong, in words made of
// the names of the record's own fields and of numbers: nothing the record said
// is in it, since a record that is refused is by then untrusted text of any length.
var ErrBadRecord = errors.New("enum: not a record of a run")

// readError says why the JSON reader refused a record, in words written here. The
// reader's own messages quote what it was given (an unknown key, a value that did
// not parse), which here is untrusted text of any length, so none of them is passed on.
func readError(err error) error {
	var typeErr *json.UnmarshalTypeError
	var syntaxErr *json.SyntaxError
	switch {
	case errors.As(err, &typeErr):
		return fmt.Errorf("%w: a value of the wrong kind in the field %s", ErrBadRecord, plainN(typeErr.Field, 120))
	case errors.As(err, &syntaxErr):
		return fmt.Errorf("%w: it is not valid JSON (the reader stopped at byte %d)", ErrBadRecord, syntaxErr.Offset)
	case errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF):
		return fmt.Errorf("%w: it is cut off or empty", ErrBadRecord)
	case strings.HasPrefix(err.Error(), "json: unknown field"):
		return fmt.Errorf("%w: it has a field that a record does not have", ErrBadRecord)
	}
	return fmt.Errorf("%w: a value cannot be read as what its field holds", ErrBadRecord)
}

// EncodeRun is the stored form of a run. It checks the run first, so a record
// that could not be read back is never written.
func EncodeRun(r Run) ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(r)
	if err != nil {
		// Validate keeps every time within the years a record can write, so this is
		// not expected.
		return nil, fmt.Errorf("%w: it cannot be written", ErrBadRecord)
	}
	return b, nil
}

// DecodeRun reads a run from its stored form. White space between and after its
// parts is ignored, so a record that ends in a line break, as a file does, or that
// a formatter has laid out is still the record. See the notes above for what else
// it refuses.
func DecodeRun(data []byte) (Run, error) { return decodeRun(data, settings.EnumCeilings()) }

func decodeRun(data []byte, c settings.Ceilings) (Run, error) {
	if err := scanShape(data, c); err != nil {
		return Run{}, err
	}
	var r Run
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		return Run{}, readError(err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Run{}, fmt.Errorf("%w: there is more after the record", ErrBadRecord)
	}
	if err := r.validate(c); err != nil {
		return Run{}, err
	}
	// One way to write a record: what was read must be what would be written.
	var compact bytes.Buffer
	if err := json.Compact(&compact, data); err != nil {
		return Run{}, readError(err)
	}
	again, err := json.Marshal(r)
	if err != nil || !bytes.Equal(compact.Bytes(), again) {
		return Run{}, fmt.Errorf("%w: it is not written the way Tessera writes a record (a key in another spelling or given twice, a value written another way, or a different order)", ErrBadRecord)
	}
	return r, nil
}

// maxRecordDepth is how deeply a record nests, counting the record itself: a run
// holds a step, which holds a result, a list of hosts, a host, a list of ports, a
// port, a service, a TLS summary, a certificate and a list of names. That is the
// deepest part of it, and anything deeper is not a record. A change to the shape
// of a record that nests it further fails the tests until this is raised.
const maxRecordDepth = 11

// scanShape reads the tokens of a record before it is decoded and refuses one
// that is nested too deeply or holds a list longer than the longest that list can
// be. Decoding allocates for every element it sees, so without this a file of a
// few megabytes of "{}" would become gigabytes. It looks at nothing but the
// shape: the values are checked after decoding.
func scanShape(data []byte, c settings.Ceilings) error {
	limits := map[string]int{
		"hosts": c.Hosts, "addrs": c.ResolvedAddresses, "tried": c.LivenessPorts,
		"ports": c.ServicePorts, "endpoints": c.WebPorts, "names": c.CertNames,
		"headers": len(webHeaders), "sources": maxSources, "lines": maxAuditLines,
		"problems": maxProblems, "offers": len(settings.KnownTLSOffers()),
	}
	type frame struct {
		array     bool
		key       string // the key the frame's value was given under
		count     int
		limit     int
		expectKey bool
	}
	var stack []frame
	dec := json.NewDecoder(bytes.NewReader(data))
	// value notes that a value (scalar or opening delimiter) begins in the
	// innermost frame, and returns the limit of the list it opens, if it does.
	value := func() error {
		if n := len(stack); n > 0 {
			top := &stack[n-1]
			if top.array {
				top.count++
				if top.count > top.limit {
					return fmt.Errorf("%w: a list of %s is longer than the longest it can be (%d)", ErrBadRecord, top.key, top.limit)
				}
			} else {
				top.expectKey = true
			}
		}
		return nil
	}
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return readError(err)
		}
		d, isDelim := tok.(json.Delim)
		switch {
		case isDelim && (d == '{' || d == '['):
			key := ""
			if n := len(stack); n > 0 {
				key = stack[n-1].key
			}
			if err := value(); err != nil {
				return err
			}
			if len(stack) >= maxRecordDepth {
				return fmt.Errorf("%w: it is nested more deeply than a record is", ErrBadRecord)
			}
			f := frame{array: d == '[', key: key, expectKey: d == '{'}
			if f.array {
				lim, ok := limits[key]
				if !ok {
					return fmt.Errorf("%w: a list where a record has none", ErrBadRecord)
				}
				f.limit = lim
			}
			stack = append(stack, f)
			// The value this frame belongs to has begun; the parent expects a key after
			// it ends, which the close below restores.
			if n := len(stack); n > 1 && !stack[n-2].array {
				stack[n-2].expectKey = false
			}
		case isDelim:
			stack = stack[:len(stack)-1]
			if n := len(stack); n > 0 && !stack[n-1].array {
				stack[n-1].expectKey = true
			}
		default:
			n := len(stack)
			if n > 0 && !stack[n-1].array && stack[n-1].expectKey {
				// A key. The value after it is the one the key names.
				k, _ := tok.(string)
				stack[n-1].key, stack[n-1].expectKey = k, false
				continue
			}
			if err := value(); err != nil {
				return err
			}
			if n > 0 && !stack[n-1].array {
				stack[n-1].expectKey = true
			}
		}
	}
}

// Sizes a record is held to that are not settings: the number of kinds of passive
// source, the steps' number of kinds of ask, and the bounds on the largest counts.
const (
	// maxSources is more than the number of passive sources there are.
	maxSources = 16
	// maxAuditLines is the most kinds of ask a step makes.
	maxAuditLines = 2
	// maxCount bounds every counter in a record, so that no sum of them can wrap.
	maxCount = math.MaxInt32
	// maxChain bounds how many certificates a server can send: a TLS handshake
	// message is at most 64 KiB, and a certificate is more than one byte.
	maxChain = 1 << 16
	// maxVersionText bounds the words for a TLS version or a cipher suite.
	maxVersionText = 64
)

// stepActions is the kinds of ask each step makes, as the audit log labels them,
// in the order a step makes them.
var stepActions = map[StepName][]string{
	StepLiveness: {transport.ActionResolve, transport.ActionBanner},
	StepServices: {transport.ActionBanner, transport.ActionHandshake},
	StepWeb:      {transport.ActionGet},
	StepTLS:      {transport.ActionOffer},
}

// Validate checks that r is a record Enumerate could have produced: every state
// is one it knows, every text has the shape its cleaner gives it, every number is
// in range, the lists are no longer than the settings allow at their highest and
// the parts agree with each other. It returns ErrBadRecord with the first thing
// it found wrong, named by the field it is in.
//
// The bounds are the ceilings the settings accept (see settings.EnumCeilings)
// and not the limits in force now, so a record made under any valid settings
// stays valid after the operator lowers a limit.
func (r Run) Validate() error { return r.validate(settings.EnumCeilings()) }

func (r Run) validate(c settings.Ceilings) error {
	v := &recordCheck{c: c}
	v.run(r)
	return v.err
}

// recordCheck holds the first thing found wrong with a record.
type recordCheck struct {
	c   settings.Ceilings
	err error
}

// fail notes the first problem. The text must be built from field names and
// numbers only.
func (v *recordCheck) fail(path, why string) {
	if v.err == nil {
		v.err = fmt.Errorf("%w: %s: %s", ErrBadRecord, path, why)
	}
}

func (v *recordCheck) ok() bool { return v.err == nil }

func idx(path string, i int) string { return fmt.Sprintf("%s[%d]", path, i) }

func (v *recordCheck) id(path, s string) {
	if !validID(s) {
		v.fail(path, fmt.Sprintf("is not plain text of 1 to %d characters", maxIDChars))
	}
}

// why checks the words of an explanation. none says the state it explains needs
// none, so there must be none.
func (v *recordCheck) why(path, s string, none bool) {
	switch {
	case none && s != "":
		v.fail(path, "gives a reason where the state has none")
	case !isPlain(s, maxWhy, true):
		v.fail(path, "is not plain text")
	}
}

// text checks cleaned text that may have been cut, of at most limit characters.
func (v *recordCheck) text(path, s string, limit int) {
	if !isPlain(s, limit, true) {
		v.fail(path, "is not plain text of the length it is bounded to")
	}
}

// ascii checks text the banner cleaner produced, of at most limit bytes.
func (v *recordCheck) ascii(path, s string, limit int) {
	if !isBannerText(s, limit) {
		v.fail(path, "is not printable ASCII on one line of the length it is bounded to")
	}
}

func (v *recordCheck) count(path string, n, most int) {
	if n < 0 || n > most {
		v.fail(path, fmt.Sprintf("is %d, outside 0 to %d", n, most))
	}
}

func (v *recordCheck) port(path string, p int) {
	if p < 1 || p > 65535 {
		v.fail(path, fmt.Sprintf("is %d, which is not a port", p))
	}
}

func (v *recordCheck) addr(path string, a netip.Addr) {
	if !a.IsValid() || a.Zone() != "" || a.Is4In6() {
		v.fail(path, "is not an address in its shortest form without a zone")
	}
}

// inRange checks a time that may be unset.
func (v *recordCheck) inRange(path string, t time.Time) bool {
	if t.Location() != time.UTC || t.Year() < 1 || t.Year() > 9999 {
		v.fail(path, "is not a time in UTC within the years 1 to 9999")
		return false
	}
	return true
}

// maybe checks a time that is unset exactly when set is false.
func (v *recordCheck) maybe(path string, t time.Time, set bool) {
	if !v.inRange(path, t) {
		return
	}
	switch {
	case set && t.IsZero():
		v.fail(path, "is not set")
	case !set && !t.IsZero():
		v.fail(path, "is set where the name was not reached")
	}
}

func (v *recordCheck) sources(path string, in []discovery.Source) {
	// Sorted and listed once, so a list longer than the number of sources there are
	// cannot pass; the length is bounded before decoding (see scanShape).
	for i, s := range in {
		if !s.Known() {
			v.fail(idx(path, i), "is not a source Tessera knows")
		}
		if i > 0 && in[i-1] >= s {
			v.fail(idx(path, i), "is not after the one before it: sources are sorted and listed once")
		}
	}
}

func (v *recordCheck) origin(path string, o Origin) {
	if o != OriginWarrant && o != OriginDiscovered {
		v.fail(path, "is not an origin Tessera knows")
	}
}

// hostName checks a name as a run keeps it: the one spelling canonical gives.
func (v *recordCheck) hostName(path, name string) {
	if key, ok := canonical(name); !ok || key != name {
		v.fail(path, "is not a plain host name or address in its one spelling")
	}
}

// run checks a whole run.
func (v *recordCheck) run(r Run) {
	v.id("id", r.ID)
	v.id("warrant_id", r.WarrantID)
	if !r.Tier.Valid() || r.Tier < authz.TierActiveSafe {
		v.fail("tier", "is not active-safe or above, which a run asks at")
	}
	v.maybe("started_at", r.StartedAt, true)
	v.maybe("ended_at", r.EndedAt, true)
	switch r.State {
	case RunComplete, RunStopped, RunCancelled:
	default:
		v.fail("state", "is not a state Tessera knows")
	}
	v.why("why", r.Why, r.State == RunComplete)
	v.count("records", r.Records, maxCount)
	v.count("unattributed", r.Unattributed, r.Records)
	if !v.ok() {
		return
	}

	live := v.step("liveness", StepLiveness, r.Liveness.StepInfo)
	serv := v.step("services", StepServices, r.Services.StepInfo)
	web := v.step("web", StepWeb, r.Web.StepInfo)
	tlsRan := v.step("tls", StepTLS, r.TLS.StepInfo)
	v.stepStates(r, []StepInfo{r.Liveness.StepInfo, r.Services.StepInfo, r.Web.StepInfo, r.TLS.StepInfo})
	if !v.ok() {
		return
	}

	// A step that did not run found nothing.
	if !live && !isEmptyResult(r.Liveness.Result) {
		v.fail("liveness.result", "holds results of a step that did not run")
	}
	if !serv && !isEmptyServices(r.Services.Result) {
		v.fail("services.result", "holds results of a step that did not run")
	}
	if !web && !isEmptyWeb(r.Web.Result) {
		v.fail("web.result", "holds results of a step that did not run")
	}
	if !tlsRan && !isEmptyOffers(r.TLS.Result) {
		v.fail("tls.result", "holds results of a step that did not run")
	}
	if !v.ok() {
		return
	}
	if live {
		v.liveness("liveness.result", r.Liveness.Result)
	}
	var liveHosts []Host
	for _, h := range r.Liveness.Result.Hosts {
		if h.State == StateLive {
			liveHosts = append(liveHosts, h)
		}
	}
	if serv {
		v.services("services.result", r.Services.Result, r.Liveness.Result, liveHosts)
	}
	if web {
		v.web("web.result", r.Web.Result, r.Liveness.Result, liveHosts)
	}
	if tlsRan {
		v.offers("tls.result", r.TLS.Result, r.Services.Result, r.TLS.State == StepDone)
	}
	// The accounting is read last: it is held against what the results count, so
	// those have to be believable first.
	if v.ok() {
		v.audit("liveness.audit", r.Liveness.Audit, StepLiveness, live, []int{r.Liveness.Result.Lookups, r.Liveness.Result.Contacts})
		v.audit("services.audit", r.Services.Audit, StepServices, serv, []int{r.Services.Result.Contacts, r.Services.Result.Handshakes})
		v.audit("web.audit", r.Web.Audit, StepWeb, web, []int{r.Web.Result.Requests})
		v.audit("tls.audit", r.TLS.Audit, StepTLS, tlsRan, []int{r.TLS.Result.Offers})
	}
}

// step checks what a step says about itself and returns whether the step ran
// (was done or was stopped part way).
func (v *recordCheck) step(path string, want StepName, s StepInfo) (ran bool) {
	if s.Name != want {
		v.fail(path+".name", "is not the name of the step in this place")
	}
	switch s.State {
	case StepDone, StepStopped:
		ran = true
	case StepNotRun, StepOff:
	default:
		v.fail(path+".state", "is not a state Tessera knows")
	}
	v.why(path+".why", s.Why, s.State == StepDone)
	v.maybe(path+".started_at", s.StartedAt, ran)
	v.maybe(path+".ended_at", s.EndedAt, ran)
	return ran
}

// stepStates checks that the states of the steps tell one story with the state of
// the run: the steps that are on run in order until one is stopped, the rest of
// them do not run, and a step is off only because its ports (or, for the TLS step,
// its offers) are not listed. The steps are given in the order a run takes them:
// liveness, services, web and TLS.
func (v *recordCheck) stepStates(r Run, steps []StepInfo) {
	stopped := -1
	for i, s := range steps {
		switch s.State {
		case StepStopped:
			if stopped >= 0 {
				v.fail("state", "says two steps were stopped")
				return
			}
			stopped = i
		case StepDone:
			if stopped >= 0 {
				v.fail(string(s.Name)+".state", "says the step ran to the end after one was stopped")
				return
			}
		case StepNotRun:
			if stopped < 0 {
				v.fail(string(s.Name)+".state", "says the step did not run though none before it was stopped")
				return
			}
		}
	}
	switch {
	case r.State == RunComplete && stopped >= 0:
		v.fail("state", "says the run is complete but a step was stopped")
	case r.State != RunComplete && stopped < 0:
		v.fail("state", "says the run ended early but no step was stopped")
	}
	// The service and web steps ask about names the liveness check found, so with
	// that check off they are off.
	if steps[0].State == StepOff && (steps[1].State != StepOff || steps[2].State != StepOff) {
		v.fail("liveness.state", "is off while a step that depends on it is not")
	}
	// The TLS step asks about the ports the service step found open, so with that
	// step off it is off.
	if steps[1].State == StepOff && steps[3].State != StepOff {
		v.fail("tls.state", "is not off while the services step it reads is")
	}
}

// audit checks a step's accounting against the log. own is the number of calls
// the step's own counters say it made at each door.
func (v *recordCheck) audit(path string, a AuditCheck, name StepName, ran bool, own []int) {
	if !ran {
		if len(a.Lines) != 0 || a.Rechecks != 0 || len(a.Problems) != 0 {
			v.fail(path, "holds accounting for a step that did not run")
		}
		return
	}
	want := stepActions[name]
	if len(own) != len(want) {
		v.fail(path, "is for a step whose kinds of ask this check does not know")
		return
	}
	if len(a.Lines) != len(want) {
		v.fail(path+".lines", fmt.Sprintf("has %d lines, where the step has %d kinds of ask", len(a.Lines), len(want)))
		return
	}
	disagree := false
	for i, l := range a.Lines {
		p := idx(path+".lines", i)
		if l.Action != want[i] {
			v.fail(p+".action", "is not the action the step asks with in this place")
		}
		v.count(p+".asked", l.Asked, maxCount)
		v.count(p+".recorded", l.Recorded, maxCount)
		v.count(p+".turned_away", l.TurnedAway, l.Asked)
		if !v.ok() {
			return
		}
		// The bounds the run holds the log to. A line outside them, or one that does
		// not match the step's own count, is a disagreement, and the record must say
		// so: one that shows the numbers off and no problem was changed.
		counted := -1
		if i < len(own) {
			counted = own[i]
		}
		if l.Recorded > l.Asked || l.Recorded < l.Asked-l.TurnedAway || l.Asked != counted {
			disagree = true
		}
	}
	v.count(path+".rechecks", a.Rechecks, maxCount)
	if len(a.Problems) > maxProblems {
		v.fail(path+".problems", fmt.Sprintf("lists more than %d problems", maxProblems))
		return
	}
	for i, p := range a.Problems {
		v.text(idx(path+".problems", i), p, maxProblemChars)
	}
	if v.ok() && disagree && len(a.Problems) == 0 {
		v.fail(path, "has numbers that disagree with each other or with the step's counts, and names no problem")
	}
}

func isEmptyResult(r Result) bool {
	return len(r.Hosts) == 0 && r.Cut == 0 && r.NotInScope == 0 && r.Invalid == 0 && r.Lookups == 0 && r.Contacts == 0
}

func isEmptyServices(r ServiceResult) bool {
	return len(r.Hosts) == 0 && r.Cut == 0 && r.NotLive == 0 && r.Invalid == 0 && r.Contacts == 0 && r.Handshakes == 0
}

func isEmptyWeb(r WebResult) bool {
	return len(r.Hosts) == 0 && r.Cut == 0 && r.NotLive == 0 && r.Invalid == 0 && r.Requests == 0
}

func isEmptyOffers(r OffersResult) bool {
	return len(r.Hosts) == 0 && r.Cut == 0 && r.NoPorts == 0 && r.Invalid == 0 && r.BadPorts == 0 && r.Offers == 0
}

// liveness checks the result of the liveness step.
func (v *recordCheck) liveness(path string, r Result) {
	v.count(path+".cut", r.Cut, maxCount)
	v.count(path+".not_in_scope", r.NotInScope, maxCount)
	v.count(path+".invalid", r.Invalid, maxCount)
	v.count(path+".hosts", len(r.Hosts), v.c.Hosts)
	v.count(path+".lookups", r.Lookups, len(r.Hosts))
	v.count(path+".contacts", r.Contacts, len(r.Hosts)*v.c.LivenessPorts)
	seen := make(map[string]bool, len(r.Hosts))
	for i, h := range r.Hosts {
		if !v.ok() {
			return
		}
		p := idx(path+".hosts", i)
		v.liveHost(p, h)
		if seen[h.Name] {
			v.fail(p+".name", "is a name that is in the result already")
		}
		seen[h.Name] = true
	}
}

func (v *recordCheck) liveHost(p string, h Host) {
	v.hostName(p+".name", h.Name)
	v.origin(p+".origin", h.Origin)
	v.sources(p+".sources", h.Sources)
	v.why(p+".why", h.Why, h.State == StateLive)
	known := true
	switch h.State {
	case StateLive, StateNoAnswer, StateNoSuchName, StateRefused, StateFailed, StateNotChecked:
	default:
		known = false
		v.fail(p+".state", "is not a state Tessera knows")
	}
	v.count(p+".addrs", len(h.Addrs), v.c.ResolvedAddresses)
	for i, a := range h.Addrs {
		v.addr(idx(p+".addrs", i), a)
	}
	v.count(p+".tried", len(h.Tried), v.c.LivenessPorts)
	for i, port := range h.Tried {
		v.port(idx(p+".tried", i), port)
		if slices.Contains(h.Tried[:i], port) {
			v.fail(idx(p+".tried", i), "is a port tried before")
		}
	}
	v.maybe(p+".checked_at", h.CheckedAt, h.State != StateNotChecked)
	if !v.ok() || !known {
		return
	}
	// A contact is made only after a lookup that reported an address.
	if len(h.Tried) > 0 && len(h.Addrs) == 0 {
		v.fail(p+".tried", "lists connections for a name the lookup gave no address")
	}
	switch h.State {
	case StateLive:
		if len(h.Tried) == 0 || h.Port != h.Tried[len(h.Tried)-1] {
			v.fail(p+".port", "is not the last port tried, where a connection was accepted")
		}
		v.addr(p+".addr", h.Addr)
	case StateNoAnswer:
		if len(h.Tried) == 0 {
			v.fail(p+".tried", "lists no connection for a name that did not answer")
		}
	}
	if h.State != StateLive && (h.Port != 0 || h.Addr.IsValid()) {
		v.fail(p+".port", "says where a connection was accepted for a name that was not live")
	}
}

// followsLiveness checks the part of a service or web result that is about the
// names it took from the liveness result.
func (v *recordCheck) followsLiveness(path string, names []string, cut, invalid, notLive int, live Result, liveHosts []Host) {
	v.count(path+".cut", cut, maxCount)
	v.count(path+".invalid", invalid, maxCount)
	v.count(path+".not_live", notLive, maxCount)
	v.count(path+".hosts", len(names), v.c.Hosts)
	if !v.ok() {
		return
	}
	switch {
	case notLive != len(live.Hosts)-len(liveHosts):
		v.fail(path+".not_live", "is not the number of names the liveness result found that were not live")
	case invalid != 0:
		v.fail(path+".invalid", "counts names the liveness result already holds in a plain form")
	case len(names)+cut != len(liveHosts):
		v.fail(path+".hosts", "with the names left out is not the number of names found live")
	}
	for i, n := range names {
		if v.ok() && n != liveHosts[i].Name {
			v.fail(idx(path+".hosts", i)+".name", "is not the live name in this place in the liveness result")
		}
	}
}

// sameTarget checks that a name's origin and sources are the liveness result's.
func (v *recordCheck) sameTarget(path string, origin Origin, srcs []discovery.Source, from Host) {
	if origin != from.Origin || !slices.Equal(srcs, from.Sources) {
		v.fail(path, "says where the name came from differently from the liveness result")
	}
}

// services checks the result of the service step.
func (v *recordCheck) services(path string, r ServiceResult, live Result, liveHosts []Host) {
	names := make([]string, len(r.Hosts))
	for i, h := range r.Hosts {
		names[i] = h.Name
	}
	v.followsLiveness(path, names, r.Cut, r.Invalid, r.NotLive, live, liveHosts)
	if !v.ok() {
		return
	}
	var ports []int
	if len(r.Hosts) > 0 {
		for _, pr := range r.Hosts[0].Ports {
			ports = append(ports, pr.Port)
		}
		if len(ports) < 1 || len(ports) > v.c.ServicePorts {
			v.fail(idx(path+".hosts", 0)+".ports", fmt.Sprintf("lists %d ports, outside 1 to %d", len(ports), v.c.ServicePorts))
		}
	}
	v.count(path+".contacts", r.Contacts, len(r.Hosts)*len(ports))
	v.count(path+".handshakes", r.Handshakes, r.Contacts)
	for i, h := range r.Hosts {
		if !v.ok() {
			return
		}
		p := idx(path+".hosts", i)
		v.sameTarget(p+".origin", h.Origin, h.Sources, liveHosts[i])
		v.sources(p+".sources", h.Sources)
		reached := false
		if len(h.Ports) != len(ports) {
			v.fail(p+".ports", "does not list the same ports as the first name")
			return
		}
		for j, pr := range h.Ports {
			q := idx(p+".ports", j)
			if pr.Port != ports[j] {
				v.fail(q+".port", "is not the port in this place for the first name")
			}
			v.port(q+".port", pr.Port)
			if slices.Contains(ports[:j], pr.Port) {
				v.fail(q+".port", "is a port listed before")
			}
			v.portResult(q, pr)
			reached = reached || pr.State != PortNotChecked
		}
		v.maybe(p+".checked_at", h.CheckedAt, reached)
	}
}

func (v *recordCheck) portResult(p string, pr PortResult) {
	switch pr.State {
	case PortOpen, PortNoAnswer, PortRefused, PortFailed, PortNotChecked:
	default:
		v.fail(p+".state", "is not a state Tessera knows")
	}
	v.why(p+".why", pr.Why, false)
	if (pr.State == PortOpen) != (pr.Service != nil) {
		v.fail(p+".service", "is set exactly when the port is open, and it is not")
		return
	}
	if pr.Service == nil || !v.ok() {
		return
	}
	s := pr.Service
	sp := p + ".service"
	v.addr(sp+".addr", s.Addr)
	v.ascii(sp+".banner", s.Banner, v.c.BannerChars)
	v.count(sp+".banner_bytes", s.BannerBytes, v.c.BannerBytes)
	if v.ok() && len(s.Banner) > s.BannerBytes {
		v.fail(sp+".banner", "is longer than the bytes it was made from")
	}
	if s.TLS == nil {
		return
	}
	if s.BannerBytes != 0 {
		v.fail(sp+".tls", "is set for a server that spoke first, which is never asked for a handshake")
	}
	v.tls(sp+".tls", s.TLS)
}

func (v *recordCheck) tls(p string, t *TLSInfo) {
	v.addr(p+".addr", t.Addr)
	v.ascii(p+".version", t.Version, maxVersionText)
	v.ascii(p+".cipher_suite", t.CipherSuite, maxVersionText)
	v.text(p+".server_name", t.ServerName, maxNameText)
	v.text(p+".problem", t.Problem, maxWhy)
	if t.Trusted && t.Problem != "" {
		v.fail(p+".problem", "gives a problem for a chain that is trusted")
	}
	v.count(p+".chain_length", t.ChainLength, maxChain)
	if !v.ok() {
		return
	}
	if t.Certificate == nil {
		return
	}
	if t.ChainLength < 1 {
		v.fail(p+".certificate", "is set though the server sent no certificate")
		return
	}
	c := t.Certificate
	cp := p + ".certificate"
	v.text(cp+".subject", c.Subject, maxNameText)
	v.text(cp+".issuer", c.Issuer, maxNameText)
	v.inRange(cp+".not_before", c.NotBefore)
	v.inRange(cp+".not_after", c.NotAfter)
	v.count(cp+".names", len(c.Names), v.c.CertNames)
	v.count(cp+".names_total", c.NamesTotal, maxCount)
	for i, n := range c.Names {
		v.text(idx(cp+".names", i), n, maxNameText)
	}
	if v.ok() && c.NamesTotal < len(c.Names) {
		v.fail(cp+".names_total", "is less than the names kept")
	}
}

// web checks the result of the web step.
func (v *recordCheck) web(path string, r WebResult, live Result, liveHosts []Host) {
	names := make([]string, len(r.Hosts))
	for i, h := range r.Hosts {
		names[i] = h.Name
	}
	v.followsLiveness(path, names, r.Cut, r.Invalid, r.NotLive, live, liveHosts)
	if !v.ok() {
		return
	}
	var eps []WebEndpoint
	if len(r.Hosts) > 0 {
		for _, e := range r.Hosts[0].Endpoints {
			eps = append(eps, WebEndpoint{Port: e.Port, Secure: e.Secure})
		}
		if len(eps) < 1 || len(eps) > v.c.WebPorts {
			v.fail(idx(path+".hosts", 0)+".endpoints", fmt.Sprintf("lists %d ports, outside 1 to %d", len(eps), v.c.WebPorts))
		}
	}
	v.count(path+".requests", r.Requests, len(r.Hosts)*len(eps))
	for i, h := range r.Hosts {
		if !v.ok() {
			return
		}
		p := idx(path+".hosts", i)
		v.sameTarget(p+".origin", h.Origin, h.Sources, liveHosts[i])
		v.sources(p+".sources", h.Sources)
		if len(h.Endpoints) != len(eps) {
			v.fail(p+".endpoints", "does not list the same ports as the first name")
			return
		}
		reached := false
		for j, er := range h.Endpoints {
			q := idx(p+".endpoints", j)
			if er.Port != eps[j].Port || er.Secure != eps[j].Secure {
				v.fail(q+".port", "is not the port and scheme in this place for the first name")
			}
			v.port(q+".port", er.Port)
			if slices.ContainsFunc(eps[:j], func(e WebEndpoint) bool { return e.Port == er.Port }) {
				v.fail(q+".port", "is a port listed before")
			}
			v.endpoint(q, er, h.Name)
			reached = reached || er.State != WebNotChecked
		}
		v.maybe(p+".checked_at", h.CheckedAt, reached)
	}
}

func (v *recordCheck) endpoint(p string, er EndpointResult, name string) {
	switch er.State {
	case WebAnswered, WebNoAnswer, WebRefused, WebFailed, WebNotChecked:
	default:
		v.fail(p+".state", "is not a state Tessera knows")
	}
	v.why(p+".why", er.Why, false)
	if (er.State == WebAnswered) != (er.Page != nil) {
		v.fail(p+".page", "is set exactly when the port answered, and it is not")
		return
	}
	if er.Page == nil || !v.ok() {
		return
	}
	pg := er.Page
	pp := p + ".page"
	if pg.Status < 100 || pg.Status > 999 {
		v.fail(pp+".status", "is not a status code")
	}
	v.ascii(pp+".proto", pg.Proto, maxProtoText)
	last := -1
	for i, h := range pg.Headers {
		hp := idx(pp+".headers", i)
		at := slices.Index(webHeaders, h.Name)
		switch {
		case at < 0:
			v.fail(hp+".name", "is not one of the headers a run keeps")
		case at <= last:
			v.fail(hp+".name", "is not after the header before it: headers are kept once, in the order of the list")
		}
		last = max(last, at)
		v.ascii(hp+".value", h.Value, v.c.HeaderChars)
		v.count(hp+".count", h.Count, maxCount)
		if v.ok() && h.Count < 1 {
			v.fail(hp+".count", "is less than one, for a header that was sent")
		}
	}
	if pg.Redirect != nil {
		v.redirect(pp+".redirect", pg.Redirect, pg.Status, name)
	}
}

func (v *recordCheck) redirect(p string, r *RedirectFact, status int, name string) {
	switch r.Status {
	case 301, 302, 303, 307, 308:
	default:
		v.fail(p+".status", "is not a redirect status")
	}
	if r.Status != status {
		v.fail(p+".status", "is not the status of the page")
	}
	v.count(p+".port", r.Port, 65535)
	v.ascii(p+".scheme", r.Scheme, maxSchemeText)
	v.ascii(p+".host", r.Host, maxNameText)
	v.ascii(p+".path", r.Path, v.c.HeaderChars)
	if !v.ok() {
		return
	}
	if !r.Readable && (r.Scheme != "" || r.Host != "" || r.Port != 0 || r.Path != "" || r.PathCut || r.SameName) {
		v.fail(p, "says where an unreadable address points")
	}
	for i := range len(r.Path) {
		if c := r.Path[i]; c == '?' || c == '#' {
			v.fail(p+".path", "holds a query or a fragment, which are never kept")
			return
		}
	}
	if r.SameName && !sameHost(name, r.Host) {
		v.fail(p+".same_name", "says the redirect stays on the name when its host is not the name")
	}
}

// offers checks the result of the TLS offers step against the service result it
// was given. Which names and ports it holds is not a thing it could have chosen:
// they are the ones PutOffers takes from that result, the open ports whose server
// stayed silent, so the check asks the same function and holds the record to what
// it gives. done says the step ran to the end, so that every offer it counts was
// put and appears in the result.
func (v *recordCheck) offers(path string, r OffersResult, svc ServiceResult, done bool) {
	v.count(path+".cut", r.Cut, maxCount)
	v.count(path+".no_ports", r.NoPorts, maxCount)
	v.count(path+".invalid", r.Invalid, maxCount)
	v.count(path+".bad_ports", r.BadPorts, maxCount)
	if !v.ok() {
		return
	}
	// No limit on names: what the step's own limit left out is in Cut. The names
	// held are never more than the services result holds, which was held to the
	// ceiling before this was read, so no ceiling of its own is needed here.
	want, sel := selectSilent(svc.Hosts, len(svc.Hosts))
	switch {
	case r.NoPorts != sel.noPorts:
		v.fail(path+".no_ports", "is not the number of names the services result found no open silent port on")
	case r.Invalid != sel.invalid:
		v.fail(path+".invalid", "is not the number of names the services result holds in a form that is not plain")
	case r.BadPorts != sel.badPorts:
		v.fail(path+".bad_ports", "is not the number of ports the services result holds twice or outside the port numbers")
	case len(r.Hosts)+r.Cut != len(want):
		v.fail(path+".hosts", "with the names left out is not the number of names the services result found an open silent port on")
	}
	if !v.ok() {
		return
	}

	// Every port of every name holds the same offers in the same order: the ones the
	// settings list.
	var offers []string
	if len(r.Hosts) > 0 && len(r.Hosts[0].Ports) > 0 {
		for _, o := range r.Hosts[0].Ports[0].Offers {
			offers = append(offers, o.Offer)
		}
		known := settings.KnownTLSOffers()
		// A list longer than the offers there are would hold one twice or one nobody
		// knows, and is refused below.
		if len(offers) < 1 {
			v.fail(idx(path+".hosts", 0)+".ports[0].offers", "lists no offer")
		}
		for i, o := range offers {
			if v.ok() && !slices.Contains(known, o) {
				v.fail(idx(idx(path+".hosts", 0)+".ports[0].offers", i)+".offer", "is not an offer Tessera knows")
			}
			if v.ok() && slices.Contains(offers[:i], o) {
				v.fail(idx(idx(path+".hosts", 0)+".ports[0].offers", i)+".offer", "is an offer listed before")
			}
		}
	}
	put, total := 0, 0
	for i, h := range r.Hosts {
		if !v.ok() {
			return
		}
		p := idx(path+".hosts", i)
		if h.Name != want[i].Name {
			v.fail(p+".name", "is not the name with an open silent port in this place in the services result")
			return
		}
		if h.Origin != want[i].Origin || !slices.Equal(h.Sources, want[i].Sources) {
			v.fail(p+".origin", "says where the name came from differently from the services result")
			return
		}
		if len(h.Ports) != len(want[i].ports) {
			v.fail(p+".ports", "does not list the open silent ports the services result found on the name")
			return
		}
		reached, nameEnded := false, false
		for j, pr := range h.Ports {
			q := idx(p+".ports", j)
			if pr.Port != want[i].ports[j].port {
				v.fail(q+".port", "is not the open silent port in this place in the services result")
				return
			}
			if pr.TLSSeen != want[i].ports[j].tlsSeen {
				v.fail(q+".tls_seen", "says differently from the services result whether a handshake completed on the port")
				return
			}
			if len(pr.Offers) != len(offers) {
				v.fail(q+".offers", "does not list the same offers as the first port")
				return
			}
			n := v.portOffers(q, pr, offers, nameEnded)
			put += n
			total += len(pr.Offers)
			reached = reached || n > 0
			for _, o := range pr.Offers {
				nameEnded = nameEnded || o.State == OfferRefused
			}
		}
		v.maybe(p+".checked_at", h.CheckedAt, reached)
	}
	if !v.ok() {
		return
	}
	// The count is of what was asked: at least the offers that came back with an
	// answer or an error, and in a step that ran to the end exactly those, since an
	// ask that ends as not reached is one that the end of the run cut.
	v.count(path+".offers", r.Offers, total)
	switch {
	case v.ok() && r.Offers < put:
		v.fail(path+".offers", "is less than the number of offers that have an answer")
	case v.ok() && done && r.Offers != put:
		v.fail(path+".offers", "is not the number of offers that have an answer, in a step that ran to the end")
	}
}

// portOffers checks the offers of one port and returns how many were put (are in a
// state other than not checked). nameEnded says that an earlier port of the name
// ended the check of the name, so nothing on this one was put.
func (v *recordCheck) portOffers(p string, pr PortOffers, offers []string, nameEnded bool) (put int) {
	ended := nameEnded
	for k, o := range pr.Offers {
		q := idx(p+".offers", k)
		if o.Offer != offers[k] {
			v.fail(q+".offer", "is not the offer in this place for the first port")
		}
		v.offerResult(q, o)
		if !v.ok() {
			return 0
		}
		switch {
		case o.State == OfferNotChecked:
		case ended:
			v.fail(q+".state", "says an offer was put after the check of the port or the name had ended")
			return 0
		default:
			put++
		}
		// What ends the check of the rest of the port: nothing accepted a connection
		// on it, the transport refused the name, or the port was silent and no TLS had
		// been seen on it and the first answer did not show a TLS server.
		switch o.State {
		case OfferNoAnswer, OfferRefused, OfferNotChecked:
			ended = true
		}
		if k == 0 && !pr.TLSSeen && !showsTLS(o.State) {
			ended = true
		}
	}
	return put
}

// offerResult checks one offer's state and what goes with it.
func (v *recordCheck) offerResult(p string, o OfferResult) {
	answered := false
	switch o.State {
	case OfferAccepted, OfferDeclinedByAlert, OfferDeclinedByClose, OfferDeclinedByVersion:
		answered = true
	case OfferNoAnswer, OfferRefused, OfferFailed, OfferNotChecked:
	default:
		v.fail(p+".state", "is not a state Tessera knows")
		return
	}
	// An answer has no explanation, and anything else has one.
	v.why(p+".why", o.Why, answered)
	if !answered && o.Why == "" {
		v.fail(p+".why", "gives no reason for a state that needs one")
	}
	if answered {
		v.addr(p+".addr", o.Addr)
	} else if o.Addr.IsValid() {
		v.fail(p+".addr", "gives an address for an offer the server did not answer")
	}
	// A version a server named belongs to one kind of decline, and is below the offer.
	switch {
	case o.State == OfferDeclinedByVersion && !namedFits(o.Offer, o.Named):
		v.fail(p+".named_version", "is not a version a server can have named when it declined this offer")
	case o.State != OfferDeclinedByVersion && o.Named != "":
		v.fail(p+".named_version", "gives a version a server named for an offer it did not decline by version")
	}
	if o.State != OfferAccepted {
		if o.Version != "" {
			v.fail(p+".version", "gives a version for an offer the server did not accept")
		}
		if o.CipherSuite != "" {
			v.fail(p+".cipher_suite", "gives a cipher suite for an offer the server did not accept")
		}
		return
	}
	// The version is one of a fixed list of words; the suite is held to its shape.
	v.ascii(p+".cipher_suite", o.CipherSuite, maxVersionText)
	if !v.ok() {
		return
	}
	if !slices.Contains(versionsOf[o.Offer], o.Version) {
		v.fail(p+".version", "is not a version the server can have accepted this offer at")
	}
	if !suiteFits(o.Offer, o.CipherSuite) {
		v.fail(p+".cipher_suite", "is not a cipher suite the server can have chosen under this offer")
	}
}
