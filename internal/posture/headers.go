package posture

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/settings"
)

// minFactChars is the least a fact's value may be allowed, the floor of
// posture.max_fact_chars: it leaves room for a cut value and its marker.
const minFactChars = 16

// SecurityHeadersName is the name of the HTTP security header check.
const SecurityHeadersName = "security-headers"

// The headers the check judges. Their spelling is the one the web run keeps.
const (
	hdrHSTS     = "Strict-Transport-Security"
	hdrCSP      = "Content-Security-Policy"
	hdrCSPRO    = "Content-Security-Policy-Report-Only"
	hdrNoSniff  = "X-Content-Type-Options"
	hdrFrame    = "X-Frame-Options"
	hdrReferrer = "Referrer-Policy"
	hdrPerms    = "Permissions-Policy"
)

// HeaderConfig is what the security header check is built from. Every field
// comes from the settings (see HeaderConfigFrom); the zero value is refused, so
// a check cannot be made without its limits.
type HeaderConfig struct {
	// HSTSMinAgeSeconds is the shortest Strict-Transport-Security max-age that is
	// not reported as short (checks.hsts_min_age_seconds).
	HSTSMinAgeSeconds int
	// MaxEvidence and MaxFactChars are the limits the registry holds a note to
	// (posture.max_evidence and posture.max_fact_chars). The check keeps inside
	// them, because a note that breaks them would make the registry throw away the
	// whole output of the check.
	MaxEvidence  int
	MaxFactChars int
}

// HeaderConfigFrom reads the config from the settings.
func HeaderConfigFrom(c settings.CheckSettings, p settings.PostureSettings) HeaderConfig {
	return HeaderConfig{HSTSMinAgeSeconds: c.HSTSMinAgeSeconds, MaxEvidence: p.MaxEvidence, MaxFactChars: p.MaxFactChars}
}

// SecurityHeaders is the check of the HTTP security headers. It reads the front
// page facts of a web run (which headers a server sent, and where it redirected)
// and sends nothing. It judges what a browser is told to enforce, so a header the
// run does not keep is not judged. A header found missing is missing from the
// front page that was asked for, not necessarily from every page of the site.
type SecurityHeaders struct{ cfg HeaderConfig }

var _ Check = (*SecurityHeaders)(nil)

// NewSecurityHeaders makes the check, or says which limit is missing.
func NewSecurityHeaders(cfg HeaderConfig) (*SecurityHeaders, error) {
	if cfg.HSTSMinAgeSeconds < 1 || cfg.MaxEvidence < 1 || cfg.MaxFactChars < minFactChars {
		return nil, fmt.Errorf("posture: the security header check needs checks.hsts_min_age_seconds and posture.max_evidence of at least 1 and posture.max_fact_chars of at least %d", minFactChars)
	}
	return &SecurityHeaders{cfg: cfg}, nil
}

// Declare says what the check is: it reads the web step, from active-safe asks.
func (*SecurityHeaders) Declare() Declaration {
	return Declaration{Name: SecurityHeadersName, Tier: authz.TierActiveSafe, Needs: []enum.StepName{enum.StepWeb}}
}

// Examine judges every endpoint that answered. An endpoint that did not answer
// holds no headers, so it is counted as unreached and nothing is said about it.
func (c *SecurityHeaders) Examine(run enum.Run) (Outcome, error) {
	var out Outcome
	seen := map[string]bool{}
	for _, h := range run.Web.Result.Hosts {
		for _, e := range h.Endpoints {
			if e.State != enum.WebAnswered || e.Page == nil {
				out.Unreached++
				continue
			}
			out.Examined++
			p := &pageJudge{cfg: c.cfg, name: h.Name, ep: e, pg: e.Page}
			p.judge()
			for _, n := range p.notes {
				if k := n.Name + "|" + strconv.Itoa(n.Port) + "|" + n.Title; !seen[k] {
					seen[k] = true
					out.Notes = append(out.Notes, n)
				}
			}
		}
	}
	return out, nil
}

// pageJudge judges one answered endpoint.
type pageJudge struct {
	cfg   HeaderConfig
	name  string
	ep    enum.EndpointResult
	pg    *enum.WebPage
	notes []Note
}

// fact is a piece of evidence from the web step, its value made fit to keep.
func (p *pageJudge) fact(label, value string) Fact {
	return Fact{Step: enum.StepWeb, Label: label, Value: clean(value, p.cfg.MaxFactChars)}
}

// add records a note. The facts that say what was asked and what came back are
// added after the ones the caller gives, and the list is cut to the limit, so the
// most telling fact comes first and survives a limit of one.
func (p *pageJudge) add(title, detail string, facts ...Fact) {
	via := "plain HTTP"
	if p.ep.Secure {
		via = "TLS"
	}
	facts = append(facts, p.fact("Status", strconv.Itoa(p.pg.Status)), p.fact("Asked over", via))
	if len(facts) > p.cfg.MaxEvidence {
		facts = facts[:p.cfg.MaxEvidence]
	}
	p.notes = append(p.notes, Note{Name: p.name, Port: p.ep.Port, Title: title, Detail: detail, Evidence: facts})
}

func (p *pageJudge) judge() {
	if p.pg.Redirect != nil {
		p.redirect()
	} else if !p.ep.Secure {
		p.add("Plain HTTP is not redirected to HTTPS",
			"The front page is served over plain HTTP and the server did not point the visitor to an HTTPS address, so what is sent on this port can be read and changed on the way.")
	}
	if p.ep.Secure {
		p.hsts()
	}
	// A redirect carries no page for the other headers to protect.
	if p.pg.Redirect == nil {
		p.csp()
		p.noSniff()
		p.frame()
		p.referrer()
		p.permissions()
	}
	p.duplicates()
	p.disclosure()
}

// redirect judges where the server pointed. Only a redirect it could read is judged.
func (p *pageJudge) redirect() {
	r := p.pg.Redirect
	to := r.Scheme + "://" + r.Host
	if r.Port != 0 {
		to += ":" + strconv.Itoa(r.Port)
	}
	to += r.Path
	switch {
	case !r.Readable:
		if !p.ep.Secure {
			p.add("Plain HTTP is not redirected to HTTPS",
				"The server answered a request over plain HTTP with a redirect whose address could not be read, so nothing shows that the visitor is sent to HTTPS.",
				p.fact("Redirect", "unreadable"))
		}
	case r.Scheme == "http" && p.ep.Secure:
		p.add("HTTPS redirects to plain HTTP",
			"The server answered a request made over TLS by sending the visitor to a plain HTTP address, which drops the protection the visitor had.",
			p.fact("Redirect to", to))
	case r.Scheme != "https" && !p.ep.Secure:
		p.add("Plain HTTP is not redirected to HTTPS",
			"The server answered a request over plain HTTP with a redirect that does not lead to an HTTPS address, so what is sent on this port can be read and changed on the way.",
			p.fact("Redirect to", to))
	}
}

// value returns the header's fact and whether it was sent.
func (p *pageJudge) value(name string) (enum.HeaderFact, bool) { return p.pg.Header(name) }

// notJudged adds the note that says a header was longer than the run keeps, so
// its strength could not be judged from the part that was kept.
func (p *pageJudge) notJudged(h enum.HeaderFact) {
	p.add(h.Name+" was too long to judge",
		"The header is longer than the run keeps, so only its start is known and what it allows could not be judged. Raise enum.max_header_chars to judge it.",
		p.fact(h.Name, h.Value))
}

func (p *pageJudge) missing(header, detail string) {
	p.add(header+" is missing", detail, p.fact(header, "not sent"))
}

func (p *pageJudge) hsts() {
	h, ok := p.value(hdrHSTS)
	if !ok {
		p.missing(hdrHSTS, "Without it a browser does not remember to use HTTPS for this name, so a visitor can still be led to plain HTTP the first time and after each visit that is too long ago.")
		return
	}
	if h.Cut {
		p.notJudged(h)
		return
	}
	age, valid := hstsMaxAge(firstValue(h))
	switch {
	case !valid:
		p.add(hdrHSTS+" is not valid",
			"The header has no usable max-age, or repeats a directive, so a browser ignores it and the name is not protected.",
			p.fact(hdrHSTS, h.Value))
	case age == 0:
		p.add(hdrHSTS+" switches the protection off",
			"A max-age of 0 tells a browser to forget that the name must be reached over HTTPS.",
			p.fact(hdrHSTS, h.Value))
	case age < int64(p.cfg.HSTSMinAgeSeconds):
		p.add(hdrHSTS+" max-age is short",
			"The max-age is below the minimum of "+strconv.Itoa(p.cfg.HSTSMinAgeSeconds)+" seconds set in checks.hsts_min_age_seconds, so a browser forgets the rule soon after a visit.",
			p.fact(hdrHSTS, h.Value), p.fact("Minimum max-age", strconv.Itoa(p.cfg.HSTSMinAgeSeconds)))
	}
}

func (p *pageJudge) csp() {
	h, ok := p.value(hdrCSP)
	if !ok {
		if ro, found := p.value(hdrCSPRO); found {
			p.add(hdrCSP+" is only in report-only mode",
				"The server sends the policy only to be reported on, so a browser does not enforce it.",
				p.fact(hdrCSPRO, ro.Value))
			return
		}
		p.missing(hdrCSP, "Without a policy a browser runs any script a page is made to include, so a flaw that lets an attacker add one is not contained.")
		return
	}
	if h.Cut {
		p.notJudged(h)
		return
	}
	if why := cspWeaknesses(firstValue(h)); len(why) > 0 {
		p.add(hdrCSP+" has weak script rules",
			"The policy allows what it should limit: "+strings.Join(why, "; ")+".",
			p.fact(hdrCSP, h.Value))
	}
}

func (p *pageJudge) noSniff() {
	h, ok := p.value(hdrNoSniff)
	if !ok {
		p.missing(hdrNoSniff, "Without nosniff a browser may treat a file as another type than the server said, which can turn an uploaded file into a script.")
		return
	}
	if !h.Cut && !strings.EqualFold(firstValue(h), "nosniff") {
		p.add(hdrNoSniff+" is not nosniff",
			"The only value a browser acts on is nosniff, so this header does nothing.",
			p.fact(hdrNoSniff, h.Value))
	}
}

func (p *pageJudge) frame() {
	if csp, ok := p.value(hdrCSP); ok && (csp.Cut || cspHasDirective(firstValue(csp), "frame-ancestors")) {
		// The policy says who may frame the page, or is too long to tell: the
		// longer header is reported on its own.
		return
	}
	h, ok := p.value(hdrFrame)
	if !ok {
		p.missing(hdrFrame, "Neither X-Frame-Options nor a frame-ancestors rule in a Content-Security-Policy stops another site from showing this page in a frame, which allows click-jacking.")
		return
	}
	if v := strings.ToUpper(firstValue(h)); !h.Cut && v != "DENY" && v != "SAMEORIGIN" {
		p.add(hdrFrame+" has a value browsers do not honour",
			"Only DENY and SAMEORIGIN are acted on, so this header does not stop the page from being framed.",
			p.fact(hdrFrame, h.Value))
	}
}

func (p *pageJudge) referrer() {
	h, ok := p.value(hdrReferrer)
	if !ok {
		p.missing(hdrReferrer, "Without a policy a browser decides how much of the address of this page it gives to the sites a visitor goes on to.")
		return
	}
	if h.Cut {
		p.notJudged(h)
		return
	}
	// A browser takes the last value it knows.
	last := ""
	for _, t := range strings.Split(h.Value, ",") {
		if t = strings.ToLower(strings.TrimSpace(t)); knownReferrerPolicy(t) {
			last = t
		}
	}
	switch last {
	case "":
		p.add(hdrReferrer+" is not valid",
			"No value in the header is a policy a browser knows, so it is ignored.",
			p.fact(hdrReferrer, h.Value))
	case "unsafe-url", "no-referrer-when-downgrade":
		p.add(hdrReferrer+" is weak",
			"The policy sends the full address of the page, with its path and query, to other sites.",
			p.fact(hdrReferrer, h.Value))
	}
}

func (p *pageJudge) permissions() {
	if _, ok := p.value(hdrPerms); !ok {
		p.missing(hdrPerms, "Without it a page, and any frame in it, may use browser features such as the camera, the microphone and the location unless the visitor is asked.")
	}
}

// duplicates reports a security header the server sent more than once. A browser
// may use the first, the last or neither, so the rule that applies is not clear.
func (p *pageJudge) duplicates() {
	for _, n := range []string{hdrHSTS, hdrCSP, hdrNoSniff, hdrFrame, hdrReferrer, hdrPerms} {
		if h, ok := p.value(n); ok && h.Count > 1 {
			p.add(n+" is sent more than once",
				"The server sent the header "+strconv.Itoa(h.Count)+" times. Browsers do not treat repeats alike, so which rule applies is not clear.",
				p.fact(n, h.Value), p.fact("Times sent", strconv.Itoa(h.Count)))
		}
	}
}

// disclosure reports a header that tells the visitor which software and which
// version runs the server. It is an observation: it helps whoever looks for a
// known weakness, and it is no weakness itself.
func (p *pageJudge) disclosure() {
	for _, n := range []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"} {
		h, ok := p.value(n)
		if !ok || h.Value == "" {
			continue
		}
		if strings.HasPrefix(n, "X-AspNet") || hasVersion(h.Value) {
			p.add(n+" shows a software version",
				"The header names the software behind the server and its version, which tells anyone who reads it which known weaknesses to look for.",
				p.fact(n, h.Value))
		}
	}
}

// firstValue is the text of the header's first value. The run joins repeats with
// ", ", and a browser uses the first of a repeated header at most.
func firstValue(h enum.HeaderFact) string {
	v := h.Value
	if h.Count > 1 {
		if i := strings.Index(v, ", "); i >= 0 {
			v = v[:i]
		}
	}
	return strings.TrimSpace(v)
}

// hasVersion says whether text names a version: a digit before and after a dot,
// or a digit straight after a slash.
func hasVersion(s string) bool {
	for i := 0; i+1 < len(s); i++ {
		if s[i] == '/' && isDigit(s[i+1]) {
			return true
		}
		if i > 0 && s[i] == '.' && isDigit(s[i-1]) && isDigit(s[i+1]) {
			return true
		}
	}
	return false
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

// hstsMaxAge reads a Strict-Transport-Security value. It says valid only when
// max-age is there once, as digits, and no directive repeats: what a browser
// would act on. A number too big for 63 bits is taken as the biggest there is.
func hstsMaxAge(v string) (age int64, valid bool) {
	seen := map[string]bool{}
	for _, d := range strings.Split(v, ";") {
		d = strings.TrimSpace(d)
		if d == "" {
			continue
		}
		name, val, hasVal := strings.Cut(d, "=")
		name = strings.ToLower(strings.TrimSpace(name))
		if seen[name] {
			return 0, false
		}
		seen[name] = true
		if name != "max-age" {
			continue
		}
		val = strings.TrimSpace(val)
		if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
			val = val[1 : len(val)-1]
		}
		if !hasVal || val == "" {
			return 0, false
		}
		for i := range len(val) {
			if !isDigit(val[i]) {
				return 0, false
			}
		}
		n, err := strconv.ParseInt(val, 10, 64)
		if err != nil {
			n = 1<<63 - 1
		}
		age, valid = n, true
	}
	return age, valid
}

// cspDirectives reads a policy into its directives by lower-case name. The first
// of a repeated directive is the one that counts.
func cspDirectives(v string) map[string][]string {
	out := map[string][]string{}
	for _, d := range strings.Split(v, ";") {
		f := strings.Fields(d)
		if len(f) == 0 {
			continue
		}
		name := strings.ToLower(f[0])
		if _, dup := out[name]; !dup {
			toks := make([]string, 0, len(f)-1)
			for _, t := range f[1:] {
				toks = append(toks, strings.ToLower(t))
			}
			out[name] = toks
		}
	}
	return out
}

func cspHasDirective(v, name string) bool {
	_, ok := cspDirectives(v)[name]
	return ok
}

// cspWeaknesses lists in words what a policy allows for scripts that it should
// not. The directive that governs scripts is script-src, or default-src when
// there is none.
func cspWeaknesses(v string) []string {
	dirs := cspDirectives(v)
	toks, ok := dirs["script-src"]
	if !ok {
		if toks, ok = dirs["default-src"]; !ok {
			return []string{"it limits neither script-src nor default-src, so scripts may come from anywhere"}
		}
	}
	var why []string
	has := func(t string) bool {
		for _, x := range toks {
			if x == t {
				return true
			}
		}
		return false
	}
	// A nonce, a hash or strict-dynamic makes a browser ignore unsafe-inline.
	strict := has("'strict-dynamic'")
	for _, x := range toks {
		if strings.HasPrefix(x, "'nonce-") || strings.HasPrefix(x, "'sha256-") || strings.HasPrefix(x, "'sha384-") || strings.HasPrefix(x, "'sha512-") {
			strict = true
		}
	}
	if has("'unsafe-inline'") && !strict {
		why = append(why, "'unsafe-inline' lets any inline script run")
	}
	if has("'unsafe-eval'") {
		why = append(why, "'unsafe-eval' lets text be run as script")
	}
	if has("*") {
		why = append(why, "* lets scripts come from any host")
	}
	if has("http:") {
		why = append(why, "http: lets scripts come over plain HTTP")
	}
	if has("data:") {
		why = append(why, "data: lets a script be written into the address")
	}
	return why
}

func knownReferrerPolicy(t string) bool {
	switch t {
	case "no-referrer", "no-referrer-when-downgrade", "origin", "origin-when-cross-origin",
		"same-origin", "strict-origin", "strict-origin-when-cross-origin", "unsafe-url":
		return true
	}
	return false
}
