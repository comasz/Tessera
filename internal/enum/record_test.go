package enum

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/discovery"
	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

// richRun is a run in which every kind of thing a step can find happened, made by
// Enumerate over a fake prober that writes a real audit log: so the record is the
// one the run really keeps, with nothing filled in by hand.
//
// The names, in the order of the plan:
//
//	0 192.0.2.7           the warrant's own, resolves, nothing accepts: no answer
//	1 a.example.com       live on 443 and silent: a trusted TLS server, front pages on both ports
//	2 gone.example.com    the lookup says no such name
//	3 mail.example.com    live on 443 and speaks first: a banner, no handshake
//	4 old.example.com     live on 80 only: no service on 443, a page on 80
//	5 blocked.example.com the lookup is refused: the warrant does not cover it
//	6 self.example.com    live on 443 and silent: a TLS server whose chain does not verify
func richRun(t testing.TB) Run {
	t.Helper()
	e := newRunEnv(t)
	e.p.resolve = func(_ context.Context, host string) (*transport.Resolution, error) {
		switch host {
		case "gone.example.com":
			return nil, transport.ErrNoSuchHost
		case "blocked.example.com":
			return nil, refusal(authz.ErrOutOfScope)
		}
		return &transport.Resolution{Host: host, Addrs: []netip.Addr{docAddr, netip.MustParseAddr("2001:db8::10")}, Truncated: host == "a.example.com"}, nil
	}
	e.p.banner = func(_ context.Context, host string, port int) (*transport.Banner, error) {
		p := uint16(port) //nolint:gosec // test ports are small
		switch {
		case (host == "a.example.com" || host == "self.example.com") && port == 443:
			return &transport.Banner{Addr: docAddr, Port: p}, nil
		case host == "mail.example.com" && port == 443:
			return &transport.Banner{Addr: docAddr, Port: p, Data: []byte("220 mail.example.com ESMTP ready\r\n"), Truncated: true}, nil
		case host == "old.example.com" && port == 80:
			return &transport.Banner{Addr: docAddr, Port: p}, nil
		}
		return nil, errConnRefused
	}
	e.p.handshake = func(ctx context.Context, host string, port int) (*transport.Handshake, error) {
		switch host {
		case "a.example.com":
			return tlsServer(testCert("a.example.com", "a.example.com", "www.example.com", "*.example.com"), nil)(ctx, host, port)
		case "self.example.com":
			return tlsServer(testCert("self.example.com"), errors.New("x509: certificate signed by unknown authority"))(ctx, host, port)
		}
		return nil, errNotTLS
	}
	e.p.page = func(_ context.Context, host string, port int, secure bool) (*transport.Page, error) {
		var pg *transport.Page
		switch {
		case host == "a.example.com" && secure:
			pg = ok(map[string][]string{
				"Server": {"example-httpd/1.2"}, "Strict-Transport-Security": {"max-age=31536000"},
				"X-Frame-Options": {"DENY", "SAMEORIGIN"}, "Set-Cookie": {"session=never-kept"},
			})
		case host == "a.example.com":
			pg = &transport.Page{Status: 301, Proto: "HTTP/1.1", Header: map[string][]string{"Location": {"https://a.example.com/home?x=1"}},
				Redirect: &transport.Redirect{Status: 301, Readable: true, Scheme: "https", Host: "a.example.com", Port: 443, Path: "/home"}}
		case host == "old.example.com" && !secure:
			pg = ok(map[string][]string{"Server": {"Apache/2.4.1"}, "X-Powered-By": {"PHP/5.6"}})
		case host == "self.example.com" && !secure:
			pg = &transport.Page{Status: 302, Proto: "HTTP/1.0", Redirect: &transport.Redirect{Status: 302}}
		case host == "self.example.com":
			return nil, errors.New("x509: certificate signed by unknown authority")
		default:
			return nil, errNoConnection
		}
		out := *pg
		out.Port, out.Secure = port, secure
		return &out, nil
	}
	plan := Plan{Targets: []Target{
		{Name: "192.0.2.7", Origin: OriginWarrant},
		{Name: "a.example.com", Origin: OriginDiscovered, Sources: []discovery.Source{discovery.SourceCT, discovery.SourcePassiveDNS}},
		{Name: "gone.example.com", Origin: OriginDiscovered, Sources: []discovery.Source{discovery.SourceCT}},
		{Name: "mail.example.com", Origin: OriginWarrant},
		{Name: "old.example.com", Origin: OriginDiscovered, Sources: []discovery.Source{discovery.SourcePublicRecords}},
		{Name: "blocked.example.com", Origin: OriginDiscovered, Sources: []discovery.Source{discovery.SourceCT}},
		{Name: "self.example.com", Origin: OriginDiscovered, Sources: []discovery.Source{discovery.SourcePassiveDNS}},
	}, NotInScope: 3, Invalid: 1}
	cfg := runCfg()
	cfg.Services = serviceCfg(443)
	cfg.Liveness.Concurrency, cfg.Services.Concurrency, cfg.Web.Concurrency = 3, 3, 3
	run, err := e.enumerate(t.Context(), plan, cfg)
	if err != nil {
		t.Fatalf("the run that the tests start from failed: %v", err)
	}
	// Guard the fixture: the tests below index into it.
	var states []string
	for _, h := range run.Liveness.Result.Hosts {
		states = append(states, h.Name+"="+string(h.State))
	}
	if got, want := strings.Join(states, " "), "192.0.2.7=no-answer a.example.com=live gone.example.com=no-such-name mail.example.com=live old.example.com=live blocked.example.com=refused self.example.com=live"; got != want {
		t.Fatalf("the fixture run changed:\n got %s\nwant %s", got, want)
	}
	if n := len(run.Services.Result.Hosts); n != 4 || len(run.Web.Result.Hosts) != 4 {
		t.Fatalf("the fixture run has %d service and %d web hosts, want 4 of each", n, len(run.Web.Result.Hosts))
	}
	return run
}

// stoppedRun is a run cut short in the service step by the end of its context.
func stoppedRun(t testing.TB, step string) Run {
	t.Helper()
	e := newRunEnv(t).aSite()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	switch step {
	case "liveness":
		e.p.enter = func(c call) {
			if c.kind == "banner" {
				cancel()
			}
		}
	case "services":
		e.p.enter = func(c call) {
			if c.kind == "handshake" {
				cancel()
			}
		}
	}
	cfg := runCfg()
	// A second port, so that the step still has something left to reach when the
	// context ends during the handshake on the first.
	cfg.Services = serviceCfg(443, 22)
	run, err := e.enumerate(ctx, planOf("a.example.com", "b.example.com"), cfg)
	if err == nil || run.State != RunCancelled {
		t.Fatalf("the run was not cancelled: state %s, error %v", run.State, err)
	}
	return run
}

// encoded is the stored form of a run, which the test requires to be valid.
func encoded(t testing.TB, r Run) []byte {
	t.Helper()
	b, err := EncodeRun(r)
	if err != nil {
		t.Fatalf("a run that Enumerate made cannot be kept: %v", err)
	}
	return b
}

func TestARunIsKeptAndReadBackExactly(t *testing.T) {
	for name, run := range map[string]Run{
		"a rich run":                     richRun(t),
		"a run cut short in liveness":    stoppedRun(t, "liveness"),
		"a run cut short in the service": stoppedRun(t, "services"),
	} {
		b := encoded(t, run)
		back, err := DecodeRun(b)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !reflect.DeepEqual(run, back) {
			t.Errorf("%s: the run read back is not the run kept:\n kept %+v\n back %+v", name, run, back)
		}
		// Written again, it is the same bytes: there is one way to write a record.
		if again := encoded(t, back); !bytes.Equal(b, again) {
			t.Errorf("%s: writing the record twice gives different bytes", name)
		}
		// A line break after it is allowed, and nothing else is.
		if _, err := DecodeRun(append(bytes.Clone(b), '\n')); err != nil {
			t.Errorf("%s: a record ending in a line break was refused: %v", name, err)
		}
	}
}

func TestARunThatWasCutShortKeepsItsStatesAndWhy(t *testing.T) {
	run := stoppedRun(t, "services")
	back, err := DecodeRun(encoded(t, run))
	if err != nil {
		t.Fatal(err)
	}
	if back.State != RunCancelled || back.Why == "" || back.Services.State != StepStopped || back.Web.State != StepNotRun || back.Liveness.State != StepDone {
		t.Errorf("states after a round trip: run %s (%s), liveness %s, services %s, web %s", back.State, back.Why, back.Liveness.State, back.Services.State, back.Web.State)
	}
}

func TestTheRecordCarriesTheAuditCheckOfEveryStepAndWhatItFound(t *testing.T) {
	run := richRun(t)
	back, err := DecodeRun(encoded(t, run))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(run.Liveness.Audit, back.Liveness.Audit) || len(back.Liveness.Audit.Lines) != 2 ||
		!reflect.DeepEqual(run.Web.Audit, back.Web.Audit) || !back.Consistent() || back.Records != run.Records {
		t.Errorf("the audit check did not survive: %+v", back.Liveness.Audit)
	}
	// And a disagreement does, too: it is the record we most want to keep.
	run.Services.Audit.Lines[0].Recorded++
	run.Services.Audit.Problems = []string{"the log gained 2 tcp-banner records but the step asked 1 times: something else wrote under this run"}
	back, err = DecodeRun(encoded(t, run))
	if err != nil || back.Consistent() || len(back.AuditProblems()) != 1 {
		t.Errorf("a disagreement was lost or refused: %v, %v", err, back.AuditProblems())
	}
}

func TestWhatAServerSaidIsInTheRecordOnlyAsTheStepsKeptIt(t *testing.T) {
	b := string(encoded(t, richRun(t)))
	for _, s := range []string{"session=never-kept", "never-kept", "x=1", "\\r", "\\n"} {
		if strings.Contains(b, s) {
			t.Errorf("the record holds %q", s)
		}
	}
	for _, s := range []string{"220 mail.example.com ESMTP ready", "example-httpd/1.2", "max-age=31536000", "DENY, SAMEORIGIN", "/home"} {
		if !strings.Contains(b, s) {
			t.Errorf("the record lacks %q", s)
		}
	}
}

func TestTheStoredFormHasNoMapsAndNameItsFieldsInSnakeCase(t *testing.T) {
	// A map would write its keys in an order that is not ours, and a field with no
	// tag would be written under its Go name. Both would make a record's bytes
	// depend on something other than the record.
	var walk func(path string, typ reflect.Type)
	seen := map[reflect.Type]bool{}
	walk = func(path string, typ reflect.Type) {
		switch typ.Kind() {
		case reflect.Map:
			t.Errorf("%s is a map", path)
		case reflect.Pointer, reflect.Slice, reflect.Array:
			walk(path, typ.Elem())
		case reflect.Struct:
			if seen[typ] || typ == reflect.TypeOf(time.Time{}) || typ == reflect.TypeOf(netip.Addr{}) {
				return
			}
			seen[typ] = true
			for i := range typ.NumField() {
				f := typ.Field(i)
				if f.Anonymous {
					walk(path, f.Type)
					continue
				}
				tag := f.Tag.Get("json")
				if tag == "" || tag != strings.ToLower(tag) || strings.ContainsAny(tag, ", ") {
					t.Errorf("%s.%s has the json tag %q: want a plain lower-case name with no options", path, f.Name, tag)
				}
				walk(path+"."+tag, f.Type)
			}
		}
	}
	walk("run", reflect.TypeOf(Run{}))
}

// backslash is spelled out so that no escape sequence is written in this file as
// a letter that an editor or a tool might turn into the character it stands for.
const backslash = "\\"

func TestARecordIsReadOnlyInTheOneFormItIsWritten(t *testing.T) {
	run := richRun(t)
	good := encoded(t, run)
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, good, "", "  "); err != nil {
		t.Fatal(err)
	}
	// Spaces and line breaks between the parts do not change the record, so a record
	// someone has run through a formatter is still the record.
	if back, err := DecodeRun(pretty.Bytes()); err != nil || !reflect.DeepEqual(back, run) {
		t.Errorf("a record with other white space between its parts was refused or changed: %v", err)
	}
	if back, err := DecodeRun(append(bytes.Clone(good), '\n', '\n', ' ')); err != nil || !reflect.DeepEqual(back, run) {
		t.Errorf("a record followed by white space was refused or changed: %v", err)
	}
	// Anything that is a different way to write the same record is refused.
	s := string(good)
	for name, bad := range map[string]string{
		"a key in capitals":       strings.Replace(s, `"warrant_id"`, `"WARRANT_ID"`, 1),
		"a key in another case":   strings.Replace(s, `"state"`, `"State"`, 1),
		"a key twice":             strings.Replace(s, `{"id":`, `{"id":"x","id":`, 1),
		"a key twice, other case": strings.Replace(s, `{"id":`, `{"ID":"x","id":`, 1),
		"an unknown key":          strings.Replace(s, `{"id":`, `{"extra":1,"id":`, 1),
		"a value escaped":         strings.Replace(s, `"run-1"`, `"run`+backslash+`u002d1"`, 1),
		"keys in another order":   `{"warrant_id":"w-1",` + strings.TrimPrefix(s, `{`),
		"a time with an offset":   strings.Replace(s, `2026-01-10T10:00:00Z`, `2026-01-10T11:00:00+01:00`, 1),
		"a second record":         s + s,
		"junk after the record":   s + " x",
		"a null for the record":   "null",
		"nothing":                 "",
		"just a line break":       "\n",
		"an array":                "[" + s + "]",
		"a string":                `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`,
	} {
		if bad == s {
			t.Errorf("%s: the edit changed nothing", name)
			continue
		}
		if _, err := DecodeRun([]byte(bad)); !errors.Is(err, ErrBadRecord) {
			t.Errorf("%s: got %v, want ErrBadRecord", name, err)
		}
	}
}

func TestARecordCutAtEveryByteIsRefusedAndNeverCrashes(t *testing.T) {
	good := encoded(t, stoppedRun(t, "services"))
	for n := range len(good) {
		if _, err := DecodeRun(good[:n]); !errors.Is(err, ErrBadRecord) {
			t.Fatalf("a record cut after %d of %d bytes: got %v, want ErrBadRecord", n, len(good), err)
		}
	}
	if _, err := DecodeRun(good); err != nil {
		t.Fatal(err)
	}
}

func TestWhatTheReaderSaysAboutARefusedRecordDoesNotQuoteIt(t *testing.T) {
	// A record that is refused is untrusted text of any length, so none of it is
	// repeated back: not an unknown key, not a value that did not parse.
	good := string(encoded(t, richRun(t)))
	secret := "SECRET-" + strings.Repeat("x", 500)
	for name, bad := range map[string]string{
		"an unknown key":         strings.Replace(good, `{"id":`, `{"`+secret+`":1,"id":`, 1),
		"a bad tier":             strings.Replace(good, `"tier":"active-safe"`, `"tier":"`+secret+`"`, 1),
		"a bad address":          strings.Replace(good, `"192.0.2.10"`, `"`+secret+`"`, 1),
		"a bad time":             strings.Replace(good, `"2026-01-10T10:00:00Z"`, `"`+secret+`"`, 1),
		"a wrong kind of value":  strings.Replace(good, `"cut":0`, `"cut":"`+secret+`"`, 1),
		"a bad state":            strings.Replace(good, `"state":"complete"`, `"state":"`+secret+`"`, 1),
		"a bad id":               strings.Replace(good, `"id":"run-1"`, `"id":"`+secret+`"`, 1),
		"a bad name":             strings.Replace(good, `"a.example.com"`, `"`+secret+`"`, 1),
		"a bad key in a list":    strings.Replace(good, `"hosts":[{"name"`, `"hosts":[{"`+secret+`"`, 1),
		"a list that is no list": strings.Replace(good, `"hosts":[`, `"`+secret+`":[`, 1),
	} {
		if bad == good {
			t.Errorf("%s: the edit changed nothing", name)
			continue
		}
		_, err := DecodeRun([]byte(bad))
		if !errors.Is(err, ErrBadRecord) {
			t.Errorf("%s: got %v, want ErrBadRecord", name, err)
			continue
		}
		if strings.Contains(err.Error(), "SECRET") || len(err.Error()) > 400 {
			t.Errorf("%s: the error quotes the record or is long (%d bytes): %v", name, len(err.Error()), err)
		}
	}
}

func TestTheSizeOfEveryListIsBoundedBeforeAnythingIsDecoded(t *testing.T) {
	c := settings.EnumCeilings()
	good := string(encoded(t, richRun(t)))
	list := func(n int, elem string) string {
		return "[" + strings.TrimSuffix(strings.Repeat(elem+",", n), ",") + "]"
	}
	for name, tc := range map[string]struct {
		from string
		to   string
	}{
		"hosts":     {`"hosts":[{"name":"192.0.2.7"`, `"hosts":` + list(c.Hosts+1, "{}") + `,"x":[{"name":"192.0.2.7"`},
		"addrs":     {`"addrs":["192.0.2.10"`, `"addrs":` + list(c.ResolvedAddresses+1, `"192.0.2.10"`) + `,"x":["192.0.2.10"`},
		"tried":     {`"tried":[443`, `"tried":` + list(c.LivenessPorts+1, "443") + `,"x":[443`},
		"headers":   {`"headers":[`, `"headers":` + list(len(webHeaders)+1, "{}") + `,"x":[`},
		"sources":   {`"sources":["`, `"sources":` + list(maxSources+1, `"passive-dns"`) + `,"x":["`},
		"problems":  {`"problems":null`, `"problems":` + list(maxProblems+1, `"x"`)},
		"endpoints": {`"endpoints":[{`, `"endpoints":` + list(c.WebPorts+1, "{}") + `,"x":[{`},
	} {
		if !strings.Contains(good, tc.from) {
			t.Errorf("%s: the sample has no %q", name, tc.from)
			continue
		}
		bad := strings.Replace(good, tc.from, tc.to, 1)
		_, err := DecodeRun([]byte(bad))
		if err == nil || !strings.Contains(err.Error(), "longer than the longest") {
			t.Errorf("%s: got %v, want a refusal of the length of the list", name, err)
		}
	}
	// A list at its ceiling is the scanner's to let through (the values are
	// checked after), and a list under a key that is not one of a record's is not
	// a record at all.
	if _, err := DecodeRun([]byte(strings.Replace(good, `"hosts":[`, `"nothing":[1],"hosts":[`, 1))); err == nil || !strings.Contains(err.Error(), "a list where a record has none") {
		t.Errorf("a list under an unknown key: got %v", err)
	}
}

func TestNestingIsRefusedOnlyBeyondTheDeepestARecordNests(t *testing.T) {
	// The deepest part of a record is the list of names of a certificate, eleven
	// levels down, and the record that has it is read (see the round trip). One level
	// more is refused before anything is decoded; a record exactly as deep as the
	// limit is not refused for its depth.
	nest := func(n int) string { return strings.Repeat(`{"liveness":`, n-1) + "{}" + strings.Repeat("}", n-1) }
	if _, err := DecodeRun([]byte(nest(maxRecordDepth))); err == nil || strings.Contains(err.Error(), "nested") {
		t.Errorf("%d levels: got %v, want a refusal that is not about depth", maxRecordDepth, err)
	}
	if _, err := DecodeRun([]byte(nest(maxRecordDepth + 1))); err == nil || !strings.Contains(err.Error(), "nested") {
		t.Errorf("%d levels: got %v, want a refusal of the depth", maxRecordDepth+1, err)
	}
	if maxRecordDepth != 11 {
		t.Errorf("the limit is %d: the deepest part of a record is 11 levels down", maxRecordDepth)
	}
}

func TestADeeplyNestedOrHugeRecordIsRefusedWithoutBuildingIt(t *testing.T) {
	deep := strings.Repeat(`{"liveness":`, 5000) + "1" + strings.Repeat("}", 5000)
	if _, err := DecodeRun([]byte(deep)); err == nil || !strings.Contains(err.Error(), "nested") {
		t.Errorf("deep nesting: got %v", err)
	}
	arrays := strings.Repeat("[", 100000)
	if _, err := DecodeRun([]byte(arrays)); !errors.Is(err, ErrBadRecord) {
		t.Errorf("deep arrays: got %v", err)
	}
	// A short file of empty hosts is a lot of memory once it is decoded, which is
	// why the length of the list is held to the ceiling first.
	many := `{"liveness":{"result":{"hosts":[` + strings.Repeat("{},", 200000) + `{}]}}}`
	if _, err := DecodeRun([]byte(many)); err == nil || !strings.Contains(err.Error(), "longer than the longest") {
		t.Errorf("200000 empty hosts: got %v", err)
	}
}

func TestEncodingARunThatIsNotValidIsRefusedAndWritesNothing(t *testing.T) {
	run := richRun(t)
	run.Liveness.Result.Hosts[1].Name = "A.Example.com"
	b, err := EncodeRun(run)
	if !errors.Is(err, ErrBadRecord) || b != nil {
		t.Fatalf("got %q, %v", b, err)
	}
	if !strings.Contains(err.Error(), "liveness.result.hosts[1].name") {
		t.Errorf("the error does not say where: %v", err)
	}
}

func TestACertificateWithATimeOutsideWhatARecordCanWriteIsKeptAtTheEdge(t *testing.T) {
	// A time with an offset can fall in year 10000 once it is in UTC, which the
	// stored form cannot write: it is held at the last moment instead, which is also
	// what a certificate with no end date says.
	zone := time.FixedZone("west", -5*3600)
	late := time.Date(9999, time.December, 31, 23, 59, 59, 0, zone)
	if late.UTC().Year() != 10000 {
		t.Fatal("the test time is not past year 9999 in UTC")
	}
	early := time.Date(1, time.January, 1, 0, 0, 0, 0, time.FixedZone("east", 5*3600))
	if early.UTC().Year() != 0 {
		t.Fatal("the test time is not before year 1 in UTC")
	}
	for name, tc := range map[string]struct{ in, want time.Time }{
		"too late":  {late, latestTime},
		"too early": {early, earliestTime},
		"ordinary":  {time.Date(2027, 3, 4, 5, 6, 7, 0, zone), time.Date(2027, 3, 4, 10, 6, 7, 0, time.UTC)},
		"the last":  {time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC), time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)},
	} {
		got := certTime(tc.in)
		if !got.Equal(tc.want) || got.Location() != time.UTC {
			t.Errorf("%s: got %v, want %v in UTC", name, got, tc.want)
		}
	}

	// And through a whole run: the record is written and read back.
	e := newRunEnv(t)
	e.p.banner = listening(map[int]string{443: ""})
	cert := testCert("a.example.com", "a.example.com")
	cert.NotBefore, cert.NotAfter = early, late
	e.p.handshake = tlsServer(cert, nil)
	cfg := runCfg()
	cfg.Services = serviceCfg(443)
	run, err := e.enumerate(t.Context(), planOf("a.example.com"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	info := run.Services.Result.Hosts[0].Ports[0].Service.TLS.Certificate
	if !info.NotBefore.Equal(earliestTime) || !info.NotAfter.Equal(latestTime) {
		t.Errorf("certificate times %v and %v", info.NotBefore, info.NotAfter)
	}
	if _, err := DecodeRun(encoded(t, run)); err != nil {
		t.Error(err)
	}
}

func TestAddressesAreKeptInTheirShortestFormWithoutAZone(t *testing.T) {
	zoned := netip.MustParseAddr("fe80::1%eth0")
	mapped := netip.MustParseAddr("::ffff:192.0.2.9")
	e := newRunEnv(t)
	e.p.resolve = func(_ context.Context, host string) (*transport.Resolution, error) {
		return &transport.Resolution{Host: host, Addrs: []netip.Addr{zoned, mapped, docAddr}}, nil
	}
	e.p.banner = func(_ context.Context, _ string, port int) (*transport.Banner, error) {
		return &transport.Banner{Addr: mapped, Port: uint16(port)}, nil //nolint:gosec // test ports are small
	}
	cfg := runCfg()
	cfg.Services, cfg.Web = ServiceConfig{}, WebConfig{}
	run, err := e.enumerate(t.Context(), planOf("a.example.com"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := run.Liveness.Result.Hosts[0]
	want := []netip.Addr{netip.MustParseAddr("fe80::1"), netip.MustParseAddr("192.0.2.9"), docAddr}
	if !reflect.DeepEqual(h.Addrs, want) || h.Addr != netip.MustParseAddr("192.0.2.9") {
		t.Errorf("addresses %v and %v, want %v and 192.0.2.9", h.Addrs, h.Addr, want)
	}
	if _, err := DecodeRun(encoded(t, run)); err != nil {
		t.Error(err)
	}
}

func TestARunIsNotBegunUnderAnIdThatCouldNotBeKept(t *testing.T) {
	for name, tc := range map[string]struct{ warrant, run string }{
		"a line break in the run id":         {"w-1", "run\n1"},
		"a control character in the warrant": {"w\x00-1", "run-1"},
		"a space at the start":               {" w-1", "run-1"},
		"two spaces inside":                  {"w-1", "run  1"},
		"an invisible character":             {"w-1", "run\u202e1"},
		"invalid UTF-8":                      {"w-1", "run\xff1"},
		"too long":                           {"w-1", strings.Repeat("r", maxIDChars+1)},
	} {
		e := newRunEnv(t)
		e.p.bind.WarrantID, e.p.bind.RunID = tc.warrant, tc.run
		run, err := e.enumerate(t.Context(), planOf("a.example.com"), runCfg())
		if err == nil || !strings.Contains(err.Error(), "not plain text") {
			t.Errorf("%s: got %v", name, err)
		}
		if len(e.p.all()) != 0 || len(e.sink.Records()) != 0 || run.ID != "" {
			t.Errorf("%s: something was asked or recorded: %d calls, %d records", name, len(e.p.all()), len(e.sink.Records()))
		}
	}
	// Ids a person would choose are fine, spaces inside included.
	for _, id := range []string{"w-1", "Q4 external review", "run.2026-01-10T10:00:00Z", strings.Repeat("é", maxIDChars)} {
		e := newRunEnv(t)
		e.p.bind.WarrantID, e.p.bind.RunID = id, id
		run, err := e.enumerate(t.Context(), planOf("a.example.com"), runCfg())
		if err != nil {
			t.Errorf("%q: %v", id, err)
			continue
		}
		if _, err := DecodeRun(encoded(t, run)); err != nil {
			t.Errorf("%q: %v", id, err)
		}
	}
}

func TestAListOfDisagreementsIsCutSoTheRecordCanStillBeKept(t *testing.T) {
	// The log can disagree in more ways than a record has room to list. The record
	// of such a run is the one most worth keeping, so the list is cut, with the
	// number left out, and the run still validates.
	e := newRunEnv(t).aSite()
	var n int
	e.p.records = func(ctx context.Context, c call, err error) []authz.Entry {
		out := e.p.contract(ctx, c, err)
		for range 200 {
			n++
			out = append(out, e.p.entry(c, fmt.Sprintf("foreign-%03d", n), authz.OutcomeAllowed, ""))
		}
		return out
	}
	run, err := e.enumerate(t.Context(), planOf("a.example.com"), runCfg())
	if !errors.Is(err, ErrAuditMismatch) {
		t.Fatalf("got %v, want a mismatch", err)
	}
	for _, s := range []StepInfo{run.Liveness.StepInfo, run.Services.StepInfo, run.Web.StepInfo} {
		ps := s.Audit.Problems
		if len(ps) != maxProblems {
			t.Fatalf("step %s lists %d problems, want %d", s.Name, len(ps), maxProblems)
		}
		if last := ps[len(ps)-1]; !strings.HasPrefix(last, "and ") || !strings.HasSuffix(last, " more disagreements") {
			t.Errorf("step %s: the last problem is %q", s.Name, last)
		}
	}
	back, err := DecodeRun(encoded(t, run))
	if err != nil || back.Consistent() {
		t.Errorf("the record of a run the log disagrees with was refused or lost the disagreement: %v", err)
	}
}

func TestTheLongestDisagreementThatQuotesAnActionStillFits(t *testing.T) {
	// The text that quotes an action label is the longest a problem gets: the label
	// is cut at 300 characters and quoting can double it.
	e := newRunEnv(t).aSite()
	label := strings.Repeat(`"\`, 400)
	e.p.records = func(ctx context.Context, c call, err error) []authz.Entry {
		return append(e.p.contract(ctx, c, err), e.p.entry(c, label, authz.OutcomeAllowed, ""))
	}
	run, err := e.enumerate(t.Context(), planOf("a.example.com"), runCfg())
	if !errors.Is(err, ErrAuditMismatch) {
		t.Fatalf("got %v", err)
	}
	longest := 0
	for _, s := range []StepInfo{run.Liveness.StepInfo, run.Services.StepInfo, run.Web.StepInfo} {
		for _, p := range s.Audit.Problems {
			longest = max(longest, len([]rune(p)))
		}
	}
	if longest < 300 || longest > maxProblemChars {
		t.Errorf("the longest problem is %d characters: want over 300 and at most %d", longest, maxProblemChars)
	}
	if _, err := DecodeRun(encoded(t, run)); err != nil {
		t.Error(err)
	}
}

func TestEachWayToWriteARecordAnotherWayIsRefusedForItsOwnReason(t *testing.T) {
	good := string(encoded(t, richRun(t)))
	for name, tc := range map[string]struct{ bad, want string }{
		"an unknown key":            {strings.Replace(good, `{"id":`, `{"extra":1,"id":`, 1), "has a field that a record does not have"},
		"a second record":           {good + good, "there is more after the record"},
		"junk after the record":     {good + " x", "not valid JSON"},
		"a key twice":               {strings.Replace(good, `{"id":`, `{"id":"x","id":`, 1), "not written the way"},
		"a key in capitals":         {strings.Replace(good, `"warrant_id"`, `"WARRANT_ID"`, 1), "not written the way"},
		"keys in another order":     {`{"warrant_id":"w-1",` + strings.TrimPrefix(good, `{`), "not written the way"},
		"an empty record":           {"", "cut off or empty"},
		"a record cut off":          {good[:len(good)/2], "cut off"},
		"a value of the wrong kind": {strings.Replace(good, `"cut":0`, `"cut":"0"`, 1), "wrong kind"},
		"text that is not JSON":     {"not json", "not valid JSON"},
	} {
		if tc.bad == good {
			t.Errorf("%s: the edit changed nothing", name)
			continue
		}
		if _, err := DecodeRun([]byte(tc.bad)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want a refusal that says %q", name, err, tc.want)
		}
	}
}

func TestTheListOfDisagreementsIsCutExactlyAtTheLimitAndSaysHowManyWereLeftOut(t *testing.T) {
	// n actions the step never asks for each make one disagreement. Up to the limit
	// they are all listed; one past it, the last place says that two are not shown
	// (the one it replaced and the one past the limit).
	for _, tc := range []struct {
		foreign  int
		listed   int
		lastWord string
	}{
		{0, 0, ""},
		{maxProblems - 1, maxProblems - 1, ""},
		{maxProblems, maxProblems, ""},
		{maxProblems + 1, maxProblems, "and 2 more disagreements"},
		{maxProblems + 36, maxProblems, "and 37 more disagreements"},
		{500, maxProblems, "and 437 more disagreements"},
	} {
		log := authz.NewAuditLog(&authz.MemorySink{})
		for i := range tc.foreign {
			if _, err := log.Append(authz.Entry{
				WarrantID: "w", RunID: "r", Action: fmt.Sprintf("foreign-%04d", i), Target: "x",
				Tier: "active-safe", Outcome: authz.OutcomeAllowed,
			}); err != nil {
				t.Fatal(err)
			}
		}
		specs := []doorSpec{{doorResolve, transport.ActionResolve}}
		ac := reconcile(specs, ledgerCounts{}, [doorCount]int{}, log.RunTally("w", "r"))
		if len(ac.Problems) != tc.listed {
			t.Errorf("%d foreign actions: %d problems listed, want %d", tc.foreign, len(ac.Problems), tc.listed)
			continue
		}
		if tc.lastWord != "" && ac.Problems[len(ac.Problems)-1] != tc.lastWord {
			t.Errorf("%d foreign actions: the last place says %q, want %q", tc.foreign, ac.Problems[len(ac.Problems)-1], tc.lastWord)
		}
		if tc.lastWord == "" && tc.listed > 0 && strings.Contains(ac.Problems[len(ac.Problems)-1], "more disagreements") {
			t.Errorf("%d foreign actions: a list that fits was cut", tc.foreign)
		}
	}
}
