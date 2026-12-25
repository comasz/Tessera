package posture

import (
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/settings"
)

// checkedAt is the time the hand-written names below were checked.
var checkedAt = time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

func testCertConfig() CertConfig {
	s := settings.Default()
	return CertConfigFrom(s.Checks, s.Posture)
}

func newCertCheck(t testing.TB) *Certificates {
	t.Helper()
	c, err := NewCertificates(testCertConfig())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// goodTLS is a handshake with nothing to report at checkedAt: trusted, a chain of
// two, valid for a year, and a certificate for a.example.com and a wildcard.
func goodTLS() *enum.TLSInfo {
	return &enum.TLSInfo{
		Addr: addr("192.0.2.10"), Version: "TLS 1.3", CipherSuite: "TLS_AES_128_GCM_SHA256",
		ServerName: "a.example.com", Trusted: true, ChainLength: 2,
		Certificate: &enum.CertInfo{
			Subject: "a.example.com", Issuer: "Example CA",
			NotBefore: checkedAt.Add(-90 * day), NotAfter: checkedAt.Add(275 * day),
			Names: []string{"a.example.com", "*.apps.example.com"}, NamesTotal: 2,
		},
	}
}

// editTLS returns goodTLS changed by f.
func editTLS(f func(*enum.TLSInfo)) *enum.TLSInfo {
	t := goodTLS()
	f(t)
	return t
}

func openTLS(port int, t *enum.TLSInfo) enum.PortResult {
	return enum.PortResult{Port: port, State: enum.PortOpen, Service: &enum.Service{Addr: addr("192.0.2.10"), TLS: t}}
}

func svcRun(hosts ...enum.HostServices) enum.Run {
	return enum.Run{Services: enum.Step[enum.ServiceResult]{Result: enum.ServiceResult{Hosts: hosts}}}
}

func oneService(ports ...enum.PortResult) enum.Run {
	return svcRun(enum.HostServices{Name: "a.example.com", CheckedAt: checkedAt, Ports: ports})
}

func examineCerts(t testing.TB, run enum.Run) Outcome {
	t.Helper()
	out, err := newCertCheck(t).Examine(run)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestTheCertificateCheckDeclaresActiveSafeAndReadsOnlyTheServicesStep(t *testing.T) {
	d := newCertCheck(t).Declare()
	if d.Name != "certificates" || d.Tier != authz.TierActiveSafe || !reflect.DeepEqual(d.Needs, []enum.StepName{enum.StepServices}) {
		t.Fatalf("declaration %+v", d)
	}
	newRegistry(t, &fakeDecider{}, newCertCheck(t))
}

func TestTheCertificateCheckIsBuiltFromSettingsAndRefusesMissingLimits(t *testing.T) {
	s := settings.Default()
	if got, want := CertConfigFrom(s.Checks, s.Posture), (CertConfig{ExpiryWarnDays: 30, MaxEvidence: 8, MaxFactChars: 512}); got != want {
		t.Fatalf("config %+v, want %+v", got, want)
	}
	s.Checks.CertExpiryWarnDays, s.Posture.MaxEvidence, s.Posture.MaxFactChars = 7, 3, 40
	if got := CertConfigFrom(s.Checks, s.Posture); got != (CertConfig{ExpiryWarnDays: 7, MaxEvidence: 3, MaxFactChars: 40}) {
		t.Fatalf("config %+v", got)
	}
	if _, err := NewCertificates(CertConfig{}); err == nil {
		t.Error("the zero config was accepted")
	}
	for _, set := range []func(*CertConfig){
		func(c *CertConfig) { c.ExpiryWarnDays = 0 },
		func(c *CertConfig) { c.ExpiryWarnDays = -1 },
		func(c *CertConfig) { c.ExpiryWarnDays = settings.MaxCertWarnDays + 1 },
		func(c *CertConfig) { c.MaxEvidence = 0 },
		func(c *CertConfig) { c.MaxFactChars = 15 },
	} {
		c := testCertConfig()
		set(&c)
		if _, err := NewCertificates(c); err == nil {
			t.Errorf("config %+v was accepted", c)
		}
	}
	// The ends of the range are accepted.
	for _, days := range []int{1, settings.MaxCertWarnDays} {
		c := testCertConfig()
		c.ExpiryWarnDays = days
		if _, err := NewCertificates(c); err != nil {
			t.Errorf("%d days: %v", days, err)
		}
	}
}

func TestACertificateWithNothingToReportIsExaminedAndSaysNothing(t *testing.T) {
	out := examineCerts(t, oneService(openTLS(443, goodTLS())))
	if len(out.Notes) != 0 || out.Examined != 1 || out.Unreached != 0 {
		t.Fatalf("%+v", out)
	}
}

func TestEachProblemOfACertificateIsReportedOnceWithTheFactThatShowsIt(t *testing.T) {
	cases := []struct {
		name  string
		tls   *enum.TLSInfo
		title string
		fact  Fact // the first fact of the note
	}{
		{"expired", editTLS(func(t *enum.TLSInfo) { t.Certificate.NotAfter = checkedAt.Add(-3*day - time.Hour) }),
			"The certificate has expired", Fact{enum.StepServices, "Not after", "2026-12-21T09:00:00Z"}},
		{"expires within the window", editTLS(func(t *enum.TLSInfo) { t.Certificate.NotAfter = checkedAt.Add(10*day + time.Hour) }),
			"The certificate expires soon", Fact{enum.StepServices, "Not after", "2027-01-03T11:00:00Z"}},
		{"not valid yet", editTLS(func(t *enum.TLSInfo) { t.Certificate.NotBefore = checkedAt.Add(2*day + time.Hour) }),
			"The certificate is not valid yet", Fact{enum.StepServices, "Not before", "2026-12-26T11:00:00Z"}},
		{"not trusted", editTLS(func(t *enum.TLSInfo) { t.Trusted, t.Problem = false, "unknown authority" }),
			"The certificate is not trusted", Fact{enum.StepServices, "Reason", "unknown authority"}},
		{"no reason given", editTLS(func(t *enum.TLSInfo) { t.Trusted = false }),
			"The certificate is not trusted", Fact{enum.StepServices, "Reason", "none given"}},
		{"self-signed", editTLS(func(t *enum.TLSInfo) {
			t.Trusted, t.Problem, t.ChainLength = false, "unknown authority", 1
			t.Certificate.Issuer = t.Certificate.Subject
		}), "The certificate looks self-signed", Fact{enum.StepServices, "Reason", "unknown authority"}},
		{"leaf only", editTLS(func(t *enum.TLSInfo) { t.Trusted, t.Problem, t.ChainLength = false, "unknown authority", 1 }),
			"The server sent only its own certificate", Fact{enum.StepServices, "Chain length", "1"}},
		{"wrong name", editTLS(func(t *enum.TLSInfo) { t.Certificate.Names, t.Certificate.NamesTotal = []string{"www.example.com"}, 1 }),
			"The certificate does not cover this name", Fact{enum.StepServices, "Name asked", "a.example.com"}},
		{"no names", editTLS(func(t *enum.TLSInfo) { t.Certificate.Names, t.Certificate.NamesTotal = nil, 0 }),
			"The certificate does not cover this name", Fact{enum.StepServices, "Name asked", "a.example.com"}},
		{"names cut", editTLS(func(t *enum.TLSInfo) { t.Certificate.Names, t.Certificate.NamesTotal = []string{"www.example.com"}, 40 }),
			"The names of the certificate could not all be judged", Fact{enum.StepServices, "Name asked", "a.example.com"}},
		{"no certificate", editTLS(func(t *enum.TLSInfo) { t.Certificate = nil }),
			"The handshake showed no certificate", Fact{enum.StepServices, "Chain length", "2"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := examineCerts(t, oneService(openTLS(443, c.tls)))
			var got []Note
			for _, n := range out.Notes {
				if n.Title == c.title {
					got = append(got, n)
				}
			}
			if len(got) != 1 {
				t.Fatalf("want one %q, got %s", c.title, noteTitles(out))
			}
			n := got[0]
			if n.Name != "a.example.com" || n.Port != 443 || n.Detail == "" || n.Evidence[0] != c.fact {
				t.Errorf("note %+v", n)
			}
		})
	}
}

func noteTitles(out Outcome) string {
	var ts []string
	for _, n := range out.Notes {
		ts = append(ts, n.Title)
	}
	slices.Sort(ts)
	return strings.Join(ts, " | ")
}

func TestOnlyTheProblemThatIsThereIsReported(t *testing.T) {
	// One problem each, and not the neighbours: a tidy certificate near its end says
	// nothing about trust, a self-signed one says nothing about its length.
	cases := []struct {
		name string
		tls  *enum.TLSInfo
		want string
	}{
		{"soon only", editTLS(func(t *enum.TLSInfo) { t.Certificate.NotAfter = checkedAt.Add(5 * day) }), "The certificate expires soon"},
		{"expired only", editTLS(func(t *enum.TLSInfo) { t.Certificate.NotAfter = checkedAt.Add(-day) }), "The certificate has expired"},
		{"untrusted with a two-long chain", editTLS(func(t *enum.TLSInfo) { t.Trusted, t.Problem = false, "expired" }), "The certificate is not trusted"},
		{"a trusted chain of one is not a defect", editTLS(func(t *enum.TLSInfo) { t.ChainLength = 1 }), ""},
		{"an untrusted self-signed leaf is not also 'only its own'", editTLS(func(t *enum.TLSInfo) {
			t.Trusted, t.ChainLength = false, 1
			t.Certificate.Issuer = t.Certificate.Subject
		}), "The certificate is not trusted | The certificate looks self-signed"},
		{"no subject is not self-signed", editTLS(func(t *enum.TLSInfo) {
			t.Trusted, t.ChainLength = false, 1
			t.Certificate.Subject, t.Certificate.Issuer = "", ""
		}), "The certificate is not trusted | The server sent only its own certificate"},
		{"a chain of none with a certificate is not called a chain of one", editTLS(func(t *enum.TLSInfo) { t.Trusted, t.ChainLength = false, 0 }),
			"The certificate is not trusted"},
		{"an untrusted chain with no certificate", editTLS(func(t *enum.TLSInfo) { t.Trusted, t.Certificate = false, nil }),
			"The certificate is not trusted | The handshake showed no certificate"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := noteTitles(examineCerts(t, oneService(openTLS(443, c.tls)))); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestTheEdgesOfTheWarningWindowAreInclusiveAtTheEndAndExpiryIsAtTheSecond(t *testing.T) {
	end := func(d time.Duration) string {
		t.Helper()
		return noteTitles(examineCerts(t, oneService(openTLS(443, editTLS(func(x *enum.TLSInfo) { x.Certificate.NotAfter = checkedAt.Add(d) })))))
	}
	for _, c := range []struct {
		left time.Duration
		want string
	}{
		{30*day + time.Nanosecond, ""},
		{30 * day, "The certificate expires soon"},
		{time.Nanosecond, "The certificate expires soon"},
		{0, "The certificate has expired"},
		{-time.Nanosecond, "The certificate has expired"},
	} {
		if got := end(c.left); got != c.want {
			t.Errorf("%v left: %q, want %q", c.left, got, c.want)
		}
	}
	// A start that is exactly the time of the check is valid.
	at := func(d time.Duration) string {
		return noteTitles(examineCerts(t, oneService(openTLS(443, editTLS(func(x *enum.TLSInfo) { x.Certificate.NotBefore = checkedAt.Add(d) })))))
	}
	if got := at(0); got != "" {
		t.Errorf("starting now: %q", got)
	}
	if got := at(time.Nanosecond); got != "The certificate is not valid yet" {
		t.Errorf("starting after: %q", got)
	}
}

func TestTheWarningWindowIsTheSettingAndTheNoteNamesIt(t *testing.T) {
	run := oneService(openTLS(443, editTLS(func(x *enum.TLSInfo) { x.Certificate.NotAfter = checkedAt.Add(8 * day) })))
	cfg := testCertConfig()
	cfg.ExpiryWarnDays = 7
	c, _ := NewCertificates(cfg)
	if out, _ := c.Examine(run); len(out.Notes) != 0 {
		t.Errorf("window of 7: %s", noteTitles(out))
	}
	cfg.ExpiryWarnDays = 8
	c, _ = NewCertificates(cfg)
	out, _ := c.Examine(run)
	if len(out.Notes) != 1 || !strings.Contains(out.Notes[0].Detail, "8 days") {
		t.Fatalf("window of 8: %+v", out.Notes)
	}
	want := []Fact{{enum.StepServices, "Not after", "2027-01-01T10:00:00Z"}, {enum.StepServices, "Days left", "8"}, {enum.StepServices, "Warning window (days)", "8"}}
	if !slices.Equal(out.Notes[0].Evidence[:3], want) {
		t.Errorf("evidence %+v", out.Notes[0].Evidence)
	}
	// The biggest window cannot overflow the sum.
	cfg.ExpiryWarnDays = settings.MaxCertWarnDays
	c, _ = NewCertificates(cfg)
	far := oneService(openTLS(443, editTLS(func(x *enum.TLSInfo) { x.Certificate.NotAfter = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC) })))
	if out, _ := c.Examine(far); len(out.Notes) != 0 {
		t.Errorf("a certificate to the year 9999: %s", noteTitles(out))
	}
}

func TestDaysAreCountedInWholeDaysAndASmallerRemainderIsSaidSo(t *testing.T) {
	for _, c := range []struct {
		d    time.Duration
		want string
	}{{0, "less than 1"}, {day - time.Nanosecond, "less than 1"}, {day, "1"}, {2*day - 1, "1"}, {45*day + time.Hour, "45"}} {
		if got := daysText(c.d); got != c.want {
			t.Errorf("%v: %q, want %q", c.d, got, c.want)
		}
	}
	out := examineCerts(t, oneService(openTLS(443, editTLS(func(x *enum.TLSInfo) { x.Certificate.NotAfter = checkedAt.Add(-3*day - time.Hour) }))))
	if out.Notes[0].Evidence[1] != (Fact{enum.StepServices, "Days since expiry", "3"}) {
		t.Errorf("evidence %+v", out.Notes[0].Evidence)
	}
	out = examineCerts(t, oneService(openTLS(443, editTLS(func(x *enum.TLSInfo) { x.Certificate.NotBefore = checkedAt.Add(2*day + time.Hour) }))))
	if out.Notes[0].Evidence[1] != (Fact{enum.StepServices, "Days until valid", "2"}) {
		t.Errorf("evidence %+v", out.Notes[0].Evidence)
	}
}

func TestTimeIsMeasuredFromTheRecordAndNeverFromAClock(t *testing.T) {
	soon := editTLS(func(x *enum.TLSInfo) { x.Certificate.NotAfter = checkedAt.Add(5 * day) })
	// The name's own time wins; the step's end time stands in when it is missing.
	run := oneService(openTLS(443, soon))
	run.Services.EndedAt = checkedAt.Add(100 * day)
	if got := noteTitles(examineCerts(t, run)); got != "The certificate expires soon" {
		t.Errorf("own time: %q", got)
	}
	run.Services.Result.Hosts[0].CheckedAt = time.Time{}
	if got := noteTitles(examineCerts(t, run)); got != "The certificate has expired" {
		t.Errorf("step time: %q", got)
	}
	// With neither, the dates are not guessed at: one note says so, with the dates.
	run.Services.EndedAt = time.Time{}
	out := examineCerts(t, run)
	if len(out.Notes) != 1 || out.Notes[0].Title != "The dates of the certificate could not be judged" || len(out.Notes[0].Evidence) < 2 {
		t.Fatalf("no time: %+v", out.Notes)
	}
	for _, f := range out.Notes[0].Evidence {
		if f.Label == "Checked at" {
			t.Errorf("a time that does not exist was quoted: %+v", f)
		}
	}
	// And a check is the same on any day: nothing it returns depends on the day it runs.
	a, b := examineCerts(t, oneService(openTLS(443, soon))), examineCerts(t, oneService(openTLS(443, soon)))
	if !reflect.DeepEqual(a, b) {
		t.Error("two runs of the same record differ")
	}
}

func TestOnlyOpenPortsAreCountedAndOnlyOnesWithAHandshakeAreExamined(t *testing.T) {
	run := oneService(
		openTLS(443, goodTLS()),
		enum.PortResult{Port: 22, State: enum.PortOpen, Service: &enum.Service{Addr: addr("192.0.2.10"), Banner: "SSH-2.0-example", BannerBytes: 17}},
		enum.PortResult{Port: 80, State: enum.PortOpen, Service: &enum.Service{Addr: addr("192.0.2.10")}},
		enum.PortResult{Port: 8443, State: enum.PortOpen, Why: "the handshake did not complete"},
		enum.PortResult{Port: 25, State: enum.PortNoAnswer},
		enum.PortResult{Port: 21, State: enum.PortRefused},
		enum.PortResult{Port: 23, State: enum.PortFailed},
		enum.PortResult{Port: 110, State: enum.PortNotChecked},
	)
	out := examineCerts(t, run)
	if out.Examined != 1 || out.Unreached != 3 || len(out.Notes) != 0 {
		t.Fatalf("%+v", out)
	}
}

func TestEveryPortOfEveryNameIsJudgedOnItsOwnAndNoteIsAboutThatPort(t *testing.T) {
	bad := editTLS(func(x *enum.TLSInfo) { x.Trusted, x.Problem = false, "unknown authority" })
	run := svcRun(
		enum.HostServices{Name: "a.example.com", CheckedAt: checkedAt, Ports: []enum.PortResult{openTLS(443, bad), openTLS(8443, goodTLS())}},
		enum.HostServices{Name: "b.example.com", CheckedAt: checkedAt, Ports: []enum.PortResult{
			openTLS(443, editTLS(func(x *enum.TLSInfo) { x.ServerName = "b.example.com" })),
			openTLS(993, editTLS(func(x *enum.TLSInfo) { x.ServerName = "b.example.com"; x.Certificate.NotAfter = checkedAt.Add(day) }))}},
	)
	out := examineCerts(t, run)
	var got []string
	for _, n := range out.Notes {
		got = append(got, n.Name+":"+strconv.Itoa(n.Port)+" "+n.Title)
	}
	slices.Sort(got)
	// b.example.com is not on the certificate of a.example.com (a wildcard for
	// apps.example.com does not cover it) so both of its handshakes say so.
	want := []string{
		"a.example.com:443 The certificate is not trusted",
		"b.example.com:443 The certificate does not cover this name",
		"b.example.com:993 The certificate does not cover this name",
		"b.example.com:993 The certificate expires soon",
	}
	if !slices.Equal(got, want) || out.Examined != 4 {
		t.Errorf("got\n%s\nwant\n%s\nexamined %d", strings.Join(got, "\n"), strings.Join(want, "\n"), out.Examined)
	}
}

func TestANameIsMatchedTheWayABrowserMatchesIt(t *testing.T) {
	for _, c := range []struct {
		pattern, host string
		want          bool
	}{
		{"a.example.com", "a.example.com", true},
		{"A.Example.COM", "a.example.com", true},
		{"a.example.com", "A.EXAMPLE.COM", true},
		{"a.example.com.", "a.example.com", true},
		{"a.example.com", "a.example.com.", true},
		{"a.example.com", "b.example.com", false},
		{"example.com", "a.example.com", false},
		{"a.example.com", "example.com", false},
		{"*.example.com", "a.example.com", true},
		{"*.EXAMPLE.com", "A.example.com", true},
		{"*.example.com", "example.com", false},
		{"*.example.com", "a.b.example.com", false},
		{"*.example.com", ".example.com", false},
		{"*.example.com", "aexample.com", false},
		{"*.example.com", "a.example.org", false},
		{"*.com", "example.com", false},
		{"*.", "a.", false},
		{"*", "a", false},
		{"*", "example.com", false},
		{"*.*.example.com", "a.b.example.com", false},
		{"a.*.example.com", "a.b.example.com", false},
		{"w*.example.com", "www.example.com", false},
		{"*.example.com", "*.example.com", false},
		{"*", "*", false},
		{"*a.example.com", "*a.example.com", false},
		{"*..example.com", "a..example.com", false},
		{"*.a..example.com", "x.a..example.com", false},
		{"*.example.com", "", false},
		{"", "a.example.com", false},
		{"", "", false},
		{".", ".", false},
	} {
		if got := nameMatches(c.pattern, c.host); got != c.want {
			t.Errorf("nameMatches(%q, %q) = %v, want %v", c.pattern, c.host, got, c.want)
		}
	}
}

func TestAWildcardOnTheCertificateCoversTheNameAskedFor(t *testing.T) {
	covered := func(asked string, names ...string) bool {
		x := editTLS(func(t *enum.TLSInfo) {
			t.ServerName, t.Certificate.Names, t.Certificate.NamesTotal = asked, names, len(names)
		})
		run := svcRun(enum.HostServices{Name: asked, CheckedAt: checkedAt, Ports: []enum.PortResult{openTLS(443, x)}})
		return len(examineCerts(t, run).Notes) == 0
	}
	if !covered("a.example.com", "*.example.com") || !covered("a.example.com", "x.example.com", "A.Example.com") {
		t.Error("a covered name was reported")
	}
	if covered("a.b.example.com", "*.example.com") || covered("a.example.com", "*.com") {
		t.Error("a name that is not covered was not reported")
	}
}

func TestNoNameIsJudgedWhenTheNameAskedForIsAnAddressOrNotSent(t *testing.T) {
	for _, asked := range []string{"", "192.0.2.10", "2001:db8::1"} {
		x := editTLS(func(t *enum.TLSInfo) { t.ServerName, t.Certificate.Names, t.Certificate.NamesTotal = asked, nil, 0 })
		run := svcRun(enum.HostServices{Name: "a.example.com", CheckedAt: checkedAt, Ports: []enum.PortResult{openTLS(443, x)}})
		if out := examineCerts(t, run); len(out.Notes) != 0 || out.Examined != 1 {
			t.Errorf("asked %q: %+v", asked, out)
		}
	}
}

func TestACutListOfNamesIsNotCalledAMismatchWhenTheNameIsAmongThoseKept(t *testing.T) {
	x := editTLS(func(t *enum.TLSInfo) {
		t.Certificate.Names, t.Certificate.NamesTotal = []string{"a.example.com", "b.example.com"}, 99
	})
	if out := examineCerts(t, oneService(openTLS(443, x))); len(out.Notes) != 0 {
		t.Errorf("%s", noteTitles(out))
	}
}

func TestEveryCertificateNoteCitesTheServicesStepAndTheFactsThatSayWhoAndWhen(t *testing.T) {
	x := editTLS(func(t *enum.TLSInfo) { t.Certificate.NotAfter = checkedAt.Add(-day) })
	out := examineCerts(t, oneService(openTLS(443, x)))
	if len(out.Notes) != 1 {
		t.Fatal(noteTitles(out))
	}
	want := []Fact{
		{enum.StepServices, "Not after", "2026-12-23T10:00:00Z"},
		{enum.StepServices, "Days since expiry", "1"},
		{enum.StepServices, "Subject", "a.example.com"},
		{enum.StepServices, "Issuer", "Example CA"},
		{enum.StepServices, "Checked at", "2026-12-24T10:00:00Z"},
	}
	if !slices.Equal(out.Notes[0].Evidence, want) {
		t.Errorf("evidence %+v", out.Notes[0].Evidence)
	}
}

func TestTheCertificateCheckKeepsInsideTheLimitsTheRegistryHoldsANoteTo(t *testing.T) {
	long := strings.Repeat("x", 3000)
	x := editTLS(func(t *enum.TLSInfo) {
		t.Trusted, t.Problem, t.ChainLength = false, long, 1
		t.Certificate.Subject, t.Certificate.Issuer = long, long+"y"
		t.Certificate.NotAfter = checkedAt.Add(-day)
		t.Certificate.NotBefore = checkedAt.Add(day)
		t.Certificate.Names, t.Certificate.NamesTotal = []string{long, long}, 3
	})
	run := oneService(openTLS(443, x))
	for _, lim := range []struct{ evidence, chars int }{{1, 16}, {2, 16}, {8, 16}, {8, 512}, {32, 4096}} {
		cfg := testCertConfig()
		cfg.MaxEvidence, cfg.MaxFactChars = lim.evidence, lim.chars
		c, err := NewCertificates(cfg)
		if err != nil {
			t.Fatal(err)
		}
		out, err := c.Examine(run)
		if err != nil || len(out.Notes) < 4 {
			t.Fatalf("%+v %v %d", lim, err, len(out.Notes))
		}
		sawCut := false
		for _, n := range out.Notes {
			if len(n.Evidence) == 0 || len(n.Evidence) > lim.evidence {
				t.Errorf("%+v: %q cites %d facts", lim, n.Title, len(n.Evidence))
			}
			for _, f := range n.Evidence {
				sawCut = sawCut || strings.HasSuffix(f.Value, "...")
			}
		}
		if lim.chars < 4096 && !sawCut {
			t.Errorf("%+v: no fact was cut", lim)
		}
		lims := Limits{MaxObservations: 1000, MaxEvidence: lim.evidence, MaxFactChars: lim.chars}
		if _, _, err := accept(c.Declare(), lims, run, out); err != nil {
			t.Errorf("%+v: the registry refused the output: %v", lim, err)
		}
	}
}

func TestTheCertificateCheckDoesNotChangeTheRunItReads(t *testing.T) {
	run := oneService(openTLS(443, editTLS(func(x *enum.TLSInfo) { x.Trusted, x.Certificate.NotAfter = false, checkedAt.Add(-day) })))
	before := run.Clone()
	out := examineCerts(t, run)
	if !reflect.DeepEqual(before, run) {
		t.Error("the run was changed")
	}
	for i := range out.Notes {
		for j := range out.Notes[i].Evidence {
			out.Notes[i].Evidence[j].Value = "changed"
		}
	}
	if !reflect.DeepEqual(before, run) {
		t.Error("editing the output changed the run")
	}
}

func TestTheSameNoteIsNeverReturnedTwiceForOnePortOfOneName(t *testing.T) {
	bad := editTLS(func(x *enum.TLSInfo) { x.Trusted = false })
	out := examineCerts(t, oneService(openTLS(443, bad), openTLS(443, bad)))
	seen := map[string]bool{}
	for _, n := range out.Notes {
		if seen[n.Title] {
			t.Errorf("%q twice", n.Title)
		}
		seen[n.Title] = true
	}
	if len(out.Notes) == 0 || out.Examined != 2 {
		t.Errorf("%+v", out)
	}
}

func TestTheCertificateCheckRunsInTheRegistryOverARunWithTheCounts(t *testing.T) {
	d := &fakeDecider{}
	r := newRegistry(t, d, newCertCheck(t))
	rep, err := r.Run(t.Context(), sampleRun(t))
	if err != nil || states(rep) != "certificates=ran" {
		t.Fatalf("%v %s", err, states(rep))
	}
	res := rep.Results[0]
	// a:443 completed a handshake; b:80 and b:22 are open without one.
	if res.Examined != 1 || res.Unreached != 2 || res.Cut != 0 {
		t.Errorf("counts %+v", res)
	}
	// The fixture's certificate ends 1000 minutes after the start of the day, well
	// inside the 30 day warning window, and covers a.example.com.
	if len(res.Observations) != 1 || res.Observations[0].Title != "The certificate expires soon" ||
		res.Observations[0].Name != "a.example.com" || res.Observations[0].Port != 443 ||
		res.Observations[0].Check != CertificatesName || res.Observations[0].Tier != authz.TierActiveSafe {
		t.Errorf("observations %+v", res.Observations)
	}
	if reqs := d.requests(); len(reqs) != 1 || reqs[0].Check != CertificatesName || reqs[0].Tier != authz.TierActiveSafe {
		t.Errorf("decisions %+v", reqs)
	}
}

func TestTheCertificateCheckLeavesOneRecordInTheRealLogAndIsSkippedWithoutServices(t *testing.T) {
	w := newWorld(t, authz.TierActiveSafe)
	r := w.registry(t, newCertCheck(t))
	rep, err := r.Run(t.Context(), sampleRun(t))
	if err != nil || states(rep) != "certificates=ran" {
		t.Fatalf("%v %s", err, states(rep))
	}
	recs := w.records(t)
	if len(recs) != 1 || recs[0].Target != "certificates" || recs[0].Detail != "reads services of a run of 4 names" || recs[0].Tier != "active-safe" {
		t.Fatalf("records %+v", recs)
	}
	run := sampleRun(t)
	run.Services = enum.Step[enum.ServiceResult]{StepInfo: enum.StepInfo{Name: enum.StepServices, State: enum.StepOff}}
	run.Records -= 8
	rep, err = r.Run(t.Context(), run)
	if err != nil || states(rep) != "certificates=skipped" || len(w.records(t)) != 1 {
		t.Fatalf("%v %s %d", err, states(rep), len(w.records(t)))
	}
}

func TestTheCertificateCheckIsRefusedByAWarrantBelowActiveSafe(t *testing.T) {
	w := newWorld(t, authz.TierPassive)
	rep, err := w.registry(t, newCertCheck(t)).Run(t.Context(), sampleRun(t))
	if err != nil || states(rep) != "certificates=refused" {
		t.Fatalf("%v %s", err, states(rep))
	}
}

func TestBothChecksRunTogetherAndEachLeavesItsOwnRecord(t *testing.T) {
	w := newWorld(t, authz.TierActiveSafe)
	rep, err := w.registry(t, newHeaderCheck(t), newCertCheck(t)).Run(t.Context(), sampleRun(t))
	if err != nil || states(rep) != "certificates=ran security-headers=ran" && states(rep) != "security-headers=ran certificates=ran" {
		t.Fatalf("%v %s", err, states(rep))
	}
	if recs := w.records(t); len(recs) != 2 {
		t.Fatalf("records %+v", recs)
	}
}
