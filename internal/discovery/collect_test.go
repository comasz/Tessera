package discovery

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

// fakeAsker stands in for the transport: it answers from memory and records
// which source it was asked about.
type fakeAsker struct {
	subject string
	answer  *transport.SourceAnswer
	err     error
	asked   []string
}

func (f *fakeAsker) Subject() string { return f.subject }

func (f *fakeAsker) Fetch(_ context.Context, name string) (*transport.SourceAnswer, error) {
	f.asked = append(f.asked, name)
	return f.answer, f.err
}

func ctAnswer(body string, truncated bool) *transport.SourceAnswer {
	return &transport.SourceAnswer{Source: settings.SourceCertificateTransparency, Body: []byte(body), Truncated: truncated}
}

func TestTheCandidateSourceIsTheSettingsName(t *testing.T) {
	if string(SourceCT) != settings.SourceCertificateTransparency {
		t.Errorf("SourceCT = %q, settings name = %q", SourceCT, settings.SourceCertificateTransparency)
	}
}

func TestCollectCTAsksTheCTSourceAndParsesTheAnswer(t *testing.T) {
	a := &fakeAsker{subject: "example.com", answer: ctAnswer(`[
		{"name_value":"www.example.com\nmail.example.com","issuer_name":"C=XX, O=Example CA"},
		{"name_value":"www.example.org"}]`, false)}
	res, err := CollectCT(t.Context(), a, testLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.asked) != 1 || a.asked[0] != settings.SourceCertificateTransparency {
		t.Fatalf("asked %v", a.asked)
	}
	var names []string
	for _, c := range res.Candidates {
		names = append(names, c.Name)
		if c.Status != StatusUnverified || c.Source != SourceCT {
			t.Errorf("candidate %+v", c)
		}
	}
	if got := strings.Join(names, ","); got != "mail.example.com,www.example.com" {
		t.Errorf("names = %s", got)
	}
	if res.Skipped.Outside != 1 || res.Truncated {
		t.Errorf("result = %+v", res)
	}
}

func TestTheSubjectComesFromTheAskerNotFromTheCaller(t *testing.T) {
	// The answer names a host under another domain than the one the asker is
	// bound to; it is outside, whatever else the caller might have meant.
	a := &fakeAsker{subject: "example.com", answer: ctAnswer(`[{"name_value":"a.example.net"}]`, false)}
	res, err := CollectCT(t.Context(), a, testLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Candidates) != 0 || res.Skipped.Outside != 1 {
		t.Errorf("result = %+v", res)
	}
}

func TestACutAnswerMarksTheResultTruncated(t *testing.T) {
	// The transport cut the body after a whole record: the JSON still ends
	// early, and the flag the transport raised is carried over either way.
	a := &fakeAsker{subject: "example.com", answer: ctAnswer(`[{"name_value":"www.example.com"},`, true)}
	res, err := CollectCT(t.Context(), a, testLimits)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Truncated || len(res.Candidates) != 1 {
		t.Errorf("result = %+v", res)
	}

	// A flag raised on a body that parses whole still shows.
	a.answer = ctAnswer(`[{"name_value":"www.example.com"}]`, true)
	res, err = CollectCT(t.Context(), a, testLimits)
	if err != nil || !res.Truncated {
		t.Errorf("result = %+v, err = %v", res, err)
	}
}

func TestARefusalIsPassedOnAndNothingIsParsed(t *testing.T) {
	refused := errors.Join(transport.ErrRefused, errors.New("the warrant has ended"))
	a := &fakeAsker{subject: "example.com", err: refused, answer: ctAnswer(`[{"name_value":"www.example.com"}]`, false)}
	res, err := CollectCT(t.Context(), a, testLimits)
	if !errors.Is(err, transport.ErrRefused) {
		t.Fatalf("err = %v", err)
	}
	if len(res.Candidates) != 0 {
		t.Errorf("candidates from a refused lookup: %+v", res)
	}
}

func TestAnswersThatCannotBeUsedAreErrors(t *testing.T) {
	cases := map[string]*transport.SourceAnswer{
		"no answer":          nil,
		"another source":     {Source: "passive-dns", Body: []byte(`[]`)},
		"not a list":         ctAnswer(`{"name_value":"www.example.com"}`, false),
		"an empty body":      ctAnswer(``, false),
		"a page of markup":   ctAnswer(`<html>Too many requests</html>`, false),
		"a cut empty answer": ctAnswer(``, true),
	}
	for name, ans := range cases {
		t.Run(name, func(t *testing.T) {
			a := &fakeAsker{subject: "example.com", answer: ans}
			res, err := CollectCT(t.Context(), a, testLimits)
			if err == nil {
				t.Fatalf("no error; result = %+v", res)
			}
			if len(res.Candidates) != 0 {
				t.Errorf("candidates alongside an error: %+v", res)
			}
		})
	}
}

func TestInvalidLimitsAreRefused(t *testing.T) {
	a := &fakeAsker{subject: "example.com", answer: ctAnswer(`[]`, false)}
	if _, err := CollectCT(t.Context(), a, Limits{}); err == nil {
		t.Error("zero limits were accepted")
	}
}

func TestLimitsComeFromTheSettings(t *testing.T) {
	d := settings.Default().Discovery
	lim := LimitsFrom(d)
	if lim.MaxRecords != d.MaxRecords || lim.MaxCandidates != d.MaxCandidates || lim.MaxRecords < 1 {
		t.Errorf("limits = %+v for %+v", lim, d)
	}
}

func pdnsAnswer(body string, truncated bool) *transport.SourceAnswer {
	return &transport.SourceAnswer{Source: settings.SourcePassiveDNS, Body: []byte(body), Truncated: truncated}
}

func TestThePassiveDNSCandidateSourceIsTheSettingsName(t *testing.T) {
	if string(SourcePassiveDNS) != settings.SourcePassiveDNS {
		t.Errorf("SourcePassiveDNS = %q, settings name = %q", SourcePassiveDNS, settings.SourcePassiveDNS)
	}
}

func TestCollectPassiveDNSAsksThePassiveDNSSourceAndParsesTheAnswer(t *testing.T) {
	a := &fakeAsker{subject: "example.com", answer: pdnsAnswer(
		`{"rrname":"www.example.com.","rrtype":"A","rdata":"192.0.2.10","time_first":1704067200,"time_last":1706745600}
{"rrname":"example.com.","rrtype":"MX","rdata":"10 mail.example.com.","time_first":1704067200,"time_last":1704067200}
{"rrname":"example.com.","rrtype":"MX","rdata":"20 relay.example.org.","time_first":1704067200,"time_last":1704067200}
{"rrname":"www.example.org.","rrtype":"A","rdata":"192.0.2.11"}
`, false)}
	res, err := CollectPassiveDNS(t.Context(), a, testLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.asked) != 1 || a.asked[0] != settings.SourcePassiveDNS {
		t.Fatalf("asked %v", a.asked)
	}
	var names []string
	for _, c := range res.Candidates {
		names = append(names, c.Name)
		if c.Status != StatusUnverified || c.Source != SourcePassiveDNS {
			t.Errorf("candidate %+v", c)
		}
	}
	// The owner of the A record and the target of the first MX record are
	// candidates. The address is not kept, the relay under another domain is not
	// at or below the subject, and the record of another domain is outside.
	if got := strings.Join(names, ","); got != "mail.example.com,www.example.com" {
		t.Errorf("names = %s", got)
	}
	if res.Skipped.Outside != 2 || res.Truncated {
		t.Errorf("result = %+v", res)
	}
	for _, c := range res.Candidates {
		if strings.Contains(c.Name, "192.0.2") || strings.Contains(strings.Join(c.DNS.Roles, " "), "192.0.2") {
			t.Errorf("an address was kept: %+v", c)
		}
	}
}

func TestEachCollectorAsksItsOwnSourceAndOnlyAcceptsItsAnswer(t *testing.T) {
	collectors := map[string]struct {
		collect func(context.Context, Asker, Limits) (Result, error)
		source  string
		other   string
		body    string
	}{
		"certificate transparency": {CollectCT, settings.SourceCertificateTransparency, settings.SourcePassiveDNS, `[{"name_value":"www.example.com"}]`},
		"passive dns":              {CollectPassiveDNS, settings.SourcePassiveDNS, settings.SourceCertificateTransparency, `{"rrname":"www.example.com.","rrtype":"A","rdata":"192.0.2.10"}`},
		"public records":           {CollectPublicRecords, settings.SourcePublicRecords, settings.SourcePassiveDNS, rdapApexOnly},
	}
	for name, c := range collectors {
		t.Run(name, func(t *testing.T) {
			a := &fakeAsker{subject: "example.com", answer: &transport.SourceAnswer{Source: c.source, Body: []byte(c.body)}}
			if res, err := c.collect(t.Context(), a, testLimits); err != nil || len(res.Candidates) != 1 {
				t.Fatalf("result = %+v, err = %v", res, err)
			}
			if len(a.asked) != 1 || a.asked[0] != c.source {
				t.Fatalf("asked %v, want only %s", a.asked, c.source)
			}

			// An answer that says it comes from the other source is not read, even
			// though its body would parse.
			a = &fakeAsker{subject: "example.com", answer: &transport.SourceAnswer{Source: c.other, Body: []byte(c.body)}}
			res, err := c.collect(t.Context(), a, testLimits)
			if err == nil || len(res.Candidates) != 0 {
				t.Fatalf("an answer from %s was taken: %+v, err = %v", c.other, res, err)
			}
		})
	}
}

func TestEachCollectorRefusesTheOtherKindOfAnswer(t *testing.T) {
	// A source that answers in the wrong form, or an error page, must not look
	// like "nothing found".
	ct := `[{"name_value":"www.example.com"}]`
	pdns := `{"rrname":"www.example.com.","rrtype":"A","rdata":"192.0.2.10"}` + "\n"
	for name, c := range map[string]struct {
		got    func(context.Context, Asker, Limits) (Result, error)
		answer *transport.SourceAnswer
	}{
		"passive dns given a list of certificates": {CollectPassiveDNS, pdnsAnswer(ct, false)},
		"passive dns given a page of markup":       {CollectPassiveDNS, pdnsAnswer(`<html>Too many requests</html>`, false)},
		"passive dns given a JSON error":           {CollectPassiveDNS, pdnsAnswer(`{"error":"rate limited"}`, false)},
		"passive dns given plain text":             {CollectPassiveDNS, pdnsAnswer("rate limited\ntry later\n", false)},
		"passive dns given no answer":              {CollectPassiveDNS, nil},
		"certificates given passive dns records":   {CollectCT, ctAnswer(pdns, false)},
		"passive dns given a registration record":  {CollectPassiveDNS, pdnsAnswer(rdapSmall, false)},
		"certificates given a registration record": {CollectCT, ctAnswer(rdapSmall, false)},
		"a record given a list of certificates":    {CollectPublicRecords, rdapAnswer(ct, false)},
		"a record given passive dns records":       {CollectPublicRecords, rdapAnswer(pdns, false)},
		"a record given a page of markup":          {CollectPublicRecords, rdapAnswer(`<html>Too many requests</html>`, false)},
		"a record given a JSON error":              {CollectPublicRecords, rdapAnswer(`{"errorCode":429,"title":"Rate limited"}`, false)},
		"a record given a nameserver object":       {CollectPublicRecords, rdapAnswer(`{"objectClassName":"nameserver","ldhName":"ns1.example.com"}`, false)},
		"a record given an empty body":             {CollectPublicRecords, rdapAnswer(``, false)},
		"a record given no answer":                 {CollectPublicRecords, nil},
		"a record about another domain":            {CollectPublicRecords, rdapAnswer(`{"objectClassName":"domain","ldhName":"example.net"}`, false)},
		"a record about a name below the domain":   {CollectPublicRecords, rdapAnswer(`{"objectClassName":"domain","ldhName":"www.example.com"}`, false)},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := c.got(t.Context(), &fakeAsker{subject: "example.com", answer: c.answer}, testLimits)
			if err == nil {
				t.Fatalf("no error; result = %+v", res)
			}
			if len(res.Candidates) != 0 {
				t.Errorf("candidates alongside an error: %+v", res.Candidates)
			}
		})
	}
}

func TestAnEmptyPassiveDNSAnswerIsAnEmptyResult(t *testing.T) {
	// The source knows nothing about the domain. That is an answer, not an error;
	// it differs from an answer that is not records at all.
	for _, body := range []string{"", "\n", " \n\n"} {
		res, err := CollectPassiveDNS(t.Context(), &fakeAsker{subject: "example.com", answer: pdnsAnswer(body, false)}, testLimits)
		if err != nil || len(res.Candidates) != 0 || res.Truncated {
			t.Errorf("%q: result = %+v, err = %v", body, res, err)
		}
	}
}

func TestACutPassiveDNSAnswerMarksTheResultTruncated(t *testing.T) {
	whole := `{"rrname":"www.example.com.","rrtype":"A","rdata":"192.0.2.10"}` + "\n"
	// The body ends in the middle of a record.
	a := &fakeAsker{subject: "example.com", answer: pdnsAnswer(whole+`{"rrname":"mail.example.com.","rrt`, true)}
	res, err := CollectPassiveDNS(t.Context(), a, testLimits)
	if err != nil || !res.Truncated || len(res.Candidates) != 1 {
		t.Errorf("result = %+v, err = %v", res, err)
	}
	// The body ends after a whole record: the transport's flag still shows.
	a.answer = pdnsAnswer(whole, true)
	res, err = CollectPassiveDNS(t.Context(), a, testLimits)
	if err != nil || !res.Truncated || len(res.Candidates) != 1 {
		t.Errorf("result = %+v, err = %v", res, err)
	}
	// Without the flag, a whole answer is not marked.
	a.answer = pdnsAnswer(whole, false)
	if res, err = CollectPassiveDNS(t.Context(), a, testLimits); err != nil || res.Truncated {
		t.Errorf("result = %+v, err = %v", res, err)
	}
}

func TestAPassiveDNSRefusalIsPassedOnAndNothingIsParsed(t *testing.T) {
	refused := errors.Join(transport.ErrRefused, errors.New("the warrant has ended"))
	a := &fakeAsker{subject: "example.com", err: refused,
		answer: pdnsAnswer(`{"rrname":"www.example.com.","rrtype":"A","rdata":"192.0.2.10"}`, false)}
	res, err := CollectPassiveDNS(t.Context(), a, testLimits)
	if !errors.Is(err, transport.ErrRefused) {
		t.Fatalf("err = %v", err)
	}
	if len(res.Candidates) != 0 {
		t.Errorf("candidates from a refused lookup: %+v", res)
	}
}

func TestThePassiveDNSSubjectComesFromTheAskerAndLimitsAreChecked(t *testing.T) {
	a := &fakeAsker{subject: "example.com", answer: pdnsAnswer(`{"rrname":"a.example.net.","rrtype":"A","rdata":"192.0.2.10"}`, false)}
	res, err := CollectPassiveDNS(t.Context(), a, testLimits)
	if err != nil || len(res.Candidates) != 0 || res.Skipped.Outside != 1 {
		t.Errorf("result = %+v, err = %v", res, err)
	}
	if _, err := CollectPassiveDNS(t.Context(), a, Limits{}); err == nil {
		t.Error("zero limits were accepted")
	}
}

// Small registration records: one that says only which domain it is about, and
// one that also lists a name server.
const rdapApexOnly = `{"objectClassName":"domain","ldhName":"example.com"}`

const rdapSmall = `{"objectClassName":"domain","ldhName":"example.com","nameservers":[{"objectClassName":"nameserver","ldhName":"ns1.example.com"}]}`

func rdapAnswer(body string, truncated bool) *transport.SourceAnswer {
	return &transport.SourceAnswer{Source: settings.SourcePublicRecords, Body: []byte(body), Truncated: truncated}
}

func TestThePublicRecordsCandidateSourceIsTheSettingsName(t *testing.T) {
	if string(SourcePublicRecords) != settings.SourcePublicRecords {
		t.Errorf("SourcePublicRecords = %q, settings name = %q", SourcePublicRecords, settings.SourcePublicRecords)
	}
}

func TestEveryCandidateSourceIsAKnownSourceAndNotTheOtherWayRound(t *testing.T) {
	// A source that can be listed in the settings has a kind of candidate, so a
	// name added to one cannot be forgotten in the other.
	have := []string{string(SourceCT), string(SourcePassiveDNS), string(SourcePublicRecords)}
	known := settings.KnownSources()
	if len(have) != len(known) {
		t.Fatalf("candidates come from %v and the settings know %v", have, known)
	}
	for _, name := range known {
		found := false
		for _, h := range have {
			found = found || h == name
		}
		if !found {
			t.Errorf("the settings know %q and no candidate comes from it", name)
		}
	}
}

func TestCollectPublicRecordsAsksThePublicRecordsSourceAndParsesTheRecord(t *testing.T) {
	a := &fakeAsker{subject: "example.com", answer: rdapAnswer(`{
		"objectClassName":"domain","ldhName":"Example.COM",
		"entities":[{"objectClassName":"entity","roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Example Registrant"],["email",{},"text","registrant@example.com"]]]}],
		"nameservers":[
			{"objectClassName":"nameserver","ldhName":"ns1.example.com","ipAddresses":{"v4":["192.0.2.53"]}},
			{"objectClassName":"nameserver","ldhName":"ns.example.org"}]}`, false)}
	res, err := CollectPublicRecords(t.Context(), a, testLimits)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.asked) != 1 || a.asked[0] != settings.SourcePublicRecords {
		t.Fatalf("asked %v", a.asked)
	}
	var names []string
	for _, c := range res.Candidates {
		names = append(names, c.Name)
		if c.Status != StatusUnverified || c.Source != SourcePublicRecords {
			t.Errorf("candidate %+v", c)
		}
	}
	// The domain itself and the name server under it. The name server of somebody
	// else is outside, and nothing of the registrant or the address is kept.
	if got := strings.Join(names, ","); got != "example.com,ns1.example.com" {
		t.Errorf("names = %s", got)
	}
	if res.Skipped.Outside != 1 || res.Truncated {
		t.Errorf("result = %+v", res)
	}
	kept := strings.ToLower(fmt.Sprintf("%+v", res))
	for _, secret := range []string{"192.0.2.53", "example registrant", "registrant@example.com", "vcard"} {
		if strings.Contains(kept, secret) {
			t.Errorf("%q was kept in %s", secret, kept)
		}
	}
}

func TestARecordAboutAnotherDomainThanTheAskersIsAnError(t *testing.T) {
	// The subject comes from the asker. A record that is about something else is
	// never filed under it, whatever its name servers are.
	a := &fakeAsker{subject: "example.com", answer: rdapAnswer(`{"objectClassName":"domain","ldhName":"example.net",
		"nameservers":[{"ldhName":"ns1.example.com"}]}`, false)}
	res, err := CollectPublicRecords(t.Context(), a, testLimits)
	if err == nil || len(res.Candidates) != 0 {
		t.Fatalf("result = %+v, err = %v", res, err)
	}
	// What the record said is not echoed back: the message is about the mismatch.
	if strings.Contains(err.Error(), "example.net") {
		t.Errorf("the error repeats what the record said: %v", err)
	}
}

func TestACutRegistrationRecordMarksTheResultTruncated(t *testing.T) {
	head := `{"objectClassName":"domain","ldhName":"example.com","nameservers":[{"ldhName":"ns1.example.com"},`
	// Cut after the domain said who it is: what was read is kept.
	res, err := CollectPublicRecords(t.Context(), &fakeAsker{subject: "example.com", answer: rdapAnswer(head+`{"ldhName":"ns2.exa`, true)}, testLimits)
	if err != nil || !res.Truncated || len(res.Candidates) != 2 {
		t.Errorf("cut late: result = %+v, err = %v", res, err)
	}
	// Cut before it did: nothing in it can be filed, and that is not an error.
	res, err = CollectPublicRecords(t.Context(), &fakeAsker{subject: "example.com", answer: rdapAnswer(`{"handle":"X","remarks":[{"description":["a long`, true)}, testLimits)
	if err != nil || !res.Truncated || len(res.Candidates) != 0 {
		t.Errorf("cut early: result = %+v, err = %v", res, err)
	}
	// A whole record the transport still flagged keeps the flag.
	res, err = CollectPublicRecords(t.Context(), &fakeAsker{subject: "example.com", answer: rdapAnswer(rdapSmall, true)}, testLimits)
	if err != nil || !res.Truncated || len(res.Candidates) != 2 {
		t.Errorf("flagged: result = %+v, err = %v", res, err)
	}
	// Without the flag a whole record is not marked.
	if res, err = CollectPublicRecords(t.Context(), &fakeAsker{subject: "example.com", answer: rdapAnswer(rdapSmall, false)}, testLimits); err != nil || res.Truncated {
		t.Errorf("whole: result = %+v, err = %v", res, err)
	}
}

func TestAPublicRecordsRefusalIsPassedOnAndNothingIsParsed(t *testing.T) {
	refused := errors.Join(transport.ErrRefused, errors.New("the warrant has ended"))
	a := &fakeAsker{subject: "example.com", err: refused, answer: rdapAnswer(rdapSmall, false)}
	res, err := CollectPublicRecords(t.Context(), a, testLimits)
	if !errors.Is(err, transport.ErrRefused) {
		t.Fatalf("err = %v", err)
	}
	if len(res.Candidates) != 0 {
		t.Errorf("candidates from a refused lookup: %+v", res)
	}
	if _, err := CollectPublicRecords(t.Context(), &fakeAsker{subject: "example.com", answer: rdapAnswer(rdapSmall, false)}, Limits{}); err == nil {
		t.Error("zero limits were accepted")
	}
}
