package discovery

import (
	"context"
	"errors"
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
