package discovery

import (
	"strings"
	"testing"
	"time"
)

var testLimits = Limits{MaxRecords: 100, MaxCandidates: 100}

func parse(t *testing.T, body, domain string) Result {
	t.Helper()
	res, err := ParseCT(strings.NewReader(body), domain, testLimits)
	if err != nil {
		t.Fatalf("ParseCT: %v", err)
	}
	return res
}

func names(res Result) []string {
	var out []string
	for _, c := range res.Candidates {
		out = append(out, c.Name)
	}
	return out
}

func sameNames(t *testing.T, got Result, want ...string) {
	t.Helper()
	g := names(got)
	if strings.Join(g, ",") != strings.Join(want, ",") {
		t.Fatalf("names = %v, want %v", g, want)
	}
}

const sampleAnswer = `[
 {"issuer_name":"C=US, O=Example CA, CN=Example CA R1","common_name":"www.example.com",
  "name_value":"example.com\nwww.example.com","not_before":"2024-01-02T03:04:05","not_after":"2024-04-01T03:04:04","id":1},
 {"issuer_name":"C=US, O=Example CA, CN=Example CA R2","common_name":"mail.example.com",
  "name_value":"mail.example.com","not_before":"2024-03-01T00:00:00.5","not_after":"2024-06-01T00:00:00","id":2},
 {"issuer_name":"C=US, O=Example CA, CN=Example CA R2","common_name":"www.example.com",
  "name_value":"www.example.com","not_before":"2024-03-02T00:00:00","not_after":"2024-06-02T00:00:00","id":3}
]`

func TestParseCTReadsNamesAndEvidence(t *testing.T) {
	res := parse(t, sampleAnswer, "example.com")
	sameNames(t, res, "example.com", "mail.example.com", "www.example.com")
	if res.Records != 3 || res.Truncated || res.Skipped != (Skipped{}) {
		t.Fatalf("result = %+v", res)
	}
	www := res.Candidates[2]
	if www.Certificates != 2 {
		t.Errorf("www certificates = %d, want 2", www.Certificates)
	}
	if www.Latest.Issuer != "C=US, O=Example CA, CN=Example CA R2" ||
		!www.Latest.NotBefore.Equal(time.Date(2024, 3, 2, 0, 0, 0, 0, time.UTC)) ||
		!www.Latest.NotAfter.Equal(time.Date(2024, 6, 2, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("latest evidence = %+v", www.Latest)
	}
	mail := res.Candidates[1]
	if !mail.Latest.NotBefore.Equal(time.Date(2024, 3, 1, 0, 0, 0, 500_000_000, time.UTC)) {
		t.Errorf("fractional timestamp read as %v", mail.Latest.NotBefore)
	}
}

func TestEveryCandidateIsUnverifiedAndFromCT(t *testing.T) {
	for _, c := range parse(t, sampleAnswer, "example.com").Candidates {
		if c.Status != StatusUnverified || c.Source != SourceCT {
			t.Errorf("%s: status %q source %q", c.Name, c.Status, c.Source)
		}
	}
}

func TestNamesOutsideTheSubjectAreDropped(t *testing.T) {
	body := `[{"name_value":"www.example.com\nbadexample.com\nexample.com.evil.example.net\nexample.org\ncom\nwww.example.com.evil.example.net"}]`
	res := parse(t, body, "example.com")
	sameNames(t, res, "www.example.com")
	if res.Skipped.Outside != 5 {
		t.Errorf("outside = %d, want 5", res.Skipped.Outside)
	}
}

func TestSubjectMatchesWholeLabelsAtAnyDepth(t *testing.T) {
	body := `[{"name_value":"a.b.c.example.com\nEXAMPLE.COM.\n  Www.Example.Com  "}]`
	sameNames(t, parse(t, body, "Example.COM."), "a.b.c.example.com", "example.com", "www.example.com")
}

func TestWildcardsAreCountedNotKept(t *testing.T) {
	res := parse(t, `[{"name_value":"*.example.com\n*.dev.example.com\nwww.example.com"}]`, "example.com")
	sameNames(t, res, "www.example.com")
	if res.Skipped.Wildcards != 2 {
		t.Errorf("wildcards = %d, want 2", res.Skipped.Wildcards)
	}
}

func TestInvalidNamesAreCountedNotKept(t *testing.T) {
	bad := []string{
		"192.0.2.1", "2001:db8::1", "[2001:db8::1]", "a b.example.com", "www.example.com:443",
		"www.example.com/path", "exämple.example.com", "under_score.example.com",
		"-lead.example.com", "trail-.example.com", "a..example.com", "www.example.com\u0000x",
		strings.Repeat("a", 64) + ".example.com", strings.Repeat("a.", 130) + "example.com",
		"user@example.com", "www.example.com\r", "*", "*example.com",
	}
	// Every spelling here is also a text the dashboard would show, so none
	// may reach a candidate. "\r" and NUL are trimmed or refused, not kept.
	body := `[{"name_value":` + jsonString(strings.Join(bad, "\n")) + `}]`
	res := parse(t, body, "example.com")
	for _, c := range res.Candidates {
		if c.Name != "www.example.com" {
			t.Errorf("kept %q", c.Name)
		}
	}
	if res.Skipped.Invalid+res.Skipped.Outside+res.Skipped.Wildcards == 0 {
		t.Error("nothing was counted as skipped")
	}
}

func jsonString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r < 0x20:
			b.WriteString(`\u00`)
			b.WriteString(string("0123456789abcdef"[r>>4]))
			b.WriteString(string("0123456789abcdef"[r&15]))
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func TestCommonNameIsReadToo(t *testing.T) {
	sameNames(t, parse(t, `[{"common_name":"cn.example.com","name_value":""}]`, "example.com"), "cn.example.com")
}

func TestOneCertificateCountsAHostOnce(t *testing.T) {
	res := parse(t, `[{"common_name":"WWW.example.com","name_value":"www.example.com\nwww.example.com\nwww.example.com."}]`, "example.com")
	if res.Candidates[0].Certificates != 1 {
		t.Fatalf("certificates = %d, want 1", res.Candidates[0].Certificates)
	}
}

func TestSkipsAreCountedOncePerRecord(t *testing.T) {
	res := parse(t, `[{"common_name":"x.example.net","name_value":"x.example.net"}]`, "example.com")
	if res.Skipped.Outside != 1 {
		t.Fatalf("outside = %d, want 1", res.Skipped.Outside)
	}
}

func TestTimestampsThatCannotBeReadAreZero(t *testing.T) {
	res := parse(t, `[{"name_value":"www.example.com","not_before":"yesterday","not_after":""}]`, "example.com")
	c := res.Candidates[0]
	if !c.Latest.NotBefore.IsZero() || !c.Latest.NotAfter.IsZero() {
		t.Fatalf("evidence = %+v", c.Latest)
	}
}

func TestTimestampsWithAZoneAreConvertedToUTC(t *testing.T) {
	res := parse(t, `[{"name_value":"www.example.com","not_before":"2024-05-06T07:08:09+02:00"}]`, "example.com")
	if got := res.Candidates[0].Latest.NotBefore; !got.Equal(time.Date(2024, 5, 6, 5, 8, 9, 0, time.UTC)) || got.Location() != time.UTC {
		t.Fatalf("not_before = %v", got)
	}
}

func TestIssuerTextIsCleaned(t *testing.T) {
	body := `[{"name_value":"www.example.com","issuer_name":` + jsonString("O=Example\x1b[31m CA\r\nCN=\u2028x\xff"+strings.Repeat("z", 500)) + `}]`
	got := parse(t, body, "example.com").Candidates[0].Latest.Issuer
	if len(got) > maxTextLen {
		t.Errorf("issuer is %d bytes", len(got))
	}
	for _, r := range got {
		if r < 0x20 || r == 0x7f || r == '\u2028' {
			t.Errorf("issuer %q holds control character %U", got, r)
		}
	}
	if !strings.HasPrefix(got, "O=Example") {
		t.Errorf("issuer = %q", got)
	}
}

func TestRecordLimitStopsReading(t *testing.T) {
	var b strings.Builder
	b.WriteString("[")
	for i := 0; i < 10; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"name_value":"h` + string(rune('a'+i)) + `.example.com"}`)
	}
	b.WriteString("]")
	res, err := ParseCT(strings.NewReader(b.String()), "example.com", Limits{MaxRecords: 4, MaxCandidates: 100})
	if err != nil {
		t.Fatal(err)
	}
	if res.Records != 4 || !res.Truncated || len(res.Candidates) != 4 {
		t.Fatalf("records %d truncated %v candidates %v", res.Records, res.Truncated, names(res))
	}
}

func TestExactlyTheLimitIsNotTruncated(t *testing.T) {
	res, err := ParseCT(strings.NewReader(`[{"name_value":"a.example.com"},{"name_value":"b.example.com"}]`), "example.com", Limits{MaxRecords: 2, MaxCandidates: 100})
	if err != nil || res.Truncated || res.Records != 2 {
		t.Fatalf("res %+v err %v", res, err)
	}
}

func TestCandidateLimitDropsNewNamesButCountsKnownOnes(t *testing.T) {
	body := `[{"name_value":"a.example.com\nb.example.com\nc.example.com"},{"name_value":"a.example.com\nd.example.com"}]`
	res, err := ParseCT(strings.NewReader(body), "example.com", Limits{MaxRecords: 10, MaxCandidates: 2})
	if err != nil {
		t.Fatal(err)
	}
	sameNames(t, res, "a.example.com", "b.example.com")
	if res.Skipped.Dropped != 2 {
		t.Errorf("dropped = %d, want 2", res.Skipped.Dropped)
	}
	if res.Candidates[0].Certificates != 2 {
		t.Errorf("a.example.com certificates = %d, want 2", res.Candidates[0].Certificates)
	}
}

func TestACutBodyKeepsWhatWasRead(t *testing.T) {
	body := sampleAnswer[:strings.Index(sampleAnswer, `"id":2`)]
	res := parse(t, body, "example.com")
	if !res.Truncated {
		t.Fatal("a cut body was not marked truncated")
	}
	sameNames(t, res, "example.com", "www.example.com")
	// Cut right after the opening bracket, and right after a comma.
	for _, cut := range []string{`[`, `[{"name_value":"a.example.com"},`, `[{"name_value":"a.example.com"}`} {
		if r := parse(t, cut, "example.com"); !r.Truncated {
			t.Errorf("%q not marked truncated", cut)
		}
	}
}

func TestEmptyListIsEmpty(t *testing.T) {
	res := parse(t, `[]`, "example.com")
	if len(res.Candidates) != 0 || res.Truncated || res.Records != 0 {
		t.Fatalf("res = %+v", res)
	}
}

func TestRecordsOfTheWrongShapeAreCountedAndSkipped(t *testing.T) {
	res := parse(t, `[{"name_value":["x"]},{"name_value":"ok.example.com"},{"name_value":7}]`, "example.com")
	sameNames(t, res, "ok.example.com")
	if res.Records != 3 || res.Skipped.Invalid != 2 {
		t.Fatalf("res = %+v", res)
	}
}

func TestAnswersThatAreNotAListAreRefused(t *testing.T) {
	for name, body := range map[string]string{
		"empty":          ``,
		"object":         `{"name_value":"a.example.com"}`,
		"string":         `"a.example.com"`,
		"number":         `7`,
		"null":           `null`,
		"html":           `<html>rate limited</html>`,
		"garbage inside": `[{"name_value":"a.example.com"} {"x"`,
		"trailing list":  `[] []`,
		"trailing junk":  `[] x`,
		"list of lists":  `[["a.example.com"]]x`,
	} {
		if _, err := ParseCT(strings.NewReader(body), "example.com", testLimits); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestSubjectMustBeAHostNameOfTwoLabels(t *testing.T) {
	for _, d := range []string{"", "com", ".", "192.0.2.1", "2001:db8::1", "exa mple.com", "*.example.com", "example.com/x", "-a.example.com", "exämple.com"} {
		if _, err := ParseCT(strings.NewReader(`[]`), d, testLimits); err == nil {
			t.Errorf("subject %q: expected an error", d)
		}
	}
}

func TestLimitsMustBePositive(t *testing.T) {
	for _, l := range []Limits{{}, {MaxRecords: 1}, {MaxCandidates: 1}, {MaxRecords: -1, MaxCandidates: 1}} {
		if _, err := ParseCT(strings.NewReader(`[]`), "example.com", l); err == nil {
			t.Errorf("limits %+v: expected an error", l)
		}
	}
}

func TestUnderNeverCrossesALabel(t *testing.T) {
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"example.com", true}, {"a.example.com", true}, {"a.b.example.com", true},
		{"badexample.com", false}, {"example.com.evil.net", false}, {"xexample.com", false}, {"com", false}, {"", false},
	} {
		if got := under("example.com", tc.name); got != tc.want {
			t.Errorf("under(example.com, %q) = %v", tc.name, got)
		}
	}
}

func FuzzParseCT(f *testing.F) {
	f.Add(sampleAnswer)
	f.Add(`[{"name_value":"*.example.com\n192.0.2.1\nwww.example.com"}]`)
	f.Add(`[{"name_value":"a.example.com"},`)
	f.Fuzz(func(t *testing.T, body string) {
		lim := Limits{MaxRecords: 50, MaxCandidates: 10}
		res, err := ParseCT(strings.NewReader(body), "example.com", lim)
		if err != nil {
			return
		}
		if res.Records > lim.MaxRecords || len(res.Candidates) > lim.MaxCandidates {
			t.Fatalf("limits broken: %d records, %d candidates", res.Records, len(res.Candidates))
		}
		prev := ""
		for _, c := range res.Candidates {
			n, err := normalizeName(c.Name)
			if err != nil || n != c.Name || !under("example.com", c.Name) {
				t.Fatalf("kept %q", c.Name)
			}
			if c.Name <= prev || c.Status != StatusUnverified || c.Certificates < 1 {
				t.Fatalf("bad candidate %+v after %q", c, prev)
			}
			prev = c.Name
			for _, r := range c.Latest.Issuer {
				if r < 0x20 || r == 0x7f {
					t.Fatalf("issuer %q has control characters", c.Latest.Issuer)
				}
			}
		}
	})
}

func TestAnOlderCertificateListedLaterDoesNotReplaceTheNewest(t *testing.T) {
	body := `[{"name_value":"www.example.com","issuer_name":"new","not_before":"2024-05-01T00:00:00"},
	          {"name_value":"www.example.com","issuer_name":"old","not_before":"2023-05-01T00:00:00"}]`
	c := parse(t, body, "example.com").Candidates[0]
	if c.Latest.Issuer != "new" || c.Certificates != 2 {
		t.Fatalf("candidate = %+v", c)
	}
}

func TestSkipCountsIgnoreCaseWithinOneRecord(t *testing.T) {
	res := parse(t, `[{"common_name":"X.example.net","name_value":"x.example.net"}]`, "example.com")
	if res.Skipped.Outside != 1 {
		t.Fatalf("outside = %d, want 1", res.Skipped.Outside)
	}
}

func TestCleanTextRemovesWhatShouldNotBeShown(t *testing.T) {
	c1, lsep, psep := string(rune(0x85)), string(rune(0x2028)), string(rune(0x2029))
	for in, want := range map[string]string{
		"O=Example CA":                "O=Example CA",
		"a\x00b\x1b[0mc\x7fd":         "a b [0mc d",
		"line\r\nbreak":               "line  break",
		"c1" + c1 + "control":         "c1 control",
		"sep" + lsep + "arate" + psep: "sep arate",
		"bad\xffbyte":                 "bad?byte",
		"  padded  ":                  "padded",
	} {
		if got := cleanText(in); got != want {
			t.Errorf("cleanText(%q) = %q, want %q", in, got, want)
		}
	}
	if got := cleanText(strings.Repeat("é", 300)); len(got) > maxTextLen || !strings.HasSuffix(got, "é") {
		t.Errorf("long text came back as %d bytes, %q", len(got), got[len(got)-3:])
	}
}
