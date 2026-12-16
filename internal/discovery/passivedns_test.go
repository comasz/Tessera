package discovery

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

func parsePDNS(t *testing.T, body, domain string) Result {
	t.Helper()
	res, err := ParsePassiveDNS(strings.NewReader(body), domain, testLimits)
	if err != nil {
		t.Fatalf("ParsePassiveDNS: %v", err)
	}
	return res
}

func at(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 0, 0, 0, 0, time.UTC) }

// samplePDNS uses seconds since the epoch: 1704067200 is 2024-01-01,
// 1706745600 is 2024-02-01, 1709251200 is 2024-03-01.
const samplePDNS = `{"rrname":"www.example.com.","rrtype":"A","rdata":"192.0.2.10","time_first":1704067200,"time_last":1706745600,"count":4}
{"rrname":"www.example.com.","rrtype":"AAAA","rdata":"2001:db8::10","time_first":1706745600,"time_last":1709251200}
{"rrname":"blog.example.com.","rrtype":"CNAME","rdata":"www.example.com.","time_first":1704067200,"time_last":1704067200}
{"rrname":"example.com.","rrtype":"MX","rdata":"10 mail.example.com.","time_first":1704067200,"time_last":1709251200}
{"rrname":"example.com.","rrtype":"NS","rdata":"ns1.example.com.","time_first":1704067200,"time_last":1709251200}
`

func TestParsePassiveDNSReadsNamesAndEvidence(t *testing.T) {
	res := parsePDNS(t, samplePDNS, "example.com")
	sameNames(t, res, "blog.example.com", "mail.example.com", "ns1.example.com", "www.example.com")
	if res.Records != 5 || res.Truncated || res.Skipped != (Skipped{}) {
		t.Fatalf("result = %+v", res)
	}
	byName := map[string]Candidate{}
	for _, c := range res.Candidates {
		byName[c.Name] = c
	}

	www := byName["www.example.com"]
	if www.Observations != 3 { // A, AAAA, and the CNAME that points at it
		t.Errorf("www observations = %d, want 3", www.Observations)
	}
	if want := "A,AAAA,CNAME target"; strings.Join(www.DNS.Roles, ",") != want {
		t.Errorf("www roles = %v, want %s", www.DNS.Roles, want)
	}
	if !www.DNS.FirstSeen.Equal(at(2024, 1, 1)) || !www.DNS.LastSeen.Equal(at(2024, 3, 1)) {
		t.Errorf("www seen %v to %v", www.DNS.FirstSeen, www.DNS.LastSeen)
	}
	if got := byName["blog.example.com"].DNS.Roles; strings.Join(got, ",") != "CNAME" {
		t.Errorf("blog roles = %v", got)
	}
	if got := byName["mail.example.com"].DNS.Roles; strings.Join(got, ",") != "MX target" {
		t.Errorf("mail roles = %v", got)
	}
	if got := byName["ns1.example.com"].DNS.Roles; strings.Join(got, ",") != "NS target" {
		t.Errorf("ns1 roles = %v", got)
	}
}

func TestPassiveDNSCandidatesAreUnverifiedAndFromPassiveDNS(t *testing.T) {
	for _, c := range parsePDNS(t, samplePDNS, "example.com").Candidates {
		if c.Status != StatusUnverified || c.Source != SourcePassiveDNS {
			t.Errorf("%s: status %q source %q", c.Name, c.Status, c.Source)
		}
		if c.Certificates != 0 || c.Latest != (CertEvidence{}) {
			t.Errorf("%s: carries certificate evidence %+v", c.Name, c)
		}
	}
}

func TestNoAddressBecomesACandidateOrEvidence(t *testing.T) {
	body := `{"rrname":"a.example.com","rrtype":"A","rdata":"192.0.2.1"}
{"rrname":"192.0.2.2","rrtype":"A","rdata":"192.0.2.2"}
{"rrname":"example.com","rrtype":"MX","rdata":"10 192.0.2.3"}
{"rrname":"b.example.com","rrtype":"CNAME","rdata":"2001:db8::1"}
`
	res := parsePDNS(t, body, "example.com")
	sameNames(t, res, "a.example.com", "b.example.com")
	if res.Skipped.Invalid != 3 {
		t.Errorf("invalid = %d, want 3 (%+v)", res.Skipped.Invalid, res.Skipped)
	}
	for _, c := range res.Candidates {
		if shown := fmt.Sprintf("%+v", c); strings.Contains(shown, "192.0.2") || strings.Contains(shown, "2001:db8") {
			t.Errorf("an address leaked into %+v", c)
		}
	}
}

func TestPassiveDNSCountsWhatItLeavesOut(t *testing.T) {
	body := strings.Join([]string{
		`{"rrname":"a.example.com","rrtype":"A","rdata":"192.0.2.1"}`,
		`{"rrname":"badexample.com","rrtype":"A","rdata":"192.0.2.2"}`,         // outside: not a label boundary
		`{"rrname":"x.example.com.evil.net","rrtype":"A","rdata":"192.0.2.3"}`, // outside
		`{"rrname":"*.example.com","rrtype":"A","rdata":"192.0.2.4"}`,          // wildcard
		`{"rrname":"bad name.example.com","rrtype":"A","rdata":"192.0.2.5"}`,   // invalid
		`{"rrname":"_dmarc.example.com","rrtype":"A","rdata":"192.0.2.5"}`,     // invalid: underscore
		`{"rrname":"example.com","rrtype":"TXT","rdata":"v=spf1 -all"}`,        // unsupported
		`{"rrname":"example.com","rrtype":"SOA","rdata":"ns1.example.com. h.example.com. 1 2 3 4 5"}`,
		`{"rrname":"c.example.com","rrtype":"CNAME","rdata":"cdn.example.net."}`, // owner kept, target outside
		"",
	}, "\n")
	res := parsePDNS(t, body, "example.com")
	sameNames(t, res, "a.example.com", "c.example.com")
	want := Skipped{Outside: 3, Wildcards: 1, Invalid: 2, Unsupported: 2}
	if res.Skipped != want {
		t.Errorf("skipped = %+v, want %+v", res.Skipped, want)
	}
	if res.Records != 9 {
		t.Errorf("records = %d, want 9", res.Records)
	}
}

func TestOwnerAndTargetTypesAreIgnoreCaseAndOnlyThoseNameAHost(t *testing.T) {
	body := `{"rrname":"A.Example.COM","rrtype":"cname","rdata":"B.Example.com"}
{"rrname":"example.com","rrtype":"mx","rdata":"20  mail2.example.com"}
{"rrname":"d.example.com","rrtype":"MX","rdata":"mail3.example.com"}
{"rrname":"e.example.com","rrtype":"NS","rdata":"ns1.example.com ns2.example.com"}
{"rrname":"f.example.com","rrtype":"NS","rdata":["ns1.example.com"]}
`
	res := parsePDNS(t, body, "example.com")
	// d: MX data with no preference is not MX data; e: two names in NS data.
	// f: data of the wrong JSON type. The MX and NS owners are zones, not hosts.
	sameNames(t, res, "a.example.com", "b.example.com", "mail2.example.com")
	if res.Skipped.Invalid != 3 {
		t.Errorf("invalid = %d, want 3 (%+v)", res.Skipped.Invalid, res.Skipped)
	}
}

func TestANameThatIsOwnerAndTargetCountsOncePerRecord(t *testing.T) {
	res := parsePDNS(t, `{"rrname":"a.example.com","rrtype":"CNAME","rdata":"A.example.com."}`, "example.com")
	sameNames(t, res, "a.example.com")
	c := res.Candidates[0]
	if c.Observations != 1 || strings.Join(c.DNS.Roles, ",") != "CNAME,CNAME target" {
		t.Errorf("candidate = %+v", c)
	}
}

func TestObservationTimesAreOnlyBelievedWhenSane(t *testing.T) {
	for name, tc := range map[string]struct {
		line        string
		first, last time.Time
	}{
		"numbers":             {`"time_first":1704067200,"time_last":1706745600`, at(2024, 1, 1), at(2024, 2, 1)},
		"text":                {`"time_first":"1704067200","time_last":"1706745600"`, at(2024, 1, 1), at(2024, 2, 1)},
		"fractions":           {`"time_first":1704067200.9,"time_last":1706745600.2`, at(2024, 1, 1), at(2024, 2, 1)},
		"missing":             {`"count":3`, time.Time{}, time.Time{}},
		"null":                {`"time_first":null,"time_last":null`, time.Time{}, time.Time{}},
		"words":               {`"time_first":"yesterday","time_last":{"a":1}`, time.Time{}, time.Time{}},
		"negative":            {`"time_first":-5,"time_last":-1`, time.Time{}, time.Time{}},
		"zero":                {`"time_first":0,"time_last":0`, time.Time{}, time.Time{}},
		"far future":          {`"time_first":99999999999,"time_last":99999999999`, time.Time{}, time.Time{}},
		"huge":                {`"time_first":1e400,"time_last":1704067200`, at(2024, 1, 1), at(2024, 1, 1)},
		"only the first":      {`"time_first":1704067200`, at(2024, 1, 1), at(2024, 1, 1)},
		"first after last":    {`"time_first":1706745600,"time_last":1704067200`, time.Time{}, time.Time{}},
		"one good one absurd": {`"time_first":1704067200,"time_last":99999999999`, at(2024, 1, 1), at(2024, 1, 1)},
	} {
		t.Run(name, func(t *testing.T) {
			line := `{"rrname":"a.example.com","rrtype":"A","rdata":"192.0.2.1",` + tc.line + `}`
			res := parsePDNS(t, line, "example.com")
			if len(res.Candidates) != 1 {
				t.Fatalf("a strange time cost the name: %+v", res)
			}
			got := res.Candidates[0].DNS
			if !got.FirstSeen.Equal(tc.first) || !got.LastSeen.Equal(tc.last) {
				t.Errorf("seen %v to %v, want %v to %v", got.FirstSeen, got.LastSeen, tc.first, tc.last)
			}
		})
	}
}

func TestSeenRangeAcrossRecordsIsTheWidestOne(t *testing.T) {
	body := `{"rrname":"a.example.com","rrtype":"A","time_first":1706745600,"time_last":1709251200}
{"rrname":"a.example.com","rrtype":"AAAA","time_first":1704067200,"time_last":1706745600}
{"rrname":"a.example.com","rrtype":"A"}
`
	c := parsePDNS(t, body, "example.com").Candidates[0]
	if c.Observations != 3 || !c.DNS.FirstSeen.Equal(at(2024, 1, 1)) || !c.DNS.LastSeen.Equal(at(2024, 3, 1)) {
		t.Errorf("candidate = %+v", c)
	}
}

func TestABadLineDoesNotCostTheLinesAfterIt(t *testing.T) {
	body := strings.Join([]string{
		`{"rrname":"a.example.com","rrtype":"A"}`,
		`this is not json`,
		`["a.example.com"]`,
		`null`,
		`{"rrname":"b.example.com","rrtype":"A"`,
		`{"rrname":7,"rrtype":"A"}`,
		`{"rrname":"x.example.com"}`,
		`{}`,
		`{"rrname":"c.example.com","rrtype":"A"}`,
	}, "\n")
	res := parsePDNS(t, body, "example.com")
	sameNames(t, res, "a.example.com", "c.example.com")
	if res.Skipped.Invalid != 7 || res.Truncated {
		t.Errorf("result = %+v", res)
	}
}

func TestBlankLinesAndWindowsLineEndsAreFine(t *testing.T) {
	body := "\n\r\n" + `{"rrname":"a.example.com","rrtype":"A"}` + "\r\n   \r\n" + `{"rrname":"b.example.com","rrtype":"A"}` + "\r\n\n"
	res := parsePDNS(t, body, "example.com")
	sameNames(t, res, "a.example.com", "b.example.com")
	if res.Records != 2 || res.Skipped != (Skipped{}) || res.Truncated {
		t.Errorf("result = %+v", res)
	}
}

func TestAnEmptyAnswerIsNothingFound(t *testing.T) {
	for _, body := range []string{"", "\n", " \r\n\r\n"} {
		res := parsePDNS(t, body, "example.com")
		if len(res.Candidates) != 0 || res.Records != 0 || res.Truncated {
			t.Errorf("%q gave %+v", body, res)
		}
	}
}

func TestAnAnswerThatIsNotPassiveDNSIsAnError(t *testing.T) {
	for name, body := range map[string]string{
		"error page":      "<html><body>Rate limit exceeded</body></html>\n",
		"plain text":      "Too many requests\n",
		"json error":      `{"error":"rate limited"}`,
		"a list":          `[{"rrname":"a.example.com","rrtype":"A"}]`,
		"numbers":         "1\n2\n3\n",
		"types all wrong": `{"rrname":1,"rrtype":2}`,
	} {
		t.Run(name, func(t *testing.T) {
			res, err := ParsePassiveDNS(strings.NewReader(body), "example.com", testLimits)
			if err == nil {
				t.Fatalf("no error, result %+v", res)
			}
			if len(res.Candidates) != 0 {
				t.Errorf("kept %v from a body that is not records", names(res))
			}
		})
	}
}

func TestAnAnswerOfRecordsThatNameNothingWeWantIsNotAnError(t *testing.T) {
	res := parsePDNS(t, `{"rrname":"x.example.net","rrtype":"A"}`+"\n"+`{"rrname":"example.com","rrtype":"TXT","rdata":"x"}`, "example.com")
	if len(res.Candidates) != 0 || res.Skipped.Outside != 1 || res.Skipped.Unsupported != 1 {
		t.Errorf("result = %+v", res)
	}
}

func TestAnAnswerCutMidLineReturnsWhatWasRead(t *testing.T) {
	body := `{"rrname":"a.example.com","rrtype":"A"}` + "\n" + `{"rrname":"b.example.com","rrt`
	res := parsePDNS(t, body, "example.com")
	sameNames(t, res, "a.example.com")
	if !res.Truncated || res.Records != 1 || res.Skipped.Invalid != 0 {
		t.Errorf("result = %+v", res)
	}
}

func TestAnAnswerCutBeforeItsFirstRecordEndsIsTruncatedNotAnError(t *testing.T) {
	res := parsePDNS(t, `{"rrname":"a.example.com","rrtype":"A","rda`, "example.com")
	if !res.Truncated || len(res.Candidates) != 0 || res.Records != 0 {
		t.Errorf("result = %+v", res)
	}
}

func TestALastLineWithoutAnEndIsStillRead(t *testing.T) {
	res := parsePDNS(t, `{"rrname":"a.example.com","rrtype":"A"}`+"\n"+`{"rrname":"b.example.com","rrtype":"A"}`, "example.com")
	sameNames(t, res, "a.example.com", "b.example.com")
	if res.Truncated {
		t.Errorf("a whole last line was called cut: %+v", res)
	}
}

func TestAReaderThatBreaksIsAnErrorUnlessItEndedEarly(t *testing.T) {
	boom := errors.New("connection reset")
	r := io.MultiReader(strings.NewReader(`{"rrname":"a.example.com","rrtype":"A"}`+"\n"), iotest.ErrReader(boom))
	if _, err := ParsePassiveDNS(r, "example.com", testLimits); !errors.Is(err, boom) {
		t.Errorf("err = %v, want the reader's error", err)
	}
	r = io.MultiReader(strings.NewReader(`{"rrname":"a.example.com","rrtype":"A"}`+"\n"), iotest.ErrReader(io.ErrUnexpectedEOF))
	res, err := ParsePassiveDNS(r, "example.com", testLimits)
	if err != nil || !res.Truncated || len(res.Candidates) != 1 {
		t.Errorf("res = %+v, err = %v", res, err)
	}
}

func TestALineLongerThanTheBufferIsSkippedAndTheNextOneIsRead(t *testing.T) {
	huge := `{"rrname":"` + strings.Repeat("a", 3*maxRecordBytes) + `.example.com","rrtype":"A"}`
	body := `{"rrname":"a.example.com","rrtype":"A"}` + "\n" + huge + "\n" + `{"rrname":"b.example.com","rrtype":"A"}` + "\n"
	res := parsePDNS(t, body, "example.com")
	sameNames(t, res, "a.example.com", "b.example.com")
	if res.Records != 3 || res.Skipped.Invalid != 1 || res.Truncated {
		t.Errorf("result = %+v", res)
	}
}

func TestALineExactlyAtTheBufferEdgeIsHandled(t *testing.T) {
	for _, extra := range []int{-2, -1, 0, 1, 2} {
		pad := strings.Repeat(" ", maxRecordBytes-len(`{"rrname":"a.example.com","rrtype":"A"}`)+extra)
		body := `{"rrname":"a.example.com","rrtype":"A"}` + pad + "\n" + `{"rrname":"b.example.com","rrtype":"A"}` + "\n"
		res, err := ParsePassiveDNS(strings.NewReader(body), "example.com", testLimits)
		if err != nil {
			t.Fatalf("extra %d: %v", extra, err)
		}
		if got := names(res); len(got) == 0 || got[len(got)-1] != "b.example.com" {
			t.Errorf("extra %d: names %v", extra, got)
		}
	}
}

func TestAnEndlessLineIsNotHeldInMemory(t *testing.T) {
	// 64 MiB with no line end must be read and thrown away, not buffered.
	r := io.LimitReader(zeroes{}, 64<<20)
	res, err := ParsePassiveDNS(io.MultiReader(strings.NewReader(`{"rrname":"a.example.com","rrtype":"A"}`+"\n"), r), "example.com", testLimits)
	if err != nil {
		t.Fatal(err)
	}
	sameNames(t, res, "a.example.com")
}

type zeroes struct{}

func (zeroes) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	return len(p), nil
}

func TestPassiveDNSRecordLimit(t *testing.T) {
	body := `{"rrname":"a.example.com","rrtype":"A"}` + "\n" + `{"rrname":"b.example.com","rrtype":"A"}` + "\n" + `{"rrname":"c.example.com","rrtype":"A"}` + "\n"
	res, err := ParsePassiveDNS(strings.NewReader(body), "example.com", Limits{MaxRecords: 2, MaxCandidates: 100})
	if err != nil {
		t.Fatal(err)
	}
	sameNames(t, res, "a.example.com", "b.example.com")
	if !res.Truncated || res.Records != 2 {
		t.Errorf("result = %+v", res)
	}
	// Exactly as many records as the limit is not a cut answer.
	res, err = ParsePassiveDNS(strings.NewReader(body), "example.com", Limits{MaxRecords: 3, MaxCandidates: 100})
	if err != nil || res.Truncated || res.Records != 3 {
		t.Errorf("result = %+v, err = %v", res, err)
	}
	// Blank lines after the last record do not make it a cut answer either.
	res, err = ParsePassiveDNS(strings.NewReader(body+"\n\n"), "example.com", Limits{MaxRecords: 3, MaxCandidates: 100})
	if err != nil || res.Truncated {
		t.Errorf("result = %+v, err = %v", res, err)
	}
}

func TestPassiveDNSCandidateLimit(t *testing.T) {
	body := `{"rrname":"a.example.com","rrtype":"A"}
{"rrname":"b.example.com","rrtype":"A"}
{"rrname":"c.example.com","rrtype":"A"}
{"rrname":"a.example.com","rrtype":"AAAA"}
{"rrname":"d.example.com","rrtype":"CNAME","rdata":"a.example.com"}
`
	res, err := ParsePassiveDNS(strings.NewReader(body), "example.com", Limits{MaxRecords: 10, MaxCandidates: 2})
	if err != nil {
		t.Fatal(err)
	}
	sameNames(t, res, "a.example.com", "b.example.com")
	// c, and d as an owner, are new names left out; a is still counted.
	if res.Skipped.Dropped != 2 || res.Candidates[0].Observations != 3 {
		t.Errorf("result = %+v", res)
	}
}

func TestPassiveDNSRefusesABadSubjectOrLimits(t *testing.T) {
	for _, d := range []string{"", "com", "exa mple.com", "192.0.2.1", "example.com/x"} {
		if _, err := ParsePassiveDNS(strings.NewReader(""), d, testLimits); err == nil {
			t.Errorf("subject %q was accepted", d)
		}
	}
	for _, l := range []Limits{{}, {MaxRecords: 1}, {MaxCandidates: 1}, {MaxRecords: -1, MaxCandidates: 1}} {
		if _, err := ParsePassiveDNS(strings.NewReader(""), "example.com", l); err == nil {
			t.Errorf("limits %+v were accepted", l)
		}
	}
}

func TestPassiveDNSKeepsNothingWithControlCharactersOrLookAlikes(t *testing.T) {
	body := `{"rrname":"a\u0000.example.com","rrtype":"A"}
{"rrname":"b\n.example.com","rrtype":"A"}
{"rrname":"exаmple.com","rrtype":"A"}
{"rrname":"ｗｗｗ.example.com","rrtype":"A"}
{"rrname":"ok.example.com","rrtype":"A"}
`
	res := parsePDNS(t, body, "example.com")
	sameNames(t, res, "ok.example.com")
	if res.Skipped.Invalid+res.Skipped.Outside != 4 {
		t.Errorf("skipped = %+v", res.Skipped)
	}
}

func FuzzParsePassiveDNS(f *testing.F) {
	f.Add(samplePDNS)
	f.Add(`{"rrname":"*.example.com","rrtype":"A"}` + "\n" + `{"rrname":"x","rrtype":"MX","rdata":"1 a.example.com"}`)
	f.Add(`{"rrname":"a.example.com","rrtype":"A","time_first":1e999}` + "\n" + `{"rrname":"b.exam`)
	f.Add("[\x00\xff\n\n{")
	f.Fuzz(func(t *testing.T, body string) {
		lim := Limits{MaxRecords: 50, MaxCandidates: 10}
		res, err := ParsePassiveDNS(strings.NewReader(body), "example.com", lim)
		if err != nil {
			if len(res.Candidates) != 0 {
				t.Fatalf("an error came with candidates %v", names(res))
			}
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
			if c.Name <= prev || c.Status != StatusUnverified || c.Source != SourcePassiveDNS || c.Observations < 1 || len(c.DNS.Roles) < 1 {
				t.Fatalf("bad candidate %+v after %q", c, prev)
			}
			prev = c.Name
			for _, ts := range []time.Time{c.DNS.FirstSeen, c.DNS.LastSeen} {
				if !ts.IsZero() && (ts.Before(earliestSeen) || ts.After(latestSeen)) {
					t.Fatalf("time %v out of range", ts)
				}
			}
			if !c.DNS.FirstSeen.IsZero() && !c.DNS.LastSeen.IsZero() && c.DNS.FirstSeen.After(c.DNS.LastSeen) {
				t.Fatalf("seen %v to %v", c.DNS.FirstSeen, c.DNS.LastSeen)
			}
		}
	})
}

func TestOneTimePerRecordStillGivesAnOrderedRange(t *testing.T) {
	// Found by fuzzing: a first time from one record and a last time from
	// another used to leave the range backwards.
	body := `{"rrname":"a.example.com","rrtype":"A","time_first":1704067200}
{"rrname":"a.example.com","rrtype":"AAAA","time_last":631152001}
`
	c := parsePDNS(t, body, "example.com").Candidates[0]
	if !c.DNS.FirstSeen.Equal(time.Unix(631152001, 0).UTC()) || !c.DNS.LastSeen.Equal(at(2024, 1, 1)) {
		t.Errorf("seen %v to %v", c.DNS.FirstSeen, c.DNS.LastSeen)
	}
}
