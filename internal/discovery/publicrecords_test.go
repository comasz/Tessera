package discovery

import (
	"fmt"
	"strings"
	"testing"
	"testing/iotest"
)

func parseRec(t *testing.T, body, domain string) Result {
	t.Helper()
	res, err := ParsePublicRecord(strings.NewReader(body), domain, testLimits)
	if err != nil {
		t.Fatalf("ParsePublicRecord: %v", err)
	}
	return res
}

// sampleRDAP is a small hand-written registration record. The entity and the
// name server addresses are there to prove none of it is kept.
const sampleRDAP = `{
  "objectClassName": "domain",
  "ldhName": "EXAMPLE.com",
  "status": ["active"],
  "nameservers": [
    {"objectClassName": "nameserver", "ldhName": "ns1.example.com", "ipAddresses": {"v4": ["192.0.2.53"], "v6": ["2001:db8::53"]}},
    {"objectClassName": "nameserver", "ldhName": "ns2.example.com"},
    {"objectClassName": "nameserver", "ldhName": "ns1.dns-provider.example.net"}
  ],
  "entities": [
    {"objectClassName": "entity", "handle": "ABC-1", "roles": ["registrant"],
     "vcardArray": ["vcard", [["fn", {}, "text", "Jane Example"], ["email", {}, "text", "jane@example.org"], ["tel", {}, "text", "+1.5550100"]]]}
  ],
  "events": [{"eventAction": "registration", "eventDate": "2001-01-01T00:00:00Z"}],
  "links": [{"href": "https://rdap.example.net/domain/example.com"}],
  "notices": [{"title": "Terms", "description": ["Use at your own risk."]}]
}`

func roles(c Candidate) string { return strings.Join(c.Registry.Roles, ",") }

func TestParsePublicRecordReadsTheDomainAndItsOwnNameServers(t *testing.T) {
	res := parseRec(t, sampleRDAP, "example.com")
	sameNames(t, res, "example.com", "ns1.example.com", "ns2.example.com")
	if res.Records != 3 || res.Truncated || res.Skipped != (Skipped{Outside: 1}) {
		t.Fatalf("result = %+v", res)
	}
	want := map[string]string{
		"example.com":     roleRegisteredDomain,
		"ns1.example.com": roleNameServer,
		"ns2.example.com": roleNameServer,
	}
	for _, c := range res.Candidates {
		if roles(c) != want[c.Name] {
			t.Errorf("%s roles = %q, want %q", c.Name, roles(c), want[c.Name])
		}
		if c.Source != SourcePublicRecords || c.Status != StatusUnverified {
			t.Errorf("%s: source %q status %q", c.Name, c.Source, c.Status)
		}
		if c.Certificates != 0 || c.Observations != 0 || c.Latest != (CertEvidence{}) || len(c.DNS.Roles) != 0 {
			t.Errorf("%s carries evidence from another source: %+v", c.Name, c)
		}
	}
}

func TestNoPersonalDataOrAddressIsKept(t *testing.T) {
	res := parseRec(t, sampleRDAP, "example.com")
	shown := fmt.Sprintf("%+v", res)
	for _, leak := range []string{"Jane", "jane@", "5550100", "ABC-1", "192.0.2.53", "2001:db8", "registrant", "dns-provider", "Terms"} {
		if strings.Contains(shown, leak) {
			t.Errorf("result shows %q: %s", leak, shown)
		}
	}
}

func TestPublicRecordCountsWhatItLeavesOut(t *testing.T) {
	body := `{"objectClassName":"domain","ldhName":"example.com","nameservers":[
	  {"ldhName":"*.example.com"},
	  {"ldhName":"192.0.2.1"},
	  {"ldhName":"bad name.example.com"},
	  {"ldhName":"badexample.com"},
	  {"ldhName":"ns.example.net"},
	  {"ldhName":7},
	  {"ldhName":"ok.example.com"}]}`
	res := parseRec(t, body, "example.com")
	sameNames(t, res, "example.com", "ok.example.com")
	if want := (Skipped{Wildcards: 1, Invalid: 3, Outside: 2}); res.Skipped != want {
		t.Errorf("skipped = %+v, want %+v", res.Skipped, want)
	}
	if res.Records != 7 {
		t.Errorf("records = %d", res.Records)
	}
}

func TestPublicRecordNamesAreNormalised(t *testing.T) {
	body := `{"objectClassName":"domain","ldhName":"Example.COM.","nameservers":[{"ldhName":"NS1.Example.com."},{"ldhName":"ns1.example.com"}]}`
	res := parseRec(t, body, "example.com.")
	sameNames(t, res, "example.com", "ns1.example.com")
}

func TestADomainThatServesItselfIsOneCandidateWithTwoRoles(t *testing.T) {
	body := `{"objectClassName":"domain","ldhName":"example.com","nameservers":[{"ldhName":"example.com"}]}`
	res := parseRec(t, body, "example.com")
	sameNames(t, res, "example.com")
	if got := roles(res.Candidates[0]); got != roleNameServer+","+roleRegisteredDomain {
		t.Errorf("roles = %q", got)
	}
}

func TestTheOrderOfTheMembersDoesNotMatter(t *testing.T) {
	body := `{"nameservers":[{"ldhName":"ns1.example.com"}],"ldhName":"example.com","objectClassName":"domain"}`
	sameNames(t, parseRec(t, body, "example.com"), "example.com", "ns1.example.com")
	body = `{"LDHNAME":"example.com","ObjectClassName":"domain","NameServers":[{"LdhName":"ns1.example.com"}]}`
	sameNames(t, parseRec(t, body, "example.com"), "example.com", "ns1.example.com")
}

func TestARecordWithNoNameServersIsStillTheDomain(t *testing.T) {
	for _, body := range []string{
		`{"objectClassName":"domain","ldhName":"example.com"}`,
		`{"objectClassName":"domain","ldhName":"example.com","nameservers":[]}`,
		`{"objectClassName":"domain","ldhName":"example.com","nameservers":"none"}`,
		`{"objectClassName":"domain","ldhName":"example.com","nameservers":{"ldhName":"ns1.example.com"}}`,
	} {
		sameNames(t, parseRec(t, body, "example.com"), "example.com")
	}
}

func TestARecordAboutAnotherDomainIsAnError(t *testing.T) {
	for name, body := range map[string]string{
		"other domain":       `{"objectClassName":"domain","ldhName":"example.net","nameservers":[{"ldhName":"ns1.example.com"}]}`,
		"a subdomain":        `{"objectClassName":"domain","ldhName":"www.example.com"}`,
		"a parent":           `{"objectClassName":"domain","ldhName":"com"}`,
		"look-alike":         `{"objectClassName":"domain","ldhName":"badexample.com"}`,
		"an address":         `{"objectClassName":"domain","ldhName":"192.0.2.1"}`,
		"conflicting names":  `{"objectClassName":"domain","ldhName":"example.com","ldhName":"example.net"}`,
		"name not text":      `{"objectClassName":"domain","ldhName":["example.com"]}`,
		"name is null":       `{"objectClassName":"domain","ldhName":null}`,
		"not a domain":       `{"objectClassName":"entity","ldhName":"example.com"}`,
		"class not text":     `{"objectClassName":7,"ldhName":"example.com"}`,
		"no class":           `{"ldhName":"example.com"}`,
		"no name":            `{"objectClassName":"domain"}`,
		"an error response":  `{"errorCode":404,"title":"Not Found","description":["No such domain."]}`,
		"an empty object":    `{}`,
		"an entity wrapper":  `{"entities":[{"objectClassName":"domain","ldhName":"example.com"}]}`,
		"unicode look-alike": `{"objectClassName":"domain","ldhName":"exаmple.com"}`,
	} {
		if res, err := ParsePublicRecord(strings.NewReader(body), "example.com", testLimits); err == nil || len(res.Candidates) != 0 {
			t.Errorf("%s: err = %v, candidates = %v", name, err, names(res))
		}
	}
}

func TestAnAnswerThatIsNotAnObjectIsAnError(t *testing.T) {
	for name, body := range map[string]string{
		"empty":         ``,
		"blank":         " \n",
		"text":          `<html>Service unavailable</html>`,
		"a list":        `[{"objectClassName":"domain","ldhName":"example.com"}]`,
		"a string":      `"example.com"`,
		"null":          `null`,
		"after the end": `{"objectClassName":"domain","ldhName":"example.com"} {}`,
		"junk after":    `{"objectClassName":"domain","ldhName":"example.com"} x`,
		"bad syntax":    `{"objectClassName":"domain","ldhName":"example.com",,}`,
		"bad bytes":     "{\"objectClassName\":\"domain\",\"ldhName\":\"example.com\",\"x\":\xff\xfe}",
	} {
		if res, err := ParsePublicRecord(strings.NewReader(body), "example.com", testLimits); err == nil || len(res.Candidates) != 0 {
			t.Errorf("%s: err = %v, candidates = %v", name, err, names(res))
		}
	}
}

func TestACutAnswerReturnsWhatWasReadOnceItSaidWhatItIsAbout(t *testing.T) {
	head := `{"objectClassName":"domain","ldhName":"example.com","nameservers":[{"ldhName":"ns1.example.com"},`
	for name, body := range map[string]string{
		"inside the list":   head + `{"ldhName":"ns2.exa`,
		"between entries":   head,
		"after the list":    head + `{"ldhName":"ns2.example.com"}],"entities":[{"handle":"A`,
		"before the close":  head + `{"ldhName":"ns2.example.com"}]`,
		"inside the object": `{"objectClassName":"domain","ldhName":"example.com","remarks":[{"title":"x`,
	} {
		res := parseRec(t, body, "example.com")
		if !res.Truncated || len(res.Candidates) == 0 || res.Candidates[0].Name != "example.com" {
			t.Errorf("%s: %+v", name, res)
		}
	}
	res := parseRec(t, head+`{"ldhName":"ns2.exa`, "example.com")
	sameNames(t, res, "example.com", "ns1.example.com")
}

func TestAnAnswerCutBeforeItSaysWhichDomainHoldsNothing(t *testing.T) {
	for name, body := range map[string]string{
		"just the brace":     `{`,
		"inside the class":   `{"objectClassName":"dom`,
		"before the name":    `{"objectClassName":"domain","nameservers":[{"ldhName":"ns1.example.com"}],"entities":[{"handle":"A`,
		"inside the name":    `{"objectClassName":"domain","ldhName":"exam`,
		"names but no class": `{"ldhName":"example.com","nameservers":[{"ldhName":"ns1.example.com"}`,
	} {
		res := parseRec(t, body, "example.com")
		if !res.Truncated || len(res.Candidates) != 0 {
			t.Errorf("%s: %+v", name, res)
		}
	}
}

func TestAnAnswerCutAtEveryByteNeverTrustsAWrongDomain(t *testing.T) {
	for i := 0; i <= len(sampleRDAP); i++ {
		res, err := ParsePublicRecord(strings.NewReader(sampleRDAP[:i]), "example.net", testLimits)
		if err == nil && len(res.Candidates) != 0 {
			t.Fatalf("cut at %d: kept %v for another domain", i, names(res))
		}
		res, err = ParsePublicRecord(strings.NewReader(sampleRDAP[:i]), "example.com", testLimits)
		if err != nil {
			continue // a cut inside a word can look like bad JSON; it must never keep a name
		}
		if i < len(sampleRDAP) && !res.Truncated && len(res.Candidates) != 0 {
			t.Fatalf("cut at %d is not marked truncated", i)
		}
	}
}

func TestAReaderThatBreaksIsAnError(t *testing.T) {
	r := iotest.TimeoutReader(strings.NewReader(`{"objectClassName":"domain","ldhName":"example.com","nameservers":[{"ldhName":"ns1.example.com"}]}`))
	if _, err := ParsePublicRecord(r, "example.com", testLimits); err == nil {
		t.Error("a broken reader was not an error")
	}
	if _, err := ParsePublicRecord(iotest.ErrReader(fmt.Errorf("boom")), "example.com", testLimits); err == nil {
		t.Error("a failing reader was not an error")
	}
}

func TestPublicRecordServerLimitMarksTruncatedAndStillReadsTheRest(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"objectClassName":"domain","nameservers":[`)
	for i := range 10 {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"ldhName":"ns%d.example.com"}`, i)
	}
	b.WriteString(`],"ldhName":"example.com"}`)
	res, err := ParsePublicRecord(strings.NewReader(b.String()), "example.com", Limits{MaxRecords: 3, MaxCandidates: 100})
	if err != nil {
		t.Fatal(err)
	}
	sameNames(t, res, "example.com", "ns0.example.com", "ns1.example.com", "ns2.example.com")
	if res.Records != 3 || !res.Truncated {
		t.Errorf("result = %+v", res)
	}
}

func TestPublicRecordCandidateLimitKeepsTheDomainFirst(t *testing.T) {
	body := `{"objectClassName":"domain","ldhName":"example.com","nameservers":[{"ldhName":"a.example.com"},{"ldhName":"b.example.com"},{"ldhName":"c.example.com"}]}`
	res, err := ParsePublicRecord(strings.NewReader(body), "example.com", Limits{MaxRecords: 10, MaxCandidates: 2})
	if err != nil {
		t.Fatal(err)
	}
	sameNames(t, res, "a.example.com", "example.com")
	if res.Skipped.Dropped != 2 {
		t.Errorf("dropped = %d", res.Skipped.Dropped)
	}
	res, _ = ParsePublicRecord(strings.NewReader(body), "example.com", Limits{MaxRecords: 10, MaxCandidates: 1})
	sameNames(t, res, "example.com")
}

func TestHugeNestingInAPartWeSkipIsRefused(t *testing.T) {
	// The decoder gives up past its own depth limit, so a hostile answer
	// cannot make the skip loop build a deep stack. Nothing is kept from it.
	body := `{"objectClassName":"domain","ldhName":"example.com","remarks":` + strings.Repeat("[", 200000)
	if res, err := ParsePublicRecord(strings.NewReader(body), "example.com", testLimits); err == nil || len(res.Candidates) != 0 {
		t.Errorf("err = %v, candidates = %v", err, names(res))
	}
}

func TestPublicRecordRefusesABadSubjectOrLimits(t *testing.T) {
	for _, d := range []string{"", "com", "exa mple.com", "192.0.2.1", "example.com/x"} {
		if _, err := ParsePublicRecord(strings.NewReader(sampleRDAP), d, testLimits); err == nil {
			t.Errorf("subject %q was accepted", d)
		}
	}
	for _, l := range []Limits{{}, {MaxRecords: 1}, {MaxCandidates: 1}, {MaxRecords: -1, MaxCandidates: 1}} {
		if _, err := ParsePublicRecord(strings.NewReader(sampleRDAP), "example.com", l); err == nil {
			t.Errorf("limits %+v were accepted", l)
		}
	}
}

func TestPublicRecordKeepsNothingWithControlCharactersOrLookAlikes(t *testing.T) {
	body := `{"objectClassName":"domain","ldhName":"example.com","nameservers":[
	  {"ldhName":"a\u0000.example.com"},{"ldhName":"b\n.example.com"},{"ldhName":"exаmple.com"},{"ldhName":"ｗｗｗ.example.com"},{"ldhName":"ok.example.com"}]}`
	res := parseRec(t, body, "example.com")
	sameNames(t, res, "example.com", "ok.example.com")
	if res.Skipped.Invalid+res.Skipped.Outside != 4 {
		t.Errorf("skipped = %+v", res.Skipped)
	}
}

func FuzzParsePublicRecord(f *testing.F) {
	f.Add(sampleRDAP)
	f.Add(`{"objectClassName":"domain","ldhName":"example.com","nameservers":[{"ldhName":"*.example.com"},7,null,[]]}`)
	f.Add(`{"nameservers":[{"ldhName":"ns1.exam`)
	f.Add("{\"a\":[\x00\xff")
	f.Fuzz(func(t *testing.T, body string) {
		lim := Limits{MaxRecords: 20, MaxCandidates: 5}
		res, err := ParsePublicRecord(strings.NewReader(body), "example.com", lim)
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
			if c.Name <= prev || c.Status != StatusUnverified || c.Source != SourcePublicRecords || len(c.Registry.Roles) < 1 {
				t.Fatalf("bad candidate %+v after %q", c, prev)
			}
			prev = c.Name
		}
		if len(res.Candidates) > 0 && res.Candidates[0].Name != "example.com" && !hasName(res, "example.com") {
			t.Fatalf("candidates without the domain itself: %v", names(res))
		}
	})
}

func hasName(res Result, name string) bool {
	for _, c := range res.Candidates {
		if c.Name == name {
			return true
		}
	}
	return false
}
