package discovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

// Limits bound what one answer may add. They come from the discovery settings.
type Limits struct {
	// MaxRecords is how many records are read before the rest is ignored.
	MaxRecords int
	// MaxCandidates is how many distinct names are kept.
	MaxCandidates int
}

// Skipped counts what a parser left out and why, so an operator can see that
// an answer was noisy or hostile instead of seeing nothing.
type Skipped struct {
	// Outside is names that are not the subject domain or below it.
	Outside int
	// Wildcards is wildcard names such as *.example.com. A wildcard says
	// nothing about which host exists, so it is not a candidate.
	Wildcards int
	// Invalid is names that are not valid host names (IP addresses, spaces,
	// control characters, bad labels) and records of the wrong shape.
	Invalid int
	// Dropped is new names left out because the candidate limit was reached.
	Dropped int
	// Unsupported is records of a kind that does not name a host, such as a
	// text or start-of-authority record.
	Unsupported int
}

// Result is what a parser took from one answer.
type Result struct {
	// Candidates is sorted by name.
	Candidates []Candidate
	// Records is how many records were read.
	Records int
	// Truncated is true when the answer was cut short, by the record limit or
	// because the body ended early. What was read is still returned.
	Truncated bool
	// Skipped says what was left out.
	Skipped Skipped
}

// ctRecord is one entry of a certificate transparency search answer in the
// shape the public aggregators use. Unknown fields are ignored.
type ctRecord struct {
	IssuerName string `json:"issuer_name"`
	CommonName string `json:"common_name"`
	NameValue  string `json:"name_value"`
	NotBefore  string `json:"not_before"`
	NotAfter   string `json:"not_after"`
}

// ParseCT reads a certificate transparency search answer (a JSON list of
// certificate records) and returns the host names in it that are domain or
// below it. Everything else in the answer is counted and dropped: the answer
// comes from a third party and is treated as untrusted text.
//
// A body that ends early, as when the transport cut it at its size limit, is
// not an error: the records read so far are returned and Truncated is set.
// Anything else that is not a list of records is an error.
func ParseCT(r io.Reader, domain string, lim Limits) (Result, error) {
	subject, err := normalizeSubject(domain)
	if err != nil {
		return Result{}, err
	}
	if lim.MaxRecords < 1 || lim.MaxCandidates < 1 {
		return Result{}, errors.New("the record and candidate limits must be at least 1")
	}
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
		return Result{}, errors.New("the answer is not a list of certificate records")
	}

	var res Result
	found := map[string]*Candidate{}
	for dec.More() {
		if res.Records >= lim.MaxRecords {
			res.Truncated = true
			break
		}
		var rec ctRecord
		if err := dec.Decode(&rec); err != nil {
			var typeErr *json.UnmarshalTypeError
			if errors.As(err, &typeErr) {
				res.Records++
				res.Skipped.Invalid++
				continue
			}
			if endedEarly(err) {
				res.Truncated = true
				break
			}
			return Result{}, fmt.Errorf("the answer is not a list of certificate records: %w", err)
		}
		res.Records++
		addRecord(found, &res, subject, rec, lim)
	}
	if !res.Truncated {
		// Read the closing bracket, then expect nothing else.
		if _, err := dec.Token(); err != nil {
			if !endedEarly(err) && !errors.Is(err, io.EOF) {
				return Result{}, fmt.Errorf("the answer is not a list of certificate records: %w", err)
			}
			res.Truncated = true
		} else if _, err := dec.Token(); !errors.Is(err, io.EOF) {
			return Result{}, errors.New("the answer has data after the list of certificate records")
		}
	}

	res.Candidates = make([]Candidate, 0, len(found))
	for _, c := range found {
		res.Candidates = append(res.Candidates, *c)
	}
	sort.Slice(res.Candidates, func(i, j int) bool { return res.Candidates[i].Name < res.Candidates[j].Name })
	return res, nil
}

// endedEarly reports whether a decoder error means the input stopped in the
// middle of the list, as opposed to the input being malformed.
func endedEarly(err error) bool {
	if errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var syn *json.SyntaxError
	return errors.As(err, &syn) && syn.Error() == "unexpected end of JSON input"
}

func addRecord(found map[string]*Candidate, res *Result, subject string, rec ctRecord, lim Limits) {
	ev := CertEvidence{
		Issuer:    cleanText(rec.IssuerName),
		NotBefore: parseCTTime(rec.NotBefore),
		NotAfter:  parseCTTime(rec.NotAfter),
	}
	// One certificate names a host once, however many times it lists it.
	seenRaw, seenName := map[string]bool{}, map[string]bool{}
	names := strings.Split(rec.NameValue, "\n")
	names = append(names, rec.CommonName)
	for _, raw := range names {
		raw = strings.ToLower(strings.TrimSpace(raw))
		if raw == "" || seenRaw[raw] {
			continue
		}
		seenRaw[raw] = true
		if strings.HasPrefix(raw, "*.") {
			res.Skipped.Wildcards++
			continue
		}
		name, err := normalizeName(raw)
		if err != nil {
			res.Skipped.Invalid++
			continue
		}
		if !under(subject, name) {
			res.Skipped.Outside++
			continue
		}
		if seenName[name] {
			continue
		}
		seenName[name] = true
		c := found[name]
		if c == nil {
			if len(found) >= lim.MaxCandidates {
				res.Skipped.Dropped++
				continue
			}
			c = &Candidate{Name: name, Source: SourceCT, Status: StatusUnverified, Latest: ev}
			found[name] = c
		} else if ev.NotBefore.After(c.Latest.NotBefore) {
			c.Latest = ev
		}
		c.Certificates++
	}
}

// parseCTTime reads the timestamps aggregators print, which are UTC with or
// without a zone suffix. A value it cannot read is the zero time.
func parseCTTime(s string) time.Time {
	for _, layout := range []string{"2006-01-02T15:04:05.999999999", "2006-01-02T15:04:05", time.RFC3339Nano} {
		if t, err := time.Parse(layout, strings.TrimSpace(s)); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}
