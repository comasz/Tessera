package discovery

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

// maxRecordBytes is the longest line read as one passive DNS record. A real
// record is a few hundred bytes; a longer line is hostile or broken and is
// skipped without being held in memory.
const maxRecordBytes = 16 << 10

// Observation times outside this range are not believed. Passive DNS starts in
// 2004, so the lower bound is generous.
var (
	earliestSeen = time.Date(1990, 1, 1, 0, 0, 0, 0, time.UTC)
	latestSeen   = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
)

// pdnsRecord is one line of a passive DNS answer, in the shape the public
// services use: a JSON object per line with the owner name, the record type,
// the data and the first and last time it was seen. Unknown fields are ignored.
type pdnsRecord struct {
	RRName    string          `json:"rrname"`
	RRType    string          `json:"rrtype"`
	RData     json.RawMessage `json:"rdata"`
	TimeFirst seenTime        `json:"time_first"`
	TimeLast  seenTime        `json:"time_last"`
}

// seenTime reads a time given as seconds since the epoch, as a number or as
// text. A value it cannot believe is the zero time, and never an error: a
// strange time must not cost the operator a name.
type seenTime struct{ t time.Time }

func (s *seenTime) UnmarshalJSON(b []byte) error {
	txt := strings.Trim(strings.TrimSpace(string(b)), `"`)
	f, err := strconv.ParseFloat(txt, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < float64(earliestSeen.Unix()) || f > float64(latestSeen.Unix()) {
		return nil
	}
	s.t = time.Unix(int64(f), 0).UTC()
	return nil
}

// ParsePassiveDNS reads a passive DNS answer, one JSON record per line, and
// returns the host names in it that are domain or below it. Records that put a
// name at a host (A, AAAA and CNAME owners) and records that point at one
// (CNAME, MX and NS data) give names; every other kind of record is counted
// and left out, and so is every address. The answer comes from a third party
// and is treated as untrusted text: a line that is not a record is counted and
// skipped, so one bad line does not cost the lines after it.
//
// An empty answer is an empty result: the source knows nothing. A body that
// ends in the middle of a line, as when the transport cut it at its size
// limit, returns what was read, marked truncated. An answer in which no line
// is a passive DNS record is an error, so an error page is not mistaken for
// "nothing found".
func ParsePassiveDNS(r io.Reader, domain string, lim Limits) (Result, error) {
	subject, err := normalizeSubject(domain)
	if err != nil {
		return Result{}, err
	}
	if lim.MaxRecords < 1 || lim.MaxCandidates < 1 {
		return Result{}, errors.New("the record and candidate limits must be at least 1")
	}

	var (
		res        Result
		recognised int // lines that were records, whatever they held
		lines      int // lines that were not blank
		acc        = pdnsAccumulator{found: map[string]*Candidate{}, roles: map[string]map[string]bool{}}
		br         = bufio.NewReaderSize(r, maxRecordBytes)
	)
	for {
		line, more, readErr := readLine(br)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			if !errors.Is(readErr, io.ErrUnexpectedEOF) {
				return Result{}, fmt.Errorf("the answer could not be read: %w", readErr)
			}
			res.Truncated = true
		}
		if blank := len(bytes.TrimSpace(line)) == 0 && !more; !blank {
			if res.Records >= lim.MaxRecords {
				res.Truncated = true
				break
			}
			lines++
			res.Records++
			// A last line with no line end may be a record the body cut off.
			switch acc.add(&res, subject, line, errors.Is(readErr, io.EOF), lim) {
			case lineRecord:
				recognised++
			case lineCut:
				res.Records--
				res.Truncated = true
			}
		}
		if readErr != nil {
			break
		}
	}
	if lines > 0 && recognised == 0 && !res.Truncated {
		return Result{}, errors.New("the answer is not made of passive DNS records")
	}

	res.Candidates = make([]Candidate, 0, len(acc.found))
	for name, c := range acc.found {
		for role := range acc.roles[name] {
			c.DNS.Roles = append(c.DNS.Roles, role)
		}
		sort.Strings(c.DNS.Roles)
		res.Candidates = append(res.Candidates, *c)
	}
	sort.Slice(res.Candidates, func(i, j int) bool { return res.Candidates[i].Name < res.Candidates[j].Name })
	return res, nil
}

// readLine returns the next line without its end. A line longer than the
// buffer is not returned: more is true, the rest of it is thrown away, and the
// caller counts it as one bad record. The error is io.EOF with the last line,
// when the body ends without a line end.
func readLine(br *bufio.Reader) (line []byte, more bool, err error) {
	line, err = br.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		for errors.Is(err, bufio.ErrBufferFull) {
			_, err = br.ReadSlice('\n')
		}
		return nil, true, err
	}
	return bytes.TrimRight(line, "\r\n"), false, err
}

type lineKind int

const (
	lineUnreadable lineKind = iota // not a JSON object
	lineRecord                     // a passive DNS record, used or not
	lineInvalid                    // a JSON object that is not a passive DNS record
	lineCut                        // the start of a record, cut off by the end of the body
)

type pdnsAccumulator struct {
	found map[string]*Candidate
	roles map[string]map[string]bool
}

// ownerTypes put a name at a host. Targets are the types whose data names one.
var (
	ownerTypes  = map[string]bool{"A": true, "AAAA": true, "CNAME": true}
	targetTypes = map[string]bool{"CNAME": true, "MX": true, "NS": true}
)

// add reads one line and adds what it names. It says what the line was.
// unterminated is true for a line the body ended in without a line end.
func (a *pdnsAccumulator) add(res *Result, subject string, line []byte, unterminated bool, lim Limits) lineKind {
	line = bytes.TrimSpace(line)
	if len(line) == 0 || line[0] != '{' { // a line that was too long arrives empty
		res.Skipped.Invalid++
		return lineUnreadable
	}
	var rec pdnsRecord
	if err := json.Unmarshal(line, &rec); err != nil {
		if unterminated && endedEarly(err) {
			return lineCut
		}
		res.Skipped.Invalid++
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) {
			return lineInvalid
		}
		return lineUnreadable
	}
	rrtype := strings.ToUpper(strings.TrimSpace(rec.RRType))
	if strings.TrimSpace(rec.RRName) == "" || rrtype == "" {
		res.Skipped.Invalid++
		return lineInvalid
	}
	owner, target := ownerTypes[rrtype], targetTypes[rrtype]
	if !owner && !target {
		res.Skipped.Unsupported++
		return lineRecord
	}

	// What this one record names, each name once, with how it names it.
	type naming struct {
		raw  string
		role string
	}
	var namings []naming
	if owner {
		namings = append(namings, naming{rec.RRName, rrtype})
	}
	if target {
		if data, ok := targetName(rrtype, rec.RData); ok {
			namings = append(namings, naming{data, rrtype + " target"})
		} else {
			res.Skipped.Invalid++
		}
	}
	first, last := rec.TimeFirst.t, rec.TimeLast.t
	if !first.IsZero() && !last.IsZero() && first.After(last) {
		first, last = time.Time{}, time.Time{}
	}
	seen := map[string]bool{}
	for _, n := range namings {
		raw := strings.TrimSpace(n.raw)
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
		c := a.found[name]
		if c == nil {
			if len(a.found) >= lim.MaxCandidates {
				res.Skipped.Dropped++
				continue
			}
			c = &Candidate{Name: name, Source: SourcePassiveDNS, Status: StatusUnverified}
			a.found[name] = c
			a.roles[name] = map[string]bool{}
		}
		if !seen[name] {
			seen[name] = true
			c.Observations++
			// Every believable time is a sighting, so the range is the
			// earliest to the latest of them, whichever field gave them.
			for _, ts := range []time.Time{first, last} {
				if ts.IsZero() {
					continue
				}
				if c.DNS.FirstSeen.IsZero() || ts.Before(c.DNS.FirstSeen) {
					c.DNS.FirstSeen = ts
				}
				if ts.After(c.DNS.LastSeen) {
					c.DNS.LastSeen = ts
				}
			}
		}
		a.roles[name][n.role] = true
	}
	return lineRecord
}

// targetName takes the host name out of the data of a CNAME, MX or NS record.
// MX data is a preference and a name ("10 mail.example.com.").
func targetName(rrtype string, raw json.RawMessage) (string, bool) {
	var data string
	if err := json.Unmarshal(raw, &data); err != nil {
		return "", false
	}
	fields := strings.Fields(data)
	if rrtype == "MX" {
		if len(fields) != 2 {
			return "", false
		}
		return fields[1], true
	}
	if len(fields) != 1 {
		return "", false
	}
	return fields[0], true
}
