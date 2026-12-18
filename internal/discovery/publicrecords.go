package discovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

// Roles a registration record gives a name.
const (
	roleRegisteredDomain = "registered domain"
	roleNameServer       = "name server"
)

// ParsePublicRecord reads a registration record for a domain, in the shape
// registries publish over RDAP: one JSON object of class "domain" with the
// domain's own name (ldhName) and a list of name servers, each with a name
// (ldhName). It returns the domain itself and the name servers that are at or
// below it, which are the only host names such a record can show about the
// target. Name servers that belong to somebody else (a hosting provider, a
// registrar) are counted and left out.
//
// Everything else in the record is ignored without being kept: contacts and
// the people and organisations behind them (entities), name server addresses,
// links, notices and remarks. Registration records are the one passive source
// that carries personal data, so this parser reads names and nothing more.
//
// The answer comes from a third party and is treated as untrusted text. It is
// an error unless it is a domain object whose name is exactly the subject: a
// record about another domain must not be filed under this one. A body that
// ends early, as when the transport cut it at its size limit, returns what was
// read, marked truncated; if it ended before the record said which domain it
// is about, nothing is trusted and the result is empty. Result.Records counts
// the name server entries read.
func ParsePublicRecord(r io.Reader, domain string, lim Limits) (Result, error) {
	subject, err := normalizeSubject(domain)
	if err != nil {
		return Result{}, err
	}
	if lim.MaxRecords < 1 || lim.MaxCandidates < 1 {
		return Result{}, errors.New("the record and candidate limits must be at least 1")
	}

	rd := &recordReader{dec: json.NewDecoder(r), subject: subject, lim: lim}
	if err := rd.read(); err != nil {
		return Result{}, err
	}
	res := rd.res

	if !rd.haveClass || !rd.haveName {
		if !res.Truncated {
			return Result{}, errors.New("the answer is not a registration record for a domain")
		}
		// Cut before it said what it was about: nothing in it can be filed.
		return Result{Truncated: true}, nil
	}

	res.Candidates = append(res.Candidates, Candidate{
		Name: subject, Source: SourcePublicRecords, Status: StatusUnverified,
		Registry: RegistryEvidence{Roles: []string{roleRegisteredDomain}},
	})
	servers := make([]string, 0, len(rd.servers))
	for name := range rd.servers {
		servers = append(servers, name)
	}
	sort.Strings(servers)
	for _, name := range servers {
		if name == subject { // the domain serving itself: one candidate, two roles
			res.Candidates[0].Registry.Roles = []string{roleNameServer, roleRegisteredDomain}
			continue
		}
		if len(res.Candidates) >= lim.MaxCandidates {
			res.Skipped.Dropped++
			continue
		}
		res.Candidates = append(res.Candidates, Candidate{
			Name: name, Source: SourcePublicRecords, Status: StatusUnverified,
			Registry: RegistryEvidence{Roles: []string{roleNameServer}},
		})
	}
	sort.Slice(res.Candidates, func(i, j int) bool { return res.Candidates[i].Name < res.Candidates[j].Name })
	return res, nil
}

// recordReader walks the record token by token, so the parts it does not want
// (contacts above all) are read past and never held.
type recordReader struct {
	dec     *json.Decoder
	subject string
	lim     Limits

	res       Result
	haveClass bool
	haveName  bool
	servers   map[string]bool // name servers at or below the subject
}

func (rd *recordReader) read() error {
	tok, err := rd.dec.Token()
	if err != nil || tok != json.Delim('{') {
		return errors.New("the answer is not a registration record for a domain")
	}
	for rd.dec.More() {
		keyTok, err := rd.dec.Token()
		if err != nil {
			return rd.ended(err)
		}
		key, _ := keyTok.(string)
		var done bool
		switch {
		case strings.EqualFold(key, "objectClassName"):
			done, err = rd.class()
		case strings.EqualFold(key, "ldhName"):
			done, err = rd.domainName()
		case strings.EqualFold(key, "nameservers"):
			done, err = rd.nameServers()
		default:
			done, err = rd.skip()
		}
		if err != nil {
			return err
		}
		if done {
			return nil
		}
	}
	// The closing brace, then nothing.
	if _, err := rd.dec.Token(); err != nil {
		return rd.ended(err)
	}
	if _, err := rd.dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("the answer has data after the registration record")
	}
	return nil
}

// ended says what a decoder error means: the body stopped short (marked and
// not an error) or it is not JSON.
func (rd *recordReader) ended(err error) error {
	if endedEarly(err) || errors.Is(err, io.EOF) {
		rd.res.Truncated = true
		return nil
	}
	return fmt.Errorf("the answer is not a registration record: %w", err)
}

// class reads objectClassName, which must say "domain".
func (rd *recordReader) class() (done bool, err error) {
	var v string
	if done, err = rd.text(&v); done || err != nil {
		return done, err
	}
	if v != "domain" {
		return false, errors.New("the answer is a registration record for something other than a domain")
	}
	rd.haveClass = true
	return false, nil
}

// domainName reads the domain's own name, which must be the subject.
func (rd *recordReader) domainName() (done bool, err error) {
	var v string
	if done, err = rd.text(&v); done || err != nil {
		return done, err
	}
	name, nerr := normalizeName(v)
	if nerr != nil || name != rd.subject {
		return false, errors.New("the registration record is about a different domain than the one asked")
	}
	rd.haveName = true
	return false, nil
}

// text reads a value that must be a string. done is true when the body ended
// in the middle of it.
func (rd *recordReader) text(dst *string) (done bool, err error) {
	tok, err := rd.dec.Token()
	if err != nil {
		return true, rd.ended(err)
	}
	s, ok := tok.(string)
	if !ok {
		return false, errors.New("the registration record has a name that is not text")
	}
	*dst = s
	return false, nil
}

// skip reads one value and keeps nothing of it.
func (rd *recordReader) skip() (done bool, err error) {
	tok, err := rd.dec.Token()
	if err != nil {
		return true, rd.ended(err)
	}
	return rd.skipRest(tok)
}

// skipRest reads to the end of the value that tok began.
func (rd *recordReader) skipRest(tok json.Token) (done bool, err error) {
	if d, ok := tok.(json.Delim); !ok || (d != '{' && d != '[') {
		return false, nil
	}
	for depth := 1; depth > 0; {
		tok, err := rd.dec.Token()
		if err != nil {
			return true, rd.ended(err)
		}
		if d, ok := tok.(json.Delim); ok {
			if d == '{' || d == '[' {
				depth++
			} else {
				depth--
			}
		}
	}
	return false, nil
}

// nameServers reads the list of name servers. Anything but a list is read past.
func (rd *recordReader) nameServers() (done bool, err error) {
	tok, err := rd.dec.Token()
	if err != nil {
		return true, rd.ended(err)
	}
	if tok != json.Delim('[') {
		rd.res.Skipped.Invalid++
		return rd.skipRest(tok)
	}
	for rd.dec.More() {
		if rd.res.Records >= rd.lim.MaxRecords {
			rd.res.Truncated = true
			// The rest of the list is read past, so what follows it is still
			// seen, but none of it is kept.
			var raw json.RawMessage
			if err := rd.dec.Decode(&raw); err != nil {
				return true, rd.ended(err)
			}
			continue
		}
		var ns struct {
			LdhName string `json:"ldhName"`
		}
		if err := rd.dec.Decode(&ns); err != nil {
			var typeErr *json.UnmarshalTypeError
			if errors.As(err, &typeErr) {
				rd.res.Records++
				rd.res.Skipped.Invalid++
				continue
			}
			return true, rd.ended(err)
		}
		rd.res.Records++
		rd.addServer(ns.LdhName)
	}
	if _, err := rd.dec.Token(); err != nil { // the closing bracket
		return true, rd.ended(err)
	}
	return false, nil
}

func (rd *recordReader) addServer(raw string) {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "*.") {
		rd.res.Skipped.Wildcards++
		return
	}
	name, err := normalizeName(raw)
	if err != nil {
		rd.res.Skipped.Invalid++
		return
	}
	if !under(rd.subject, name) {
		rd.res.Skipped.Outside++
		return
	}
	if rd.servers == nil {
		rd.servers = map[string]bool{}
	}
	rd.servers[name] = true
}
