package authz

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
	"unicode/utf8"
)

// Outcomes recorded for an action.
const (
	OutcomeAllowed = "allowed"
	OutcomeRefused = "refused"
)

// Entry is what a caller supplies for one audited action.
type Entry struct {
	WarrantID string `json:"warrant_id"`
	RunID     string `json:"run_id,omitempty"`
	Action    string `json:"action"`
	Target    string `json:"target"`
	Tier      string `json:"tier,omitempty"`
	Outcome   string `json:"outcome"`
	Reason    string `json:"reason,omitempty"`
	// Detail is extra evidence about the action, such as the method and URL of
	// an HTTP request with its query removed. Records written before it existed
	// have none and still verify.
	Detail string `json:"detail,omitempty"`
}

// maxFieldBytes bounds every text field of an entry. Hosts and URLs can come
// from a remote server (a redirect, a DNS answer); without a bound, a hostile
// value could make a record too large to read back and verify.
const maxFieldBytes = 512

// clip shortens s to at most maxFieldBytes, cutting on a character boundary
// and marking the cut.
func clip(s string) string {
	const mark = "…"
	if len(s) <= maxFieldBytes {
		return s
	}
	cut := maxFieldBytes - len(mark)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + mark
}

// clipped returns the entry with every text field bounded.
func (e Entry) clipped() Entry {
	e.WarrantID, e.RunID, e.Action = clip(e.WarrantID), clip(e.RunID), clip(e.Action)
	e.Target, e.Tier, e.Outcome = clip(e.Target), clip(e.Tier), clip(e.Outcome)
	e.Reason, e.Detail = clip(e.Reason), clip(e.Detail)
	return e
}

// Record is an Entry sealed into the chain. Each record carries the hash of
// the one before it, so removing or editing any record breaks verification.
type Record struct {
	Seq      uint64    `json:"seq"`
	Time     time.Time `json:"time"`
	Entry    Entry     `json:"entry"`
	PrevHash string    `json:"prev_hash"`
	Hash     string    `json:"hash"`
}

// genesisHash is the PrevHash of the first record.
const genesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

func (r Record) computeHash() string {
	body, _ := json.Marshal(struct {
		Seq      uint64    `json:"seq"`
		Time     time.Time `json:"time"`
		Entry    Entry     `json:"entry"`
		PrevHash string    `json:"prev_hash"`
	}{r.Seq, r.Time.UTC(), r.Entry, r.PrevHash})
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// ErrAuditTampered is returned when a chain does not verify.
var ErrAuditTampered = errors.New("the audit log has been altered or is incomplete")

// ErrAuditWrite is wrapped by the error of an append that the sink did not
// take. The record is then not in the log, so a caller that counts records can
// tell a decision that has none from one that has.
var ErrAuditWrite = errors.New("the audit record could not be written")

// VerifyChain checks sequence numbers, links and hashes of records in order.
func VerifyChain(recs []Record) error {
	prev := genesisHash
	for i, r := range recs {
		switch {
		case r.Seq != uint64(i)+1:
			return fmt.Errorf("%w: record %d has sequence %d", ErrAuditTampered, i+1, r.Seq)
		case r.PrevHash != prev:
			return fmt.Errorf("%w: record %d does not link to the previous one", ErrAuditTampered, r.Seq)
		case r.Hash != r.computeHash():
			return fmt.Errorf("%w: record %d does not match its hash", ErrAuditTampered, r.Seq)
		}
		prev = r.Hash
	}
	return nil
}

// Sink stores sealed records. Implementations only ever append.
type Sink interface {
	Write(Record) error
}

// MemorySink keeps records in memory.
type MemorySink struct {
	mu   sync.Mutex
	recs []Record
}

// Write appends a record.
func (m *MemorySink) Write(r Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recs = append(m.recs, r)
	return nil
}

// Records returns a copy of the stored records.
func (m *MemorySink) Records() []Record {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Record(nil), m.recs...)
}

// FileSink appends records to a file as JSON lines.
type FileSink struct {
	mu sync.Mutex
	f  *os.File
}

// OpenFileSink opens (creating if needed) an append-only audit file.
func OpenFileSink(path string) (*FileSink, error) {
	f, err := os.OpenFile(filepath.Clean(path), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &FileSink{f: f}, nil
}

// Write appends one line and syncs it to disk.
func (s *FileSink) Write(r Record) error {
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.f.Write(append(line, '\n')); err != nil {
		return err
	}
	return s.f.Sync()
}

// Close closes the file.
func (s *FileSink) Close() error { return s.f.Close() }

// ReadRecords reads JSON-lines records, for verification and display.
func ReadRecords(r io.Reader) ([]Record, error) {
	var out []Record
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		var rec Record
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			return nil, fmt.Errorf("%w: unreadable record: %w", ErrAuditTampered, err)
		}
		out = append(out, rec)
	}
	return out, sc.Err()
}

// AuditLog seals entries into a hash chain and hands them to a sink.
type AuditLog struct {
	mu   sync.Mutex
	sink Sink
	seq  uint64
	prev string
	now  func() time.Time
	// runs counts the records the chain holds for each run, so a caller can ask
	// how many a run has written without reading the whole log back. A record
	// is counted only after the sink took it.
	runs map[runKey]map[tallyKey]int
}

// NewAuditLog starts a new chain.
func NewAuditLog(sink Sink) *AuditLog {
	return &AuditLog{sink: sink, prev: genesisHash, now: time.Now, runs: map[runKey]map[tallyKey]int{}}
}

// ResumeAuditLog continues a chain from existing, verified records.
func ResumeAuditLog(sink Sink, existing []Record) (*AuditLog, error) {
	if err := VerifyChain(existing); err != nil {
		return nil, err
	}
	l := NewAuditLog(sink)
	if n := len(existing); n > 0 {
		l.seq, l.prev = existing[n-1].Seq, existing[n-1].Hash
	}
	for _, r := range existing {
		l.count(r.Entry)
	}
	return l, nil
}

// Append seals and stores an entry, with its text fields bounded to
// maxFieldBytes. If the sink fails the chain does not advance and the error is
// returned: callers must not proceed with the action.
func (l *AuditLog) Append(e Entry) (Record, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	rec := Record{Seq: l.seq + 1, Time: l.now().UTC(), Entry: e.clipped(), PrevHash: l.prev}
	rec.Hash = rec.computeHash()
	if err := l.sink.Write(rec); err != nil {
		return Record{}, fmt.Errorf("writing audit record: %w: %w", ErrAuditWrite, err)
	}
	l.seq, l.prev = rec.Seq, rec.Hash
	l.count(rec.Entry)
	return rec, nil
}

// count adds a stored entry to the tally of its run. An entry with no run, such
// as one about a warrant, belongs to no run and is not counted. The caller holds
// the lock, or has the log to itself.
func (l *AuditLog) count(e Entry) {
	if e.RunID == "" {
		return
	}
	k := runKey{warrant: e.WarrantID, run: e.RunID}
	m := l.runs[k]
	if m == nil {
		m = map[tallyKey]int{}
		l.runs[k] = m
	}
	m[tallyKey{action: e.Action, outcome: e.Outcome}]++
}

// RunTally says how many records the log holds for one run of one warrant, by
// action and outcome. It counts the records the chain holds, as the sink took
// them; a record whose write failed is not in it. The result is a copy, so what
// the caller does with it cannot change the log, and a run that has written
// nothing gives an empty tally.
func (l *AuditLog) RunTally(warrantID, runID string) RunTally {
	k := runKey{warrant: clip(warrantID), run: clip(runID)}
	l.mu.Lock()
	defer l.mu.Unlock()
	t := RunTally{counts: make(map[tallyKey]int, len(l.runs[k]))}
	for tk, n := range l.runs[k] {
		t.counts[tk] = n
		t.total += n
	}
	return t
}

type runKey struct{ warrant, run string }

type tallyKey struct{ action, outcome string }

// RunTally is a count of audit records for one run, by action and outcome. The
// zero value counts nothing.
type RunTally struct {
	counts map[tallyKey]int
	total  int
}

// Total is how many records the tally counts.
func (t RunTally) Total() int { return t.total }

// Count is how many records have the action, whatever their outcome.
func (t RunTally) Count(action string) int {
	n := 0
	for k, c := range t.counts {
		if k.action == action {
			n += c
		}
	}
	return n
}

// CountOutcome is how many records have the action and the outcome.
func (t RunTally) CountOutcome(action, outcome string) int {
	return t.counts[tallyKey{action: action, outcome: outcome}]
}

// Actions lists the actions the tally holds a record of, in order.
func (t RunTally) Actions() []string {
	seen := map[string]bool{}
	var out []string
	for k := range t.counts {
		if !seen[k.action] {
			seen[k.action] = true
			out = append(out, k.action)
		}
	}
	sort.Strings(out)
	return out
}

// Since returns the records t counts that earlier does not: what was written
// between two tallies of the same run. A count that is not higher than the
// earlier one is left out, so tallies taken in the wrong order give less, never
// a negative number.
func (t RunTally) Since(earlier RunTally) RunTally {
	d := RunTally{counts: map[tallyKey]int{}}
	for k, c := range t.counts {
		if n := c - earlier.counts[k]; n > 0 {
			d.counts[k] = n
			d.total += n
		}
	}
	return d
}
