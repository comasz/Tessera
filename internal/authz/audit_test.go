package authz

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func testLog(sink Sink) *AuditLog {
	l := NewAuditLog(sink)
	t0 := time.Date(2026, 1, 10, 10, 0, 0, 0, time.UTC)
	l.now = func() time.Time { t0 = t0.Add(time.Second); return t0 }
	return l
}

func sample(n string) Entry {
	return Entry{WarrantID: "w-1", Action: "request", Target: n + ".example.com", Tier: "passive", Outcome: OutcomeAllowed}
}

func TestChainVerifies(t *testing.T) {
	m := &MemorySink{}
	l := testLog(m)
	for _, n := range []string{"a", "b", "c"} {
		if _, err := l.Append(sample(n)); err != nil {
			t.Fatal(err)
		}
	}
	if err := VerifyChain(m.Records()); err != nil {
		t.Fatal(err)
	}
}

func TestTamperingDetected(t *testing.T) {
	build := func() []Record {
		m := &MemorySink{}
		l := testLog(m)
		for _, n := range []string{"a", "b", "c"} {
			_, _ = l.Append(sample(n))
		}
		return m.Records()
	}
	edit := build()
	edit[1].Entry.Outcome = OutcomeRefused
	del := build()
	del = append(del[:1], del[2:]...)
	trunc := build()[1:]
	for name, recs := range map[string][]Record{"edit": edit, "delete": del, "drop-first": trunc} {
		if err := VerifyChain(recs); !errors.Is(err, ErrAuditTampered) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

type failSink struct{}

func (failSink) Write(Record) error { return errors.New("disk full") }

func TestFailedWriteDoesNotAdvance(t *testing.T) {
	l := testLog(failSink{})
	if _, err := l.Append(sample("a")); err == nil {
		t.Fatal("expected error")
	}
	if l.seq != 0 || l.prev != genesisHash {
		t.Fatal("chain advanced after failed write")
	}
}

func TestFileSinkResume(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	s, err := OpenFileSink(path)
	if err != nil {
		t.Fatal(err)
	}
	l := testLog(s)
	_, _ = l.Append(sample("a"))
	_, _ = l.Append(sample("b"))
	_ = s.Close()

	load := func() []Record {
		f, err := os.Open(filepath.Clean(path))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		recs, err := ReadRecords(f)
		if err != nil {
			t.Fatal(err)
		}
		return recs
	}
	recs := load()
	s2, _ := OpenFileSink(path)
	defer func() { _ = s2.Close() }()
	l2, err := ResumeAuditLog(s2, recs)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l2.Append(sample("c")); err != nil {
		t.Fatal(err)
	}
	if got := load(); len(got) != 3 || VerifyChain(got) != nil {
		t.Fatalf("resumed chain invalid: %d records", len(got))
	}
}

func TestResumeRejectsTamperedFile(t *testing.T) {
	m := &MemorySink{}
	_, _ = testLog(m).Append(sample("a"))
	recs := m.Records()
	recs[0].Entry.Target = "other.example.com"
	if _, err := ResumeAuditLog(&MemorySink{}, recs); !errors.Is(err, ErrAuditTampered) {
		t.Fatalf("got %v", err)
	}
}

func TestConcurrentAppend(t *testing.T) {
	m := &MemorySink{}
	l := NewAuditLog(m)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = l.Append(sample("x")) }()
	}
	wg.Wait()
	if recs := m.Records(); len(recs) != 20 || VerifyChain(recs) != nil {
		t.Fatal("concurrent chain invalid")
	}
}

func TestDetailIsRecordedAndHashed(t *testing.T) {
	m := &MemorySink{}
	l := testLog(m)
	e := sample("a")
	e.Detail = "GET https://a.example.com/robots.txt"
	rec, err := l.Append(e)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Entry.Detail != e.Detail {
		t.Fatalf("detail not kept: %q", rec.Entry.Detail)
	}
	if err := VerifyChain(m.Records()); err != nil {
		t.Fatal(err)
	}
	// The detail is covered by the hash: changing it breaks verification.
	edited := m.Records()
	edited[0].Entry.Detail = "GET https://a.example.com/other"
	if err := VerifyChain(edited); !errors.Is(err, ErrAuditTampered) {
		t.Fatalf("edited detail not detected: %v", err)
	}
}

func TestEntryWithoutDetailKeepsItsOldForm(t *testing.T) {
	// Logs written before Detail existed must still verify, so an empty Detail
	// must not appear in the JSON that is hashed and stored.
	b, err := json.Marshal(sample("a"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "detail") {
		t.Fatalf("empty detail leaked into the record: %s", b)
	}
}

func TestEntryFieldsAreBounded(t *testing.T) {
	huge := strings.Repeat("a", 10*maxFieldBytes)
	// A multi-byte character straddles the cut point, so a naive slice would
	// leave invalid UTF-8 behind.
	straddle := strings.Repeat("a", maxFieldBytes-4) + strings.Repeat("é", 50)

	path := filepath.Join(t.TempDir(), "audit.jsonl")
	s, err := OpenFileSink(path)
	if err != nil {
		t.Fatal(err)
	}
	l := testLog(s)
	for _, v := range []string{huge, straddle, "short"} {
		e := sample("a")
		e.Target, e.Reason, e.Detail, e.Action = v, v, v, v
		rec, err := l.Append(e)
		if err != nil {
			t.Fatal(err)
		}
		for name, got := range map[string]string{"target": rec.Entry.Target, "reason": rec.Entry.Reason, "detail": rec.Entry.Detail, "action": rec.Entry.Action} {
			if len(got) > maxFieldBytes {
				t.Errorf("%s is %d bytes, over the %d limit", name, len(got), maxFieldBytes)
			}
			if !utf8.ValidString(got) {
				t.Errorf("%s was cut inside a character", name)
			}
		}
		if v == "short" && rec.Entry.Target != "short" {
			t.Errorf("a short value was altered: %q", rec.Entry.Target)
		}
	}
	_ = s.Close()

	// The point of the bound: the log can still be read back and verified.
	f, err := os.Open(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	recs, err := ReadRecords(f)
	if err != nil {
		t.Fatalf("a hostile value made the log unreadable: %v", err)
	}
	if len(recs) != 3 || VerifyChain(recs) != nil {
		t.Fatalf("got %d records, chain error %v", len(recs), VerifyChain(recs))
	}
}

func TestClipMarksTheCut(t *testing.T) {
	if got := clip(strings.Repeat("x", maxFieldBytes)); len(got) != maxFieldBytes || strings.HasSuffix(got, "…") {
		t.Fatal("a value at the limit must be left alone")
	}
	if got := clip(strings.Repeat("x", maxFieldBytes+1)); !strings.HasSuffix(got, "…") || len(got) > maxFieldBytes {
		t.Fatalf("cut not marked or too long: %d bytes", len(got))
	}
}
