package authz

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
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
