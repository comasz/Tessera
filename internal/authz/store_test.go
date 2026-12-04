package authz

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func sampleWarrant(id string) Warrant {
	open := time.Date(2026, 1, 10, 9, 0, 0, 0, time.UTC)
	return Warrant{
		ID:          id,
		Scope:       []string{"*.example.com"},
		Authority:   Authority{Holder: "Example Org", Basis: "asset ownership"},
		Tier:        TierPassive,
		NotBefore:   open,
		NotAfter:    open.Add(24 * time.Hour),
		Attestation: Attestation{Statement: "I am authorised", By: "op", At: open.Add(-time.Hour)},
	}
}

func TestStorePutGetList(t *testing.T) {
	s := NewMemoryStore(DefaultLimits())
	if err := s.Put(sampleWarrant("b")); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(sampleWarrant("a")); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(sampleWarrant("a")); !errors.Is(err, ErrWarrantExists) {
		t.Fatalf("want ErrWarrantExists, got %v", err)
	}
	if err := s.Put(Warrant{ID: "bad"}); err == nil {
		t.Fatal("invalid warrant accepted")
	}
	if _, err := s.Get("zzz"); !errors.Is(err, ErrWarrantNotFound) {
		t.Fatalf("want not found, got %v", err)
	}
	l, _ := s.List()
	if len(l) != 2 || l[0].ID != "a" || l[1].ID != "b" {
		t.Fatalf("unexpected list %v", l)
	}
}

func TestStoreReturnsCopies(t *testing.T) {
	s := NewMemoryStore(DefaultLimits())
	_ = s.Put(sampleWarrant("a"))
	w, _ := s.Get("a")
	w.Scope[0] = "*.evil.example"
	w2, _ := s.Get("a")
	if w2.Scope[0] != "*.example.com" {
		t.Fatal("stored scope was changed through a returned copy")
	}
}

func TestStoreRevoke(t *testing.T) {
	s := NewMemoryStore(DefaultLimits())
	_ = s.Put(sampleWarrant("a"))
	at := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	if err := s.Revoke("a", at); err != nil {
		t.Fatal(err)
	}
	if err := s.Revoke("a", at.Add(time.Hour)); !errors.Is(err, ErrAlreadyRevoked) {
		t.Fatalf("want ErrAlreadyRevoked, got %v", err)
	}
	if err := s.Revoke("nope", at); !errors.Is(err, ErrWarrantNotFound) {
		t.Fatalf("want not found, got %v", err)
	}
	w, _ := s.Get("a")
	if w.Active(at.Add(time.Minute)) || !w.Active(at.Add(-time.Minute)) {
		t.Fatal("revocation did not take effect from the given time")
	}
}

func TestFileStorePersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "warrants.json")
	s, err := OpenFileStore(path, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Put(sampleWarrant("a"))
	_ = s.Put(sampleWarrant("b"))
	if err := s.Revoke("b", time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v, want 0600", fi.Mode().Perm())
	}
	s2, err := OpenFileStore(path, DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	b, err := s2.Get("b")
	if err != nil || b.RevokedAt == nil {
		t.Fatalf("revocation not persisted: %v %v", b, err)
	}
}

func TestFileStoreRefusesBadFiles(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"junk":    "not json",
		"invalid": `[{"id":"x"}]`,
	} {
		p := filepath.Join(dir, name)
		_ = os.WriteFile(p, []byte(content), 0o600)
		if _, err := OpenFileStore(p, DefaultLimits()); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestFileStoreFailedWriteRollsBack(t *testing.T) {
	dir := t.TempDir()
	s, err := OpenFileStore(filepath.Join(dir, "w.json"), DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	_ = os.RemoveAll(dir) // saving now fails
	if err := s.Put(sampleWarrant("a")); err == nil {
		t.Fatal("expected save error")
	}
	if _, err := s.Get("a"); !errors.Is(err, ErrWarrantNotFound) {
		t.Fatal("warrant kept in memory despite failed save")
	}
}
