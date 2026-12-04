package authz

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Errors returned by a Store.
var (
	ErrWarrantNotFound = errors.New("no warrant with that id")
	ErrWarrantExists   = errors.New("a warrant with that id already exists; warrants are never edited, issue a new one")
	ErrAlreadyRevoked  = errors.New("the warrant is already revoked")
)

// Store keeps warrants. A stored warrant is immutable except that it can be
// revoked, which ends it early and cannot be undone.
type Store interface {
	// Put validates and stores a new warrant.
	Put(w Warrant) error
	// Get returns a copy of the warrant with the given id.
	Get(id string) (Warrant, error)
	// List returns every warrant, ordered by id.
	List() ([]Warrant, error)
	// Revoke ends the warrant at the given time.
	Revoke(id string, at time.Time) error
}

// MemoryStore is an in-memory Store, also used as the cache of FileStore.
type MemoryStore struct {
	mu   sync.Mutex
	lim  Limits
	byID map[string]Warrant
	// onChange, when set, persists the new state; a failure rolls the change back.
	onChange func(map[string]Warrant) error
}

// NewMemoryStore returns an empty store that validates against lim.
func NewMemoryStore(lim Limits) *MemoryStore {
	return &MemoryStore{lim: lim, byID: map[string]Warrant{}}
}

func cloneWarrant(w Warrant) Warrant {
	w.Scope = append([]string(nil), w.Scope...)
	if w.RevokedAt != nil {
		t := *w.RevokedAt
		w.RevokedAt = &t
	}
	return w
}

func (s *MemoryStore) commit(next map[string]Warrant) error {
	if s.onChange != nil {
		if err := s.onChange(next); err != nil {
			return err
		}
	}
	s.byID = next
	return nil
}

func (s *MemoryStore) copyMap() map[string]Warrant {
	next := make(map[string]Warrant, len(s.byID)+1)
	for k, v := range s.byID {
		next[k] = v
	}
	return next
}

// Put implements Store.
func (s *MemoryStore) Put(w Warrant) error {
	if err := w.Validate(s.lim); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.byID[w.ID]; ok {
		return fmt.Errorf("warrant %s: %w", w.ID, ErrWarrantExists)
	}
	next := s.copyMap()
	next[w.ID] = cloneWarrant(w)
	return s.commit(next)
}

// Get implements Store.
func (s *MemoryStore) Get(id string) (Warrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, ok := s.byID[id]
	if !ok {
		return Warrant{}, fmt.Errorf("warrant %s: %w", id, ErrWarrantNotFound)
	}
	return cloneWarrant(w), nil
}

// List implements Store.
func (s *MemoryStore) List() ([]Warrant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Warrant, 0, len(s.byID))
	for _, w := range s.byID {
		out = append(out, cloneWarrant(w))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Revoke implements Store.
func (s *MemoryStore) Revoke(id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	w, ok := s.byID[id]
	if !ok {
		return fmt.Errorf("warrant %s: %w", id, ErrWarrantNotFound)
	}
	if w.RevokedAt != nil {
		return fmt.Errorf("warrant %s: %w", id, ErrAlreadyRevoked)
	}
	at = at.UTC()
	w.RevokedAt = &at
	next := s.copyMap()
	next[id] = w
	return s.commit(next)
}

// FileStore is a Store persisted as one JSON file, replaced atomically on each
// change and readable only by its owner.
type FileStore struct {
	*MemoryStore
}

// OpenFileStore loads the warrants in path, or starts empty if it is missing.
// Every stored warrant is validated again, so a hand-edited file that breaks
// the rules is refused rather than trusted.
func OpenFileStore(path string, lim Limits) (*FileStore, error) {
	ms := NewMemoryStore(lim)
	data, err := os.ReadFile(path) //nolint:gosec // operator-configured store path
	switch {
	case err == nil:
		var ws []Warrant
		if err := json.Unmarshal(data, &ws); err != nil {
			return nil, fmt.Errorf("reading warrant store %s: %w", path, err)
		}
		for _, w := range ws {
			if err := w.Validate(lim); err != nil {
				return nil, fmt.Errorf("warrant store %s: warrant %q is invalid: %w", path, w.ID, err)
			}
			if _, dup := ms.byID[w.ID]; dup {
				return nil, fmt.Errorf("warrant store %s: warrant %q appears twice", path, w.ID)
			}
			ms.byID[w.ID] = cloneWarrant(w)
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("reading warrant store: %w", err)
	}
	ms.onChange = func(m map[string]Warrant) error { return writeWarrants(path, m) }
	return &FileStore{MemoryStore: ms}, nil
}

func writeWarrants(path string, m map[string]Warrant) error {
	ws := make([]Warrant, 0, len(m))
	for _, w := range m {
		ws = append(ws, w)
	}
	sort.Slice(ws, func(i, j int) bool { return ws[i].ID < ws[j].ID })
	data, err := json.MarshalIndent(ws, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".warrants-*")
	if err != nil {
		return fmt.Errorf("saving warrant store: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("saving warrant store: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
