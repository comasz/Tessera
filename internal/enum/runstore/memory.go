package runstore

import (
	"bytes"
	"sync"
)

// Memory is a Store in memory. It keeps each record as the bytes that would be
// written to a file and reads them back through the same checks, so what it
// returns is a copy no caller can change and what it refuses is what a file store
// would refuse. It is for tests and for a run that is not to be kept; nothing in
// it survives the process.
type Memory struct {
	*store
}

// NewMemory returns an empty store with these limits.
func NewMemory(lim Limits) (*Memory, error) {
	s, err := newStore(lim, &memory{files: map[string][]byte{}})
	if err != nil {
		return nil, err
	}
	return &Memory{store: s}, nil
}

type memory struct {
	mu    sync.Mutex
	files map[string][]byte
}

func (m *memory) create(name string, data []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.files[name]; ok {
		return errNameTaken
	}
	m.files[name] = bytes.Clone(data)
	return nil
}

func (m *memory) read(name string, limit int) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	data, ok := m.files[name]
	switch {
	case !ok:
		return nil, errGone
	case len(data) > limit:
		return nil, errTooBig
	}
	return bytes.Clone(data), nil
}
