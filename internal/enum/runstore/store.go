package runstore

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/settings"
)

// Errors a store returns. Each is wrapped with words that say what to do.
var (
	// ErrExists means a run with this warrant and id is stored already, or the file
	// that would hold it is. A stored run is never replaced.
	ErrExists = errors.New("runstore: a record for this run is stored already, and a stored record is never replaced")
	// ErrNotFound means no run with this warrant and id is stored.
	ErrNotFound = errors.New("runstore: no record for this run")
	// ErrFull means the store holds as many runs as run_store.max_runs allows. Nothing
	// is deleted to make room.
	ErrFull = errors.New("runstore: the store holds as many runs as it may")
	// ErrTooLarge means a record is bigger than run_store.max_run_bytes.
	ErrTooLarge = errors.New("runstore: the record is bigger than a record may be")
	// ErrUnreadable means a stored record could not be read back as the record it was:
	// its file is gone, is too big, or is not a valid record now.
	ErrUnreadable = errors.New("runstore: the stored record cannot be read back")
)

// Limits bound a store. They come from the settings (see LimitsFrom): the zero
// value is refused, so a store cannot be made without limits.
type Limits struct {
	// MaxRuns is the most runs the store takes in.
	MaxRuns int
	// MaxRunBytes is the most bytes of one record, as written, line break included.
	MaxRunBytes int
}

// LimitsFrom takes the limits from the settings.
func LimitsFrom(s settings.RunStoreSettings) Limits {
	return Limits{MaxRuns: s.MaxRuns, MaxRunBytes: s.MaxRunBytes}
}

func (l Limits) validate() error {
	if l.MaxRuns < 1 || l.MaxRunBytes < 1 {
		return errors.New("runstore: the store needs a limit on how many runs it keeps and how big a record may be (run_store.max_runs, run_store.max_run_bytes)")
	}
	return nil
}

// Summary says what a stored run is without its findings, so a list of runs does
// not read every record. It is made from the record when it is stored or read at
// the start, and holds only what the record says in plain text and numbers.
type Summary struct {
	ID        string
	WarrantID string
	Tier      authz.Tier
	StartedAt time.Time
	EndedAt   time.Time
	State     enum.RunState
	// Why says what ended an incomplete run, as the record gives it.
	Why string
	// Names is how many names the liveness step looked at, and Live how many of them
	// answered.
	Names int
	Live  int
	// Records is how many audit records the log held for the run when it ended, and
	// Consistent says the log agreed with the run's own count of what it asked.
	Records    int
	Consistent bool
	// Bytes is the size of the stored record.
	Bytes int
}

func summaryOf(r enum.Run, size int) Summary {
	return Summary{
		ID: r.ID, WarrantID: r.WarrantID, Tier: r.Tier, StartedAt: r.StartedAt, EndedAt: r.EndedAt,
		State: r.State, Why: r.Why, Names: len(r.Liveness.Result.Hosts), Live: r.Liveness.Result.Count(enum.StateLive),
		Records: r.Records, Consistent: r.Consistent(), Bytes: size,
	}
}

// Store keeps finished runs.
type Store interface {
	// Put stores a run. It refuses one that is not a valid record, one that is
	// stored already (ErrExists), one that would be more runs than the limit (ErrFull)
	// and one that is too big (ErrTooLarge). A run is stored whole or not at all.
	Put(run enum.Run) error
	// Get returns the run with this warrant id and run id, read back and checked in
	// full. It returns ErrNotFound if there is none and ErrUnreadable if what is
	// stored cannot be read back as that run.
	Get(warrantID, runID string) (enum.Run, error)
	// List returns the runs of one warrant, the newest first.
	List(warrantID string) ([]Summary, error)
	// All returns every stored run, the newest first.
	All() ([]Summary, error)
}

// backend is where the bytes of a record live: in memory or in a directory. A
// record is named by a name made here from its ids, never by the ids themselves.
type backend interface {
	// create stores data under name and fails with errNameTaken if something is
	// stored under it. It never replaces.
	create(name string, data []byte) error
	// read returns what is stored under name, or errTooBig if it is longer than limit.
	read(name string, limit int) ([]byte, error)
}

var (
	errNameTaken = errors.New("the name is taken")
	errTooBig    = errors.New("the stored record is bigger than the limit")
)

type key struct{ warrant, run string }

type entry struct {
	name string
	sum  Summary
}

// store is the Store both kinds share. Only the backend differs.
type store struct {
	lim Limits
	be  backend

	mu    sync.Mutex
	index map[key]entry
}

func newStore(lim Limits, be backend) (*store, error) {
	if err := lim.validate(); err != nil {
		return nil, err
	}
	return &store{lim: lim, be: be, index: map[key]entry{}}, nil
}

// recordName is the name a run's record is stored under: a hash of the two ids,
// framed so that no two pairs of ids give the same text. It is never read back as
// an id, and no id can make it anything but lower-case hex.
func recordName(warrantID, runID string) string {
	sum := sha256.Sum256([]byte(strconv.Itoa(len(warrantID)) + ":" + warrantID + ":" + runID))
	return hex.EncodeToString(sum[:])
}

// Put implements Store.
func (s *store) Put(run enum.Run) error {
	data, err := enum.EncodeRun(run)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if len(data) > s.lim.MaxRunBytes {
		return fmt.Errorf("%w: it is %d bytes and the most is %d (run_store.max_run_bytes): raise the setting to keep a run this big", ErrTooLarge, len(data), s.lim.MaxRunBytes)
	}
	k := key{run.WarrantID, run.ID}
	name := recordName(run.WarrantID, run.ID)

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.index[k]; ok {
		return ErrExists
	}
	if len(s.index) >= s.lim.MaxRuns {
		return fmt.Errorf("%w (%d, run_store.max_runs): nothing is deleted to make room, so raise the setting or move older records out of the store", ErrFull, s.lim.MaxRuns)
	}
	if err := s.be.create(name, data); err != nil {
		if errors.Is(err, errNameTaken) {
			// Something is stored under the name that this store did not accept as a
			// record: a file that is damaged, or one that was put there. It is left alone.
			return fmt.Errorf("%w: the place for it is taken by something the store does not accept as a record (see Problems)", ErrExists)
		}
		return fmt.Errorf("runstore: the record could not be stored: %w", err)
	}
	s.index[k] = entry{name: name, sum: summaryOf(run, len(data))}
	return nil
}

// Get implements Store.
func (s *store) Get(warrantID, runID string) (enum.Run, error) {
	k := key{warrantID, runID}
	s.mu.Lock()
	e, ok := s.index[k]
	s.mu.Unlock()
	if !ok {
		return enum.Run{}, ErrNotFound
	}
	data, err := s.be.read(e.name, s.lim.MaxRunBytes)
	if err != nil {
		if errors.Is(err, errTooBig) {
			return enum.Run{}, fmt.Errorf("%w: it is bigger than run_store.max_run_bytes (%d)", ErrUnreadable, s.lim.MaxRunBytes)
		}
		return enum.Run{}, fmt.Errorf("%w: it could not be read", ErrUnreadable)
	}
	run, err := enum.DecodeRun(data)
	if err != nil {
		return enum.Run{}, fmt.Errorf("%w: %w", ErrUnreadable, err)
	}
	// What is read is the run that was asked for. A file that was swapped for another
	// valid record is not that run.
	if run.WarrantID != warrantID || run.ID != runID {
		return enum.Run{}, fmt.Errorf("%w: the record in it is for another run", ErrUnreadable)
	}
	return run, nil
}

// List implements Store.
func (s *store) List(warrantID string) ([]Summary, error) {
	return s.summaries(func(k key) bool { return k.warrant == warrantID }), nil
}

// All implements Store.
func (s *store) All() ([]Summary, error) { return s.summaries(func(key) bool { return true }), nil }

func (s *store) summaries(keep func(key) bool) []Summary {
	s.mu.Lock()
	out := make([]Summary, 0, len(s.index))
	for k, e := range s.index {
		if keep(k) {
			out = append(out, e.sum)
		}
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		switch {
		case !a.StartedAt.Equal(b.StartedAt):
			return a.StartedAt.After(b.StartedAt)
		case a.WarrantID != b.WarrantID:
			return a.WarrantID < b.WarrantID
		}
		return a.ID < b.ID
	})
	return out
}

// accept adds a record that was found already stored, as a store does when it
// opens. It is held to the same checks as a record read: the caller has decoded it.
func (s *store) accept(name string, run enum.Run, size int) {
	s.index[key{run.WarrantID, run.ID}] = entry{name: name, sum: summaryOf(run, size)}
}
