package runstore

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/comasz/tessera/internal/enum"
)

var errGone = errors.New("there is no record under the name")

// File is a Store in a directory, one file for each run.
//
// A file is written whole to a temporary file in the same directory, synced, and
// then linked to its name, which fails if the name is taken: a record appears
// complete or not at all, and never replaces another. Files are readable by their
// owner only. The directory is the operator's own and is refused if anyone else
// can write to it, since a record put there by another user would be read as
// evidence.
type File struct {
	*store
	fb       *dirBackend
	problems []Problem
}

// Problem is a file in the store's directory that the store did not accept as a
// record. It is never served, replaced or deleted.
type Problem struct {
	// File is the name of the file, cleaned.
	File string
	// Why says what is wrong, in words written here: a record that is refused is
	// described by its field names and numbers, never by what it says.
	Why string
}

// maxProblems bounds the list of files the store did not accept, so that a
// directory full of junk does not become a list as long as the directory.
const maxProblems = 1000

// recordFile matches the name of a record: the hash of the ids and a fixed ending.
var recordFile = regexp.MustCompile(`^[0-9a-f]{64}\.json$`)

// tempPrefix starts the name of a file that is being written.
const tempPrefix = ".tmp-"

// Open opens the store in dir, creating the directory (readable and writable by
// its owner only) if it is not there, and reads every record in it. A file that is
// not a valid record is left where it is and listed by Problems; the store still
// opens, so one damaged record does not hide the rest. More records than the limit
// are all kept readable, and Put refuses another until some are moved out.
func Open(dir string, lim Limits) (*File, error) {
	if err := lim.validate(); err != nil {
		return nil, err
	}
	dir = filepath.Clean(dir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("runstore: the directory cannot be made: %w", err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("runstore: the directory cannot be read: %w", err)
	}
	if !info.IsDir() {
		return nil, errors.New("runstore: the store's path is not a directory")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("runstore: the directory can be written by other users (mode %04o): a record put there by someone else would be read as evidence, so remove that permission (chmod go-w)", info.Mode().Perm())
	}
	be := &dirBackend{dir: dir}
	s, err := newStore(lim, be)
	if err != nil {
		return nil, err
	}
	f := &File{store: s, fb: be}
	if err := f.load(); err != nil {
		return nil, err
	}
	return f, nil
}

// Problems lists the files in the directory that the store did not accept, in
// the order of their names.
func (f *File) Problems() []Problem {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Problem(nil), f.problems...)
}

func (f *File) problem(name, why string) {
	if len(f.problems) == maxProblems {
		f.problems = append(f.problems, Problem{File: "…", Why: "there are more files that were not accepted; they are not listed"})
	}
	if len(f.problems) > maxProblems {
		return
	}
	f.problems = append(f.problems, Problem{File: shown(name), Why: why})
}

// shown is a file name as it may be put on a screen: valid text, one line, no
// control or invisible characters, and short.
func shown(name string) string {
	name = strings.ToValidUTF8(name, "?")
	name = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) && r != ' ' {
			return r
		}
		return '?'
	}, name)
	if utf8.RuneCountInString(name) > 100 {
		name = string([]rune(name)[:100]) + "…"
	}
	return name
}

// load reads the directory once.
func (f *File) load() error {
	entries, err := os.ReadDir(f.fb.dir)
	if err != nil {
		return fmt.Errorf("runstore: the directory cannot be listed: %w", err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, e := range entries {
		name := e.Name()
		switch {
		case strings.HasPrefix(name, tempPrefix):
			// A record that was being written when something ended. It was never a record.
			continue
		case !recordFile.MatchString(name):
			f.problem(name, "this is not a record: a record is named for a hash of its ids and ends in .json")
			continue
		case !e.Type().IsRegular():
			f.problem(name, "this is not a plain file (a link or a directory is never followed)")
			continue
		}
		data, err := f.fb.read(strings.TrimSuffix(name, ".json"), f.lim.MaxRunBytes)
		switch {
		case errors.Is(err, errTooBig):
			f.problem(name, fmt.Sprintf("this is bigger than a record may be (run_store.max_run_bytes, %d)", f.lim.MaxRunBytes))
			continue
		case err != nil:
			f.problem(name, "this could not be read")
			continue
		}
		run, err := enum.DecodeRun(data)
		if err != nil {
			f.problem(name, err.Error())
			continue
		}
		if want := recordName(run.WarrantID, run.ID); want+".json" != name {
			f.problem(name, "this is a valid record, but not under the name its ids give it, so it was moved or copied and is not served")
			continue
		}
		f.accept(strings.TrimSuffix(name, ".json"), run, len(data))
	}
	return nil
}

// dirBackend keeps each record in a file in one directory.
type dirBackend struct{ dir string }

func (d *dirBackend) path(name string) string { return filepath.Join(d.dir, name+".json") }

func (d *dirBackend) create(name string, data []byte) error {
	tmp, err := os.CreateTemp(d.dir, tempPrefix+"*")
	if err != nil {
		return err
	}
	defer func() {
		// The temporary name is only ever a name for the bytes while they are written.
		_ = os.Remove(tmp.Name())
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// A hard link appears under its name complete, and fails if the name is taken,
	// which a rename would not: so a record is never replaced, even by a second
	// process, and never seen half written.
	if err := os.Link(tmp.Name(), d.path(name)); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return errNameTaken
		}
		return fmt.Errorf("the record cannot be linked to its name (the store needs a file system that allows hard links): %w", err)
	}
	// Make the new name durable too. A directory that cannot be synced is not an error
	// for the record, which is whole either way.
	if dh, err := os.Open(d.dir); err == nil { //nolint:gosec // the store's own directory
		_ = dh.Sync()
		_ = dh.Close()
	}
	return nil
}

func (d *dirBackend) read(name string, limit int) ([]byte, error) {
	p := d.path(name)
	info, err := os.Lstat(p)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, errGone
		}
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a plain file")
	}
	f, err := os.Open(p) //nolint:gosec // a name made from a hash, in the store's own directory
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, errTooBig
	}
	return data, nil
}
