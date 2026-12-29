package runstore

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/enum"
)

// openIn opens a store in a directory the test owns.
func openIn(t *testing.T, dir string, l Limits) *File {
	t.Helper()
	f, err := Open(dir, l)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func recordPath(dir, warrant, run string) string {
	return filepath.Join(dir, recordName(warrant, run)+".json")
}

// storedAs puts a run and returns where its record is.
func storedAs(t *testing.T, f *File, dir string, r enum.Run) string {
	t.Helper()
	if err := f.Put(r); err != nil {
		t.Fatal(err)
	}
	return recordPath(dir, r.WarrantID, r.ID)
}

func problemFiles(f *File) string {
	var out []string
	for _, p := range f.Problems() {
		out = append(out, p.File)
	}
	return strings.Join(out, " ")
}

func TestRunsSurviveClosingAndOpeningTheStoreAgain(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "runs")
	f := openIn(t, dir, lim())
	var runs []enum.Run
	for i := range 4 {
		r := aRun(t, "w-1", fmt.Sprintf("run-%d", i), epoch.Add(time.Duration(i)*time.Hour), 1+i)
		if i == 3 {
			// One of them has all four steps, the offers among them.
			r = anOffersRun(t, "w-1", "run-3", epoch.Add(3*time.Hour), 2)
		}
		runs = append(runs, r)
		if err := f.Put(r); err != nil {
			t.Fatal(err)
		}
	}
	before, _ := f.All()

	g := openIn(t, dir, lim())
	after, _ := g.All()
	if !reflect.DeepEqual(before, after) || len(after) != 4 {
		t.Errorf("the list changed across a reopen:\n before %+v\n  after %+v", before, after)
	}
	for _, r := range runs {
		got, err := g.Get(r.WarrantID, r.ID)
		if err != nil || !reflect.DeepEqual(got, r) {
			t.Errorf("%s: %v", r.ID, err)
		}
	}
	if len(g.Problems()) != 0 {
		t.Errorf("problems after a clean reopen: %+v", g.Problems())
	}
	// A run stored after the reopen is not mistaken for one that was there.
	if err := g.Put(runs[0]); !errors.Is(err, ErrExists) {
		t.Errorf("got %v, want ErrExists", err)
	}
}

func TestTheDirectoryAndTheRecordsAreForTheOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes mean nothing here")
	}
	dir := filepath.Join(t.TempDir(), "made", "runs")
	f := openIn(t, dir, lim())
	path := storedAs(t, f, dir, aRun(t, "w-1", "run-1", epoch, 1))
	for p, want := range map[string]os.FileMode{dir: 0o700, path: 0o600} {
		info, err := os.Stat(p)
		if err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: mode %v (%v), want %v", filepath.Base(p), info.Mode().Perm(), err, want)
		}
	}
}

func TestADirectoryOthersCanWriteToIsRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes mean nothing here")
	}
	for _, mode := range []os.FileMode{0o770, 0o707, 0o777, 0o722} {
		dir := t.TempDir()
		if err := chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(dir, lim()); err == nil || !strings.Contains(err.Error(), "written by other users") {
			t.Errorf("mode %04o: got %v", mode, err)
		}
	}
	// Read access for others is the operator's business.
	dir := t.TempDir()
	if err := chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, lim()); err != nil {
		t.Errorf("mode 0755: %v", err)
	}
}

func TestAPathThatIsNotADirectoryIsRefused(t *testing.T) {
	file := filepath.Join(t.TempDir(), "plain")
	if err := writeFile(file, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(file, lim()); err == nil {
		t.Error("a file was opened as a store")
	}
	if _, err := Open(filepath.Join(file, "below"), lim()); err == nil {
		t.Error("a path below a file was opened as a store")
	}
}

func TestAFileThatIsNotAGoodRecordIsListedLeftAloneAndNeverServed(t *testing.T) {
	dir := t.TempDir()
	f := openIn(t, dir, lim())
	good := aRun(t, "w-1", "good", epoch, 2)
	goodPath := storedAs(t, f, dir, good)
	data, err := readFile(goodPath)
	if err != nil {
		t.Fatal(err)
	}

	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := writeFile(p, b); err != nil {
			t.Fatal(err)
		}
		return p
	}
	hex := func(r enum.Run) string { return recordName(r.WarrantID, r.ID) + ".json" }
	victims := map[string]enum.Run{}
	var untouched = map[string][]byte{}
	damage := func(label string, b []byte) {
		r := aRun(t, "w-1", label, epoch, 2)
		p := write(hex(r), b)
		victims[label] = r
		untouched[p] = b
	}
	damage("cut", data[:len(data)/2])
	damage("flipped", bytes.Replace(data, []byte(`"state":"complete"`), []byte(`"state":"finished"`), 1))
	damage("empty", nil)
	damage("junk", []byte("not json at all\x00\x01"))
	damage("extra", bytes.Replace(data, []byte(`{"id":`), []byte(`{"extra":1,"id":`), 1))
	damage("twice", append(bytes.Clone(data), data...))
	// A valid record that is under another record's name was copied or moved.
	moved := aRun(t, "w-1", "moved", epoch, 1)
	movedData, err := enum.EncodeRun(moved)
	if err != nil {
		t.Fatal(err)
	}
	copyName := recordName("w-1", "elsewhere") + ".json"
	copyPath := write(copyName, append(movedData, '\n'))
	untouched[copyPath] = append(movedData, '\n')
	// Names that are not a record's.
	for name, b := range map[string][]byte{
		"README.txt":                      []byte("hello"),
		"run-1.json":                      data,
		strings.Repeat("A", 64) + ".json": data, // upper-case hex is not the name a hash is written in
		strings.Repeat("a", 63) + ".json": data,
	} {
		p := write(name, b)
		untouched[p] = b
	}
	if err := os.Mkdir(filepath.Join(dir, strings.Repeat("b", 64)+".json"), 0o700); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(goodPath, filepath.Join(dir, strings.Repeat("c", 64)+".json")); err != nil {
			t.Fatal(err)
		}
	}
	// A leftover of a write that ended half way is not a record and not a problem.
	leftover := write(tempPrefix+"123", []byte("half a rec"))

	g := openIn(t, dir, lim())
	list, _ := g.All()
	if len(list) != 1 || list[0].ID != "good" {
		t.Fatalf("the store serves %+v, want only the good record", list)
	}
	for label, r := range victims {
		if _, err := g.Get(r.WarrantID, r.ID); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: got %v, want ErrNotFound", label, err)
		}
	}
	if _, err := g.Get("w-1", "moved"); !errors.Is(err, ErrNotFound) {
		t.Errorf("the copied record is served: %v", err)
	}
	if _, err := g.Get("w-1", "elsewhere"); !errors.Is(err, ErrNotFound) {
		t.Errorf("the copied record is served under the name's ids: %v", err)
	}
	probs := g.Problems()
	wantProblems := len(victims) + 1 /* the copy */ + 4 /* names */ + 1 /* directory */
	if runtime.GOOS != "windows" {
		wantProblems++ // the link
	}
	if len(probs) != wantProblems {
		t.Errorf("%d problems listed, want %d: %+v", len(probs), wantProblems, probs)
	}
	if strings.Contains(problemFiles(g), tempPrefix) {
		t.Errorf("a half-written file is listed: %s", problemFiles(g))
	}
	for _, p := range probs {
		if p.Why == "" || strings.ContainsAny(p.File+p.Why, "\n\x00") {
			t.Errorf("a problem that is not plain: %+v", p)
		}
	}
	// Each file is refused for its own reason, said in words, and a file that is not
	// named for a record is not even read.
	notARecord := "is not a record: a record is named for a hash"
	reasons := map[string]string{
		"README.txt":                         notARecord,
		"run-1.json":                         notARecord,
		strings.Repeat("A", 64) + ".json":    notARecord,
		strings.Repeat("a", 63) + ".json":    notARecord,
		strings.Repeat("b", 64) + ".json":    "not a plain file",
		copyName:                             "not under the name its ids give it",
		recordName("w-1", "empty") + ".json": "cut off or empty",
		recordName("w-1", "cut") + ".json":   "cut off",
	}
	if runtime.GOOS != "windows" {
		reasons[strings.Repeat("c", 64)+".json"] = "not a plain file"
	}
	byFile := map[string]string{}
	for _, p := range probs {
		byFile[p.File] = p.Why
	}
	for file, want := range reasons {
		if why, ok := byFile[file]; !ok || !strings.Contains(why, want) {
			t.Errorf("%s: listed as %q, want a reason that says %q", file, why, want)
		}
	}

	// Nothing the store did changed or removed a file it did not accept.
	for p, b := range untouched {
		got, err := readFile(p)
		if err != nil || !bytes.Equal(got, b) {
			t.Errorf("%s was changed or removed: %v", filepath.Base(p), err)
		}
	}
	if _, err := os.Stat(leftover); err != nil {
		t.Errorf("the leftover temporary file was removed: %v", err)
	}

	// And a run whose place is taken by a file the store did not accept is refused
	// and the file is left as it was.
	for label, r := range victims {
		if err := g.Put(r); !errors.Is(err, ErrExists) {
			t.Errorf("%s: got %v, want ErrExists", label, err)
		}
	}
	for p, b := range untouched {
		if got, _ := readFile(p); !bytes.Equal(got, b) {
			t.Errorf("%s was replaced by a Put", filepath.Base(p))
		}
	}
}

func TestARecordEditedAfterTheStoreOpenedIsNotBelievedWhenItIsRead(t *testing.T) {
	dir := t.TempDir()
	f := openIn(t, dir, Limits{MaxRuns: 10, MaxRunBytes: 1 << 20})
	run := aRun(t, "w-1", "run-1", epoch, 2)
	path := storedAs(t, f, dir, run)
	good, err := readFile(path)
	if err != nil {
		t.Fatal(err)
	}
	other := aRun(t, "w-1", "other", epoch, 2)
	otherData, _ := enum.EncodeRun(other)
	// The same run id under another warrant is another run, and a file swapped for it
	// is not the run that was asked for.
	elsewhereData, _ := enum.EncodeRun(aRun(t, "w-2", "run-1", epoch, 2))

	for name, tc := range map[string]struct {
		content []byte
		want    string
	}{
		"a field changed":                  {bytes.Replace(good, []byte(`"live"`), []byte(`"dead"`), 1), "state"},
		"a name made unplain":              {bytes.Replace(good, []byte(`"n0.example.com"`), []byte(`"N0.example.com"`), 1), "name"},
		"cut short":                        {good[:len(good)-30], "cut off"},
		"another valid record":             {append(otherData, '\n'), "another run"},
		"the same run id, another warrant": {append(elsewhereData, '\n'), "another run"},
		"the same with more behind":        {append(bytes.Clone(good), "{}"...), "after the record"},
		"nothing":                          {nil, "cut off or empty"},
		"bigger than a record may be":      {bytes.Repeat([]byte(" "), 1<<20+1), "run_store.max_run_bytes"},
	} {
		if err := writeFile(path, tc.content); err != nil {
			t.Fatal(err)
		}
		_, err := f.Get("w-1", "run-1")
		if !errors.Is(err, ErrUnreadable) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want ErrUnreadable saying %q", name, err, tc.want)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Get("w-1", "run-1"); !errors.Is(err, ErrUnreadable) {
		t.Errorf("a record that is gone: got %v, want ErrUnreadable", err)
	}
	// It is still listed (the store does not forget what it was told), and the run
	// is still refused as stored: its id is not free to take again.
	if l, _ := f.List("w-1"); len(l) != 1 {
		t.Errorf("%d runs listed", len(l))
	}
	if err := f.Put(run); !errors.Is(err, ErrExists) {
		t.Errorf("got %v", err)
	}
	// Put back as it was, it reads again.
	if err := writeFile(path, good); err != nil {
		t.Fatal(err)
	}
	if got, err := f.Get("w-1", "run-1"); err != nil || !reflect.DeepEqual(got, run) {
		t.Errorf("the record put back: %v", err)
	}
	// A link in its place is not followed.
	if runtime.GOOS != "windows" {
		target := filepath.Join(t.TempDir(), "elsewhere")
		if err := writeFile(target, good); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Get("w-1", "run-1"); !errors.Is(err, ErrUnreadable) {
			t.Errorf("a link in the place of a record was followed: %v", err)
		}
	}
}

func TestAWriteThatFailsStoresNothingAndLeavesNothingBehind(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("needs a directory that cannot be written, which this user can always write")
	}
	dir := filepath.Join(t.TempDir(), "runs")
	f := openIn(t, dir, lim())
	if err := chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = chmod(dir, 0o700) })
	err := f.Put(aRun(t, "w-1", "run-1", epoch, 1))
	if err == nil || errors.Is(err, ErrExists) || errors.Is(err, ErrFull) {
		t.Fatalf("got %v, want a failure to store", err)
	}
	if _, err := f.Get("w-1", "run-1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a run that was not written is known: %v", err)
	}
	if l, _ := f.All(); len(l) != 0 {
		t.Errorf("%d runs listed", len(l))
	}
	// Once the directory can be written again the same run is stored: the failure
	// used up neither the id nor a place.
	if err := chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := f.Put(aRun(t, "w-1", "run-1", epoch, 1)); err != nil {
		t.Errorf("after the directory could be written: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("%d files in the directory, want the one record", len(entries))
	}
}

func TestNoTemporaryFileIsLeftAfterAStoredOrRefusedRun(t *testing.T) {
	dir := t.TempDir()
	f := openIn(t, dir, Limits{MaxRuns: 2, MaxRunBytes: 1 << 20})
	_ = f.Put(aRun(t, "w-1", "a", epoch, 1))
	_ = f.Put(aRun(t, "w-1", "a", epoch, 1)) // exists
	_ = f.Put(aRun(t, "w-1", "b", epoch, 1))
	_ = f.Put(aRun(t, "w-1", "c", epoch, 1)) // full
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !recordFile.MatchString(e.Name()) {
			t.Errorf("a file that is not a record is left: %s", e.Name())
		}
	}
	if len(entries) != 2 {
		t.Errorf("%d files, want 2", len(entries))
	}
}

func TestALimitLoweredAfterRunsWereStoredStillReadsThemAllAndRefusesMore(t *testing.T) {
	dir := t.TempDir()
	f := openIn(t, dir, Limits{MaxRuns: 10, MaxRunBytes: 1 << 20})
	for i := range 4 {
		storedAs(t, f, dir, aRun(t, "w-1", fmt.Sprintf("run-%d", i), epoch.Add(time.Duration(i)*time.Hour), 2))
	}
	g := openIn(t, dir, Limits{MaxRuns: 2, MaxRunBytes: 1 << 20})
	if l, _ := g.All(); len(l) != 4 {
		t.Errorf("%d runs are read, want all 4", len(l))
	}
	if err := g.Put(aRun(t, "w-1", "run-9", epoch, 1)); !errors.Is(err, ErrFull) {
		t.Errorf("got %v, want ErrFull", err)
	}
	// A record over a lowered size limit is not served, and is listed: raising the
	// setting brings it back.
	small := openIn(t, dir, Limits{MaxRuns: 10, MaxRunBytes: 64})
	if l, _ := small.All(); len(l) != 0 {
		t.Errorf("%d runs are read under a 64 byte limit", len(l))
	}
	if p := small.Problems(); len(p) != 4 || !strings.Contains(p[0].Why, "run_store.max_run_bytes") {
		t.Errorf("problems: %+v", p)
	}
	if l, _ := openIn(t, dir, lim()).All(); len(l) != 4 {
		t.Errorf("after raising the limit again: %d runs", len(l))
	}
}

func TestTheNamesOfFilesInTheDirectoryAreCleanedBeforeTheyAreShown(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("these names cannot be made here")
	}
	dir := t.TempDir()
	for _, name := range []string{"line\nbreak", "tab\there", "esc\x1b[31mred", "bidi\u202eflip", strings.Repeat("long", 60), "café"} {
		if err := writeFile(filepath.Join(dir, name), []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	f := openIn(t, dir, lim())
	probs := f.Problems()
	if len(probs) != 6 {
		t.Fatalf("%d problems: %+v", len(probs), probs)
	}
	for _, p := range probs {
		for _, r := range p.File {
			if r != 'é' && (r < 0x21 || r > 0x7e) && r != '…' {
				t.Errorf("the name %q has the character %q", p.File, r)
			}
		}
		if n := len([]rune(p.File)); n > 101 {
			t.Errorf("a name of %d characters is shown", n)
		}
	}
}

func TestADirectoryFullOfJunkGivesAShortListOfProblems(t *testing.T) {
	dir := t.TempDir()
	for i := range maxProblems + 50 {
		if err := writeFile(filepath.Join(dir, fmt.Sprintf("junk-%05d", i)), nil); err != nil {
			t.Fatal(err)
		}
	}
	f := openIn(t, dir, lim())
	probs := f.Problems()
	if len(probs) != maxProblems+1 || !strings.Contains(probs[len(probs)-1].Why, "more files") {
		t.Errorf("%d problems, the last %+v", len(probs), probs[len(probs)-1])
	}
}

func TestTheProblemListIsACopy(t *testing.T) {
	dir := t.TempDir()
	if err := writeFile(filepath.Join(dir, "junk"), nil); err != nil {
		t.Fatal(err)
	}
	f := openIn(t, dir, lim())
	p := f.Problems()
	p[0].File = "changed"
	if f.Problems()[0].File != "junk" {
		t.Error("a change to the list reached the store")
	}
}

// The tests work on files in their own temporary directories, which the linter
// cannot know.

func readFile(p string) ([]byte, error) { return os.ReadFile(p) } //nolint:gosec // a path in the test's own directory

func writeFile(p string, b []byte) error { return os.WriteFile(p, b, 0o600) } //nolint:gosec // a path in the test's own directory

// chmod changes the mode of a directory the test made, to make it unwritable or
// writable by others and back.
func chmod(p string, m os.FileMode) error { return os.Chmod(p, m) } //nolint:gosec // a directory the test made

func TestAFileMuchBiggerThanTheLimitIsNeverReadIntoMemory(t *testing.T) {
	// The size of a file is the file's to say, so the read is bounded, not the check
	// after it: a sparse file of 128 MiB must cost about what the limit does.
	const big = 128 << 20
	limit := Limits{MaxRuns: 5, MaxRunBytes: 1 << 20}
	sparse := func(path string) {
		f, err := os.Create(path) //nolint:gosec // a path in the test's own directory
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(big); err != nil {
			t.Skipf("the file system cannot make a sparse file of this size: %v", err)
		}
		_ = f.Close()
	}
	allocated := func(fn func()) uint64 {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		fn()
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	const most = 16 << 20

	dir := t.TempDir()
	sparse(filepath.Join(dir, recordName("w-1", "huge")+".json"))
	var f *File
	if n := allocated(func() { f = openIn(t, dir, limit) }); n > most {
		t.Errorf("opening a store with a 128 MiB file allocated %d MiB", n>>20)
	}
	if p := f.Problems(); len(p) != 1 || !strings.Contains(p[0].Why, "bigger than a record may be") {
		t.Errorf("problems: %+v", p)
	}

	// And a record that grows after the store opened.
	dir = t.TempDir()
	g := openIn(t, dir, limit)
	path := storedAs(t, g, dir, aRun(t, "w-1", "run-1", epoch, 1))
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	sparse(path)
	var err error
	if n := allocated(func() { _, err = g.Get("w-1", "run-1") }); n > most {
		t.Errorf("reading a record that grew to 128 MiB allocated %d MiB", n>>20)
	}
	if !errors.Is(err, ErrUnreadable) || !strings.Contains(err.Error(), "run_store.max_run_bytes") {
		t.Errorf("got %v", err)
	}
}
