package runstore

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/authz"
	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/settings"
	"github.com/comasz/tessera/internal/transport"
)

// prober is the smallest prober a run can be made with: a name resolves to a
// documentation address and a connection is accepted for the names that are
// listed as live. It writes a real audit log the way the transport does, so the
// runs made with it are the ones Enumerate really returns.
type prober struct {
	bind transport.Binding
	log  *authz.AuditLog
	live map[string]bool
}

func (p *prober) record(action, target string) {
	_, _ = p.log.Append(authz.Entry{
		WarrantID: p.bind.WarrantID, RunID: p.bind.RunID, Action: action, Target: target,
		Tier: p.bind.Tier.String(), Outcome: authz.OutcomeAllowed,
	})
}

func (p *prober) Binding() transport.Binding { return p.bind }

func (p *prober) Resolve(_ context.Context, host string) (*transport.Resolution, error) {
	p.record(transport.ActionResolve, host)
	return &transport.Resolution{Host: host, Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.1")}}, nil
}

func (p *prober) Banner(_ context.Context, host string, port int) (*transport.Banner, error) {
	p.record(transport.ActionBanner, host)
	if p.live[host] {
		return &transport.Banner{Addr: netip.MustParseAddr("192.0.2.1"), Port: uint16(port), Data: []byte("hello\r\n")}, nil //nolint:gosec // test ports are small
	}
	return nil, errors.New("connection refused")
}

func (p *prober) Handshake(context.Context, string, int, transport.HandshakeOptions) (*transport.Handshake, error) {
	return nil, errors.New("not used by this run")
}

func (p *prober) Page(context.Context, string, int, bool) (*transport.Page, error) {
	return nil, errors.New("not used by this run")
}

func (p *prober) Offer(context.Context, string, int, string) (*transport.OfferResult, error) {
	return nil, errors.New("not used by this run")
}

// tlsProber is a prober for a run of all four steps: every name is live and silent on
// 443, the handshake completes, and the server takes TLS 1.2 and declines the rest of
// the offers. It writes the audit records the transport writes.
type tlsProber struct{ prober }

func (p *tlsProber) Banner(_ context.Context, host string, port int) (*transport.Banner, error) {
	p.record(transport.ActionBanner, host)
	return &transport.Banner{Addr: netip.MustParseAddr("192.0.2.1"), Port: uint16(port)}, nil //nolint:gosec // test ports are small
}

func (p *tlsProber) Handshake(_ context.Context, host string, port int, _ transport.HandshakeOptions) (*transport.Handshake, error) {
	p.record(transport.ActionHandshake, host)
	return &transport.Handshake{Addr: netip.MustParseAddr("192.0.2.1"), Port: uint16(port), Version: tls.VersionTLS13, CipherSuite: tls.TLS_AES_128_GCM_SHA256}, nil //nolint:gosec // test ports are small
}

func (p *tlsProber) Page(_ context.Context, host string, port int, secure bool) (*transport.Page, error) {
	p.record(transport.ActionGet, host)
	return &transport.Page{Port: port, Secure: secure, Status: 204, Proto: "HTTP/1.1"}, nil
}

func (p *tlsProber) Offer(_ context.Context, host string, port int, offer string) (*transport.OfferResult, error) {
	p.record(transport.ActionOffer, host)
	r := &transport.OfferResult{Offer: offer, Addr: netip.MustParseAddr("192.0.2.1"), Port: uint16(port), Answer: transport.AnswerDeclinedByAlert} //nolint:gosec // test ports are small
	if offer == settings.TLSOffer12 {
		r.Answer, r.Version, r.CipherSuite = transport.AnswerAccepted, tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
	}
	return r, nil
}

// anOffersRun is a finished run of all four steps over n names, each with a TLS
// server on 443.
func anOffersRun(t testing.TB, warrantID, runID string, at time.Time, n int) enum.Run {
	t.Helper()
	p := &tlsProber{prober{
		bind: transport.Binding{WarrantID: warrantID, RunID: runID, Tier: authz.TierActiveSafe},
		log:  authz.NewAuditLog(&authz.MemorySink{}),
	}}
	var plan enum.Plan
	for i := range n {
		plan.Targets = append(plan.Targets, enum.Target{Name: fmt.Sprintf("n%d.example.com", i), Origin: enum.OriginWarrant})
	}
	def := settings.Default()
	cfg := enum.RunConfigFrom(def.Enum, def.TCP)
	cfg.Liveness.Ports, cfg.Services.Ports = []int{443}, []int{443}
	cfg.Web.Endpoints = []enum.WebEndpoint{{Port: 443, Secure: true}}
	cfg.TLS.Offers = []string{settings.TLSOffer10, settings.TLSOffer12, settings.TLSOffer13}
	cfg.Now = func() time.Time { return at }
	run, err := enum.Enumerate(t.Context(), p, p.log, plan, cfg)
	if err != nil {
		t.Fatalf("the run the test starts from failed: %v", err)
	}
	if run.TLS.State != enum.StepDone || run.TLS.Result.Offers != 3*n {
		t.Fatalf("the offers step did not put its offers: %+v", run.TLS.StepInfo)
	}
	return run
}

// aRun is a finished run of the liveness step alone, under these ids, begun at
// the given time, over n names of which the first is live.
func aRun(t testing.TB, warrantID, runID string, at time.Time, n int) enum.Run {
	t.Helper()
	p := &prober{
		bind: transport.Binding{WarrantID: warrantID, RunID: runID, Tier: authz.TierActiveSafe},
		log:  authz.NewAuditLog(&authz.MemorySink{}),
		live: map[string]bool{"n0.example.com": true},
	}
	var plan enum.Plan
	for i := range n {
		plan.Targets = append(plan.Targets, enum.Target{Name: fmt.Sprintf("n%d.example.com", i), Origin: enum.OriginWarrant})
	}
	cfg := enum.RunConfig{
		Liveness: enum.Config{Ports: []int{443}, MaxHosts: 1000, Concurrency: 1},
		Now:      func() time.Time { return at },
	}
	run, err := enum.Enumerate(t.Context(), p, p.log, plan, cfg)
	if err != nil {
		t.Fatalf("the run the test starts from failed: %v", err)
	}
	return run
}

var epoch = time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)

func lim() Limits { return Limits{MaxRuns: 50, MaxRunBytes: 1 << 20} }

// kinds builds each kind of store, so that what must hold of both is tested once.
var kinds = map[string]func(t *testing.T, lim Limits) Store{
	"memory": func(t *testing.T, lim Limits) Store {
		s, err := NewMemory(lim)
		if err != nil {
			t.Fatal(err)
		}
		return s
	},
	"file": func(t *testing.T, lim Limits) Store {
		s, err := Open(filepath.Join(t.TempDir(), "runs"), lim)
		if err != nil {
			t.Fatal(err)
		}
		return s
	},
}

func eachKind(t *testing.T, fn func(t *testing.T, mk func(Limits) Store)) {
	t.Helper()
	for name, build := range kinds {
		t.Run(name, func(t *testing.T) { fn(t, func(l Limits) Store { return build(t, l) }) })
	}
}

func TestARunIsStoredAndReadBackWhole(t *testing.T) {
	eachKind(t, func(t *testing.T, mk func(Limits) Store) {
		s := mk(lim())
		run := aRun(t, "w-1", "run-1", epoch, 3)
		if err := s.Put(run); err != nil {
			t.Fatal(err)
		}
		got, err := s.Get("w-1", "run-1")
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, run) {
			t.Errorf("the run read back is not the run stored:\n stored %+v\n   read %+v", run, got)
		}
		// What is returned is a copy: changing it changes nothing in the store.
		got.Liveness.Result.Hosts[0].Name = "changed.example.com"
		got.WarrantID = "x"
		again, err := s.Get("w-1", "run-1")
		if err != nil || !reflect.DeepEqual(again, run) {
			t.Errorf("a change to a returned run reached the store: %v", err)
		}
	})
}

func TestARunWithTheOffersStepIsStoredAndReadBackWhole(t *testing.T) {
	eachKind(t, func(t *testing.T, mk func(Limits) Store) {
		s := mk(lim())
		run := anOffersRun(t, "w-1", "run-1", epoch, 3)
		if err := s.Put(run); err != nil {
			t.Fatal(err)
		}
		got, err := s.Get("w-1", "run-1")
		if err != nil || !reflect.DeepEqual(got, run) {
			t.Fatalf("the run read back is not the run stored: %v", err)
		}
		if len(got.TLS.Result.Hosts) != 3 || got.TLS.Result.Count(enum.OfferAccepted) != 3 {
			t.Errorf("what the offers found did not come back: %+v", got.TLS.Result)
		}
		// What is returned is a copy of every step, the offers included.
		got.TLS.Result.Hosts[0].Ports[0].Offers[0].Why = "changed"
		got.TLS.Audit.Lines[0].Asked = 99
		again, err := s.Get("w-1", "run-1")
		if err != nil || !reflect.DeepEqual(again, run) {
			t.Errorf("a change to the offers of a returned run reached the store: %v", err)
		}
		if list, err := s.All(); err != nil || len(list) != 1 || !list[0].Consistent || list[0].Records != run.Records {
			t.Errorf("the summary = %+v, %v", list, err)
		}
	})
}

func TestARunWhoseOffersDisagreeWithItsServicesIsNotStored(t *testing.T) {
	eachKind(t, func(t *testing.T, mk func(Limits) Store) {
		s := mk(lim())
		run := anOffersRun(t, "w-1", "run-1", epoch, 2)
		run.TLS.Result.Hosts[1].Ports[0].Port = 8443
		if err := s.Put(run); !errors.Is(err, enum.ErrBadRecord) {
			t.Fatalf("got %v, want ErrBadRecord", err)
		}
		if list, _ := s.All(); len(list) != 0 {
			t.Errorf("a refused run was listed: %+v", list)
		}
	})
}

func TestAStoredRunIsNeverReplaced(t *testing.T) {
	eachKind(t, func(t *testing.T, mk func(Limits) Store) {
		s := mk(lim())
		first := aRun(t, "w-1", "run-1", epoch, 2)
		if err := s.Put(first); err != nil {
			t.Fatal(err)
		}
		// The same ids with other findings, and the very same run again.
		other := aRun(t, "w-1", "run-1", epoch.Add(time.Hour), 5)
		for name, r := range map[string]enum.Run{"other findings": other, "the same run": first} {
			if err := s.Put(r); !errors.Is(err, ErrExists) {
				t.Errorf("%s: got %v, want ErrExists", name, err)
			}
		}
		got, err := s.Get("w-1", "run-1")
		if err != nil || !reflect.DeepEqual(got, first) {
			t.Errorf("the first record was changed: %v", err)
		}
		if list, _ := s.All(); len(list) != 1 {
			t.Errorf("%d runs are listed, want 1", len(list))
		}
	})
}

func TestARunThatIsNotAValidRecordIsNotStored(t *testing.T) {
	eachKind(t, func(t *testing.T, mk func(Limits) Store) {
		s := mk(lim())
		run := aRun(t, "w-1", "run-1", epoch, 2)
		run.Liveness.Result.Hosts[0].Name = "NOT A NAME"
		if err := s.Put(run); !errors.Is(err, enum.ErrBadRecord) {
			t.Fatalf("got %v, want ErrBadRecord", err)
		}
		if _, err := s.Get("w-1", "run-1"); !errors.Is(err, ErrNotFound) {
			t.Errorf("got %v, want ErrNotFound", err)
		}
		if list, _ := s.All(); len(list) != 0 {
			t.Errorf("%d runs are listed", len(list))
		}
		// A run with no ids is not a record either.
		if err := s.Put(enum.Run{}); !errors.Is(err, enum.ErrBadRecord) {
			t.Errorf("an empty run: got %v", err)
		}
	})
}

func TestTheNumberOfRunsIsBoundedAndNothingIsDeletedToMakeRoom(t *testing.T) {
	eachKind(t, func(t *testing.T, mk func(Limits) Store) {
		s := mk(Limits{MaxRuns: 2, MaxRunBytes: 1 << 20})
		for i := range 2 {
			if err := s.Put(aRun(t, "w-1", fmt.Sprintf("run-%d", i), epoch.Add(time.Duration(i)*time.Hour), 2)); err != nil {
				t.Fatal(err)
			}
		}
		err := s.Put(aRun(t, "w-1", "run-2", epoch.Add(2*time.Hour), 2))
		if !errors.Is(err, ErrFull) || !strings.Contains(err.Error(), "run_store.max_runs") {
			t.Fatalf("got %v, want ErrFull naming the setting", err)
		}
		// The oldest is still there, and so is the newer one.
		for i := range 2 {
			if _, err := s.Get("w-1", fmt.Sprintf("run-%d", i)); err != nil {
				t.Errorf("run-%d: %v", i, err)
			}
		}
		if _, err := s.Get("w-1", "run-2"); !errors.Is(err, ErrNotFound) {
			t.Errorf("the refused run is stored: %v", err)
		}
	})
}

func TestTheSizeOfARecordIsBoundedAndNothingIsLeftBehind(t *testing.T) {
	eachKind(t, func(t *testing.T, mk func(Limits) Store) {
		small := aRun(t, "w-1", "run-1", epoch, 1)
		big := aRun(t, "w-1", "run-2", epoch, 30)
		small1, _ := enum.EncodeRun(small)
		big1, _ := enum.EncodeRun(big)
		if len(big1) < 3*len(small1) {
			t.Fatalf("the test runs are too alike in size: %d and %d", len(small1), len(big1))
		}
		s := mk(Limits{MaxRuns: 5, MaxRunBytes: len(small1) + 1 + 16})
		if err := s.Put(small); err != nil {
			t.Fatal(err)
		}
		err := s.Put(big)
		if !errors.Is(err, ErrTooLarge) || !strings.Contains(err.Error(), "run_store.max_run_bytes") {
			t.Fatalf("got %v, want ErrTooLarge naming the setting", err)
		}
		if _, err := s.Get("w-1", "run-2"); !errors.Is(err, ErrNotFound) {
			t.Errorf("the refused run is stored: %v", err)
		}
		// The line break is part of the record, so a limit that is the record's length
		// without it is too small by one.
		tight := mk(Limits{MaxRuns: 5, MaxRunBytes: len(small1)})
		if err := tight.Put(small); !errors.Is(err, ErrTooLarge) {
			t.Errorf("a limit one short: got %v", err)
		}
		exact := mk(Limits{MaxRuns: 5, MaxRunBytes: len(small1) + 1})
		if err := exact.Put(small); err != nil {
			t.Errorf("a limit exactly the size: %v", err)
		}
	})
}

func TestARunIsListedByItsWarrantNewestFirst(t *testing.T) {
	eachKind(t, func(t *testing.T, mk func(Limits) Store) {
		s := mk(lim())
		put := func(w, id string, h int) {
			if err := s.Put(aRun(t, w, id, epoch.Add(time.Duration(h)*time.Hour), 2)); err != nil {
				t.Fatal(err)
			}
		}
		put("w-1", "old", 0)
		put("w-2", "other", 1)
		put("w-1", "new", 5)
		put("w-1", "mid", 2)
		ids := func(l []Summary) string {
			var out []string
			for _, x := range l {
				out = append(out, x.WarrantID+"/"+x.ID)
			}
			return strings.Join(out, " ")
		}
		l1, _ := s.List("w-1")
		if got := ids(l1); got != "w-1/new w-1/mid w-1/old" {
			t.Errorf("w-1 lists %s", got)
		}
		all, _ := s.All()
		if got := ids(all); got != "w-1/new w-1/mid w-2/other w-1/old" {
			t.Errorf("all lists %s", got)
		}
		none, err := s.List("w-9")
		if err != nil || len(none) != 0 || none == nil {
			t.Errorf("an unknown warrant lists %v (%v), want an empty list", none, err)
		}
		if blank, _ := s.List(""); len(blank) != 0 {
			t.Errorf("a blank warrant lists %d runs", len(blank))
		}
	})
}

func TestASummaryHoldsWhatTheRecordSaysAboutTheRun(t *testing.T) {
	eachKind(t, func(t *testing.T, mk func(Limits) Store) {
		s := mk(lim())
		run := aRun(t, "w-1", "run-1", epoch, 4)
		if err := s.Put(run); err != nil {
			t.Fatal(err)
		}
		b, _ := enum.EncodeRun(run)
		l, _ := s.List("w-1")
		want := Summary{
			ID: "run-1", WarrantID: "w-1", Tier: authz.TierActiveSafe, StartedAt: epoch, EndedAt: epoch,
			State: enum.RunComplete, Names: 4, Live: 1, Records: run.Records, Consistent: true, Bytes: len(b) + 1,
		}
		if len(l) != 1 || !reflect.DeepEqual(l[0], want) {
			t.Errorf("summary %+v, want %+v", l, want)
		}
		if run.Records != 4+4 {
			t.Errorf("the run says %d records, want 8 (4 lookups and 4 contacts)", run.Records)
		}
	})
}

func TestTheSameRunIdUnderTwoWarrantsIsTwoRuns(t *testing.T) {
	eachKind(t, func(t *testing.T, mk func(Limits) Store) {
		s := mk(lim())
		a, b := aRun(t, "w-1", "run-1", epoch, 1), aRun(t, "w-2", "run-1", epoch, 3)
		if err := s.Put(a); err != nil {
			t.Fatal(err)
		}
		if err := s.Put(b); err != nil {
			t.Fatalf("the second warrant's run was refused: %v", err)
		}
		for _, r := range []enum.Run{a, b} {
			got, err := s.Get(r.WarrantID, r.ID)
			if err != nil || !reflect.DeepEqual(got, r) {
				t.Errorf("%s/%s: %v", r.WarrantID, r.ID, err)
			}
		}
		// And the framing keeps pairs that run together apart.
		if recordName("ab", "c") == recordName("a", "bc") || recordName("a:b", "c") == recordName("a", "b:c") {
			t.Error("two pairs of ids share a file name")
		}
	})
}

func TestIdsOfAnyShapeNeverBecomeAPathAndAnUnknownRunIsNotFound(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "inner", "runs")
	s, err := Open(dir, lim())
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{"../../etc/passwd", "a/b", "..", ".", "C:\\x", "run name with spaces", "con", "nul.json", "é\u00e8", "%2e%2e%2f", "-rf", "run-1.json", strings.Repeat("r", 128)}
	for i, id := range ids {
		if err := s.Put(aRun(t, id, id, epoch.Add(time.Duration(i)*time.Minute), 1)); err != nil {
			t.Errorf("%q: %v", id, err)
		}
	}
	var seen []string
	err = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		seen = append(seen, rel)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Nothing outside the store's directory, and in it only files named for a hash.
	for _, rel := range seen {
		parts := strings.Split(rel, string(filepath.Separator))
		switch {
		case rel == "." || rel == "inner" || rel == filepath.Join("inner", "runs"):
		case len(parts) == 3 && recordFile.MatchString(parts[2]):
		default:
			t.Errorf("an unexpected path in the tree: %q", rel)
		}
	}
	if len(seen) != 3+len(ids) {
		t.Errorf("%d paths, want the directories and one file for each of %d runs: %v", len(seen), len(ids), seen)
	}
	reopened, err := Open(dir, lim())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if _, err := reopened.Get(id, id); err != nil {
			t.Errorf("%q: %v", id, err)
		}
		// An id that was never stored is not found, whatever it looks like.
		if _, err := reopened.Get(id+"x", id); !errors.Is(err, ErrNotFound) {
			t.Errorf("%q: got %v", id+"x", err)
		}
	}
	if p := reopened.Problems(); len(p) != 0 {
		t.Errorf("problems: %+v", p)
	}
}

func TestSeveralWritersOfTheSameRunStoreItOnce(t *testing.T) {
	eachKind(t, func(t *testing.T, mk func(Limits) Store) {
		s := mk(lim())
		runs := make([]enum.Run, 12)
		for i := range runs {
			runs[i] = aRun(t, "w-1", "run-1", epoch.Add(time.Duration(i)*time.Minute), 1+i%3)
		}
		var wg sync.WaitGroup
		var stored, existed atomic.Int32
		for _, r := range runs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				switch err := s.Put(r); {
				case err == nil:
					stored.Add(1)
				case errors.Is(err, ErrExists):
					existed.Add(1)
				default:
					t.Errorf("unexpected: %v", err)
				}
			}()
		}
		wg.Wait()
		if stored.Load() != 1 || int(existed.Load()) != len(runs)-1 {
			t.Errorf("%d stored and %d refused, want 1 and %d", stored.Load(), existed.Load(), len(runs)-1)
		}
		if _, err := s.Get("w-1", "run-1"); err != nil {
			t.Errorf("the stored run cannot be read: %v", err)
		}
	})
}

func TestSeveralWritersNeverGoOverTheLimit(t *testing.T) {
	eachKind(t, func(t *testing.T, mk func(Limits) Store) {
		s := mk(Limits{MaxRuns: 3, MaxRunBytes: 1 << 20})
		var wg sync.WaitGroup
		var stored, full atomic.Int32
		for i := range 10 {
			r := aRun(t, "w-1", fmt.Sprintf("run-%d", i), epoch.Add(time.Duration(i)*time.Minute), 1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				switch err := s.Put(r); {
				case err == nil:
					stored.Add(1)
				case errors.Is(err, ErrFull):
					full.Add(1)
				default:
					t.Errorf("unexpected: %v", err)
				}
			}()
		}
		wg.Wait()
		if stored.Load() != 3 || full.Load() != 7 {
			t.Errorf("%d stored and %d refused, want 3 and 7", stored.Load(), full.Load())
		}
		if l, _ := s.All(); len(l) != 3 {
			t.Errorf("%d listed", len(l))
		}
	})
}

func TestAStoreNeedsLimits(t *testing.T) {
	for _, l := range []Limits{{}, {MaxRuns: 1}, {MaxRunBytes: 1}, {MaxRuns: -1, MaxRunBytes: 10}} {
		if _, err := NewMemory(l); err == nil {
			t.Errorf("%+v: a memory store was made", l)
		}
		dir := filepath.Join(t.TempDir(), "runs")
		if _, err := Open(dir, l); err == nil {
			t.Errorf("%+v: a file store was opened", l)
		}
		if _, err := os.Stat(dir); err == nil {
			t.Errorf("%+v: a directory was made for a store with no limits", l)
		}
	}
}

func TestTheLimitsComeFromTheSettings(t *testing.T) {
	d := settings.Default().RunStore
	got := LimitsFrom(d)
	if got.MaxRuns != d.MaxRuns || got.MaxRunBytes != d.MaxRunBytes || got.MaxRuns != 200 || got.MaxRunBytes != 16<<20 {
		t.Errorf("limits %+v from %+v", got, d)
	}
	if _, err := NewMemory(got); err != nil {
		t.Error(err)
	}
}

func TestRunsThatBeganTogetherAreListedInAFixedOrder(t *testing.T) {
	eachKind(t, func(t *testing.T, mk func(Limits) Store) {
		s := mk(lim())
		for _, id := range [][2]string{{"w-2", "b"}, {"w-1", "b"}, {"w-2", "a"}, {"w-1", "a"}} {
			if err := s.Put(aRun(t, id[0], id[1], epoch, 1)); err != nil {
				t.Fatal(err)
			}
		}
		l, _ := s.All()
		var got []string
		for _, x := range l {
			got = append(got, x.WarrantID+"/"+x.ID)
		}
		if strings.Join(got, " ") != "w-1/a w-1/b w-2/a w-2/b" {
			t.Errorf("listed %v", got)
		}
	})
}
