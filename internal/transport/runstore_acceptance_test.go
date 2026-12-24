package transport_test

import (
	"bytes"
	"context"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/comasz/tessera/internal/enum"
	"github.com/comasz/tessera/internal/enum/runstore"
	"github.com/comasz/tessera/internal/transport"
)

// These keep the runs the real layer makes. Each run is made with the real
// transport, engine and audit log, stored in a directory, read back after the
// store is opened again, and held to be the run that was stored, whatever way it
// ended and whatever the servers said.

// aRunThatEnded returns runs that ended each way a run can, over the real layer.
func runsThatEnded(t *testing.T) map[string]enum.Run {
	t.Helper()
	out := map[string]enum.Run{}
	take := func(name string, run enum.Run, err error) {
		t.Helper()
		if run.ID == "" {
			t.Fatalf("%s: no record came back: %v", name, err)
		}
		out[name] = run
	}

	// A whole run that went well.
	f := aSite(t, transport.ProbeOptions{})
	run, err := enum.Enumerate(t.Context(), f.Prober(), f.Audit(), fullPlan(t), runConfig(f, 2))
	if err != nil {
		t.Fatal(err)
	}
	take("complete", run, err)

	// A warrant revoked in the middle of the service step.
	f = aSite(t, transport.ProbeOptions{})
	var reached atomic.Int64
	f.OnDial(func(string) {
		if reached.Add(1) == 3 {
			f.Revoke()
		}
	})
	cfg := runConfig(f, 1)
	cfg.Services.Ports = []int{22, 443, 8443}
	run, err = enum.Enumerate(t.Context(), f.Prober(), f.Audit(), fullPlan(t), cfg)
	take("revoked", run, err)

	// A log that stops taking records.
	stopAfter := 9
	f = aSite(t, transport.ProbeOptions{AuditStopsAfter: &stopAfter})
	run, err = enum.Enumerate(t.Context(), f.Prober(), f.Audit(), fullPlan(t), runConfig(f, 1))
	take("the log stopped", run, err)

	// The context ends.
	f = aSite(t, transport.ProbeOptions{})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var dialled atomic.Int64
	f.OnDial(func(string) {
		if dialled.Add(1) == 4 {
			cancel()
		}
	})
	cfg = runConfig(f, 1)
	cfg.Services.Ports = []int{22, 443, 8443}
	run, err = enum.Enumerate(ctx, f.Prober(), f.Audit(), fullPlan(t), cfg)
	take("cancelled", run, err)

	// Names that point at space the warrant does not permit.
	dns := map[string]string{"www.example.com": "10.0.0.5", "api.example.com": "169.254.169.254", "quiet.example.com": "192.0.2.12 10.0.0.9"}
	f = transport.NewProbeFixture(t, []string{"www.example.com", "api.example.com", "quiet.example.com"}, dns, transport.ProbeOptions{})
	plan := enum.NewPlan(scopeOf(t, "www.example.com", "api.example.com", "quiet.example.com"), nil)
	run, err = enum.Enumerate(t.Context(), f.Prober(), f.Audit(), plan, runConfig(f, 1))
	take("refused answers", run, err)

	// A server that says everything it can think of.
	f = hostileSite(t)
	run, err = enum.Enumerate(t.Context(), f.Prober(), f.Audit(), enum.NewPlan(scopeOf(t, "www.example.com", "api.example.com"), nil), runConfig(f, 1))
	if err != nil {
		t.Fatal(err)
	}
	take("hostile", run, err)
	return out
}

// hostileSite is a pair of servers whose banners and headers are as hostile as a
// server may be: escape sequences, bidirectional controls, invalid text, very long
// values, a header sent many times, a redirect carrying a token.
func hostileSite(t *testing.T) *transport.ProbeFixture {
	t.Helper()
	dns := map[string]string{"www.example.com": "192.0.2.10", "api.example.com": "192.0.2.11"}
	f := transport.NewProbeFixture(t, []string{"www.example.com", "api.example.com"}, dns, transport.ProbeOptions{})
	bidi := string(rune(0x202e))
	f.Serve("192.0.2.10:22", "SSH-2.0-x\x1b[2J\x00\x01"+bidi+strings.Repeat("A", 6000)+"\r\n")
	f.ServeWeb("192.0.2.10:80", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		h := w.Header()
		h.Set("Server", "café "+bidi+strings.Repeat("s", 3000))
		for range 40 {
			h.Add("X-Powered-By", "PHP/5.6\t"+strings.Repeat("p", 300))
		}
		h.Set("Strict-Transport-Security", "max-age=0;\t\tincludeSubDomains")
		h.Set("Set-Cookie", "session=SECRETSESSIONVALUE")
		h.Set("Location", "https://www.example.com/path?token=SECRETTOKEN#SECRETFRAGMENT")
		w.WriteHeader(http.StatusMovedPermanently)
	}))
	f.ServeWeb("192.0.2.11:80", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "%zz:::not a url")
		w.WriteHeader(http.StatusFound)
	}))
	return f
}

func TestEveryRunTheRealLayerMakesIsKeptAndReadBackAfterTheStoreIsOpenedAgain(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "runs")
	f := aSite(t, transport.ProbeOptions{})
	lim := runstore.LimitsFrom(f.Settings().RunStore)
	store, err := runstore.Open(dir, lim)
	if err != nil {
		t.Fatal(err)
	}
	runs := runsThatEnded(t)
	for name, run := range runs {
		// Each scenario used its own warrant and run ids ("w-1" and "run-1"), so keep
		// them apart the way a person would: by giving the stored run its own id.
		run.ID = strings.ReplaceAll(name, " ", "-")
		runs[name] = run
		if err := store.Put(run); err != nil {
			t.Errorf("%s: the run cannot be kept: %v", name, err)
		}
	}
	reopened, err := runstore.Open(dir, lim)
	if err != nil {
		t.Fatal(err)
	}
	for name, run := range runs {
		got, err := reopened.Get(run.WarrantID, run.ID)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if !reflect.DeepEqual(got, run) {
			t.Errorf("%s: the run read back is not the run that was kept", name)
		}
		if got.Consistent() != run.Consistent() || got.State != run.State {
			t.Errorf("%s: state or audit check changed", name)
		}
	}
	if p := reopened.Problems(); len(p) != 0 {
		t.Errorf("problems in the store: %+v", p)
	}
	list, err := reopened.List("w-1")
	if err != nil || len(list) != len(runs) {
		t.Errorf("%d runs listed (%v), want %d", len(list), err, len(runs))
	}
	// The states the runs ended in are the ones the scenarios meant, so the test
	// is about the runs it says it is about.
	want := map[string]enum.RunState{
		"complete": enum.RunComplete, "revoked": enum.RunStopped, "the log stopped": enum.RunStopped,
		"cancelled": enum.RunCancelled, "refused answers": enum.RunComplete, "hostile": enum.RunComplete,
	}
	for name, state := range want {
		if runs[name].State != state {
			t.Errorf("%s ended %s, want %s", name, runs[name].State, state)
		}
	}
}

func TestWhatAHostileServerSaidIsNotInTheRecordThatIsKept(t *testing.T) {
	f := hostileSite(t)
	run, err := enum.Enumerate(t.Context(), f.Prober(), f.Audit(), enum.NewPlan(scopeOf(t, "www.example.com", "api.example.com"), nil), runConfig(f, 1))
	if err != nil {
		t.Fatal(err)
	}
	b, err := enum.EncodeRun(run)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range [][]byte{[]byte("SECRETSESSIONVALUE"), []byte("SECRETTOKEN"), []byte("SECRETFRAGMENT"), []byte("\x1b"), {0}, []byte("\\u202e")} {
		if bytes.Contains(b, secret) {
			t.Errorf("the record holds %q", secret)
		}
	}
	// What a person would want from it is there: the banner cleaned, the server's
	// own words cut at the limit, the redirect without its query.
	www := servicesOf(t, run.Services.Result, "www.example.com")
	if p := servicePort(t, www, 22); p.State != enum.PortOpen || p.Service == nil || !strings.HasPrefix(p.Service.Banner, "SSH-2.0-x.") {
		t.Errorf("the SSH port = %+v", p)
	}
	if !bytes.Contains(b, []byte(`"path":"/path"`)) {
		t.Errorf("the redirect's path is not in the record as the path alone")
	}
	if _, err := enum.DecodeRun(b); err != nil {
		t.Errorf("the record cannot be read: %v", err)
	}
}
