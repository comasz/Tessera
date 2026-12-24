package settings

import (
	"strings"
	"testing"
)

func TestRunStoreDefaultsAndPartialOverride(t *testing.T) {
	d := Default().RunStore
	if d.MaxRuns != 200 || d.MaxRunBytes != 16<<20 {
		t.Fatalf("documented default changed: %+v", d)
	}
	s, err := Parse(strings.NewReader(`{"run_store":{"max_runs":5}}`))
	if err != nil {
		t.Fatal(err)
	}
	if s.RunStore.MaxRuns != 5 || s.RunStore.MaxRunBytes != 16<<20 {
		t.Fatalf("override lost a default: %+v", s.RunStore)
	}
}

func TestRunStoreBoundsAreEnforcedAndNameTheSetting(t *testing.T) {
	for _, in := range []string{
		`{"run_store":{"max_runs":1}}`,
		`{"run_store":{"max_runs":10000}}`,
		`{"run_store":{"max_run_bytes":65536}}`,
		`{"run_store":{"max_run_bytes":268435456}}`,
	} {
		if _, err := Parse(strings.NewReader(in)); err != nil {
			t.Errorf("%s: %v", in, err)
		}
	}
	for in, setting := range map[string]string{
		`{"run_store":{"max_runs":0}}`:               "run_store.max_runs",
		`{"run_store":{"max_runs":-1}}`:              "run_store.max_runs",
		`{"run_store":{"max_runs":10001}}`:           "run_store.max_runs",
		`{"run_store":{"max_run_bytes":0}}`:          "run_store.max_run_bytes",
		`{"run_store":{"max_run_bytes":65535}}`:      "run_store.max_run_bytes",
		`{"run_store":{"max_run_bytes":268435457}}`:  "run_store.max_run_bytes",
		`{"run_store":{"max_run_bytes":-1048576}}`:   "run_store.max_run_bytes",
		`{"run_store":{"max_run_bytes":9223372036}}`: "run_store.max_run_bytes",
	} {
		_, err := Parse(strings.NewReader(in))
		if err == nil || !strings.Contains(err.Error(), setting) {
			t.Errorf("%s: got %v, want a refusal that names %s", in, err, setting)
		}
	}
	// Not numbers, or not settings at all: refused as a file.
	for _, in := range []string{
		`{"run_store":{"max_runs":"5"}}`,
		`{"run_store":{"max_run_bytes":1e6}}`,
		`{"run_store":{"max_run":5}}`,
		`{"runstore":{"max_runs":5}}`,
	} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("%s was accepted", in)
		}
	}
	// A Settings built in code cannot skip the check either.
	s := Default()
	s.RunStore.MaxRuns = 0
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "run_store.max_runs") {
		t.Fatalf("got %v", err)
	}
}

// The ceilings are what the stored form of a run is judged by, so each must be
// exactly the most the settings accept: one more is refused. If a bound in
// Validate moves and its ceiling does not, this fails.
func TestEveryCeilingIsTheMostTheSettingsAccept(t *testing.T) {
	c := EnumCeilings()
	for _, tc := range []struct {
		name    string
		ceiling int
		set     func(*Settings, int)
	}{
		{"enum.max_hosts", c.Hosts, func(s *Settings, n int) { s.Enum.MaxHosts = n }},
		{"network.max_resolved_addresses", c.ResolvedAddresses, func(s *Settings, n int) { s.Network.MaxResolvedAddresses = n }},
		{"tcp.max_banner_bytes", c.BannerBytes, func(s *Settings, n int) { s.TCP.MaxBannerBytes = n }},
		{"enum.max_banner_chars", c.BannerChars, func(s *Settings, n int) { s.Enum.MaxBannerChars = n }},
		{"enum.max_cert_names", c.CertNames, func(s *Settings, n int) { s.Enum.MaxCertNames = n }},
		{"enum.max_header_chars", c.HeaderChars, func(s *Settings, n int) { s.Enum.MaxHeaderChars = n }},
	} {
		at := Default()
		tc.set(&at, tc.ceiling)
		if err := at.Validate(); err != nil {
			t.Errorf("%s: the ceiling %d is refused: %v", tc.name, tc.ceiling, err)
		}
		over := Default()
		tc.set(&over, tc.ceiling+1)
		if err := over.Validate(); err == nil || !strings.Contains(err.Error(), tc.name) {
			t.Errorf("%s: one over the ceiling (%d) was accepted: %v", tc.name, tc.ceiling+1, err)
		}
	}
	// The port counts: a list at the ceiling passes, one more is refused. The
	// ports are taken from the full list the operator may probe.
	many := make([]int, 0, 40)
	for p := 1000; p < 1040; p++ {
		many = append(many, p)
	}
	for _, tc := range []struct {
		name    string
		ceiling int
		set     func(*Settings, []int)
	}{
		{"enum.liveness_ports", c.LivenessPorts, func(s *Settings, l []int) { s.Enum.LivenessPorts = l }},
		{"enum.service_ports", c.ServicePorts, func(s *Settings, l []int) { s.Enum.ServicePorts = l }},
		{"enum.https_ports", c.WebPorts, func(s *Settings, l []int) { s.Enum.HTTPSPorts, s.Enum.HTTPPorts = l, nil }},
	} {
		for n, wantOK := range map[int]bool{tc.ceiling: true, tc.ceiling + 1: false} {
			s := Default()
			s.Checks.Ports = many
			// The other lists name ports of the default list, so they are emptied.
			s.Enum.LivenessPorts, s.Enum.ServicePorts, s.Enum.HTTPSPorts, s.Enum.HTTPPorts = nil, nil, nil, nil
			tc.set(&s, many[:n])
			err := s.Validate()
			if wantOK && err != nil {
				t.Errorf("%s: %d ports (the ceiling) refused: %v", tc.name, n, err)
			}
			if !wantOK && (err == nil || !strings.Contains(err.Error(), tc.name)) {
				t.Errorf("%s: %d ports (over the ceiling) accepted: %v", tc.name, n, err)
			}
		}
	}
	if c.LivenessPorts != MaxLivenessPorts || c.ServicePorts != MaxServicePorts || c.WebPorts != MaxWebPorts {
		t.Errorf("port ceilings differ from the exported maxima: %+v", c)
	}
}
