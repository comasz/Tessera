package settings

import (
	"strings"
	"testing"
)

func TestPostureDefaultsAndPartialOverride(t *testing.T) {
	d := Default().Posture
	if d.MaxObservations != 1000 || d.MaxEvidence != 8 || d.MaxFactChars != 512 {
		t.Fatalf("documented default changed: %+v", d)
	}
	// An absent section keeps the defaults, and a setting named alone changes only itself.
	s, err := Parse(strings.NewReader(`{"posture":{"max_evidence":3}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Posture; got.MaxObservations != 1000 || got.MaxEvidence != 3 || got.MaxFactChars != 512 {
		t.Fatalf("override = %+v", got)
	}
	s, err = Parse(strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if s.Posture != d {
		t.Fatalf("an absent section changed the defaults: %+v", s.Posture)
	}
}

func TestPostureBoundsAreEnforcedAndNameTheSetting(t *testing.T) {
	for _, in := range []string{
		`{"posture":{"max_observations":1}}`,
		`{"posture":{"max_observations":10000}}`,
		`{"posture":{"max_evidence":1}}`,
		`{"posture":{"max_evidence":32}}`,
		`{"posture":{"max_fact_chars":16}}`,
		`{"posture":{"max_fact_chars":4096}}`,
	} {
		if _, err := Parse(strings.NewReader(in)); err != nil {
			t.Errorf("%s: %v", in, err)
		}
	}
	for in, setting := range map[string]string{
		`{"posture":{"max_observations":0}}`:     "posture.max_observations",
		`{"posture":{"max_observations":-1}}`:    "posture.max_observations",
		`{"posture":{"max_observations":10001}}`: "posture.max_observations",
		`{"posture":{"max_evidence":0}}`:         "posture.max_evidence",
		`{"posture":{"max_evidence":-5}}`:        "posture.max_evidence",
		`{"posture":{"max_evidence":33}}`:        "posture.max_evidence",
		`{"posture":{"max_fact_chars":15}}`:      "posture.max_fact_chars",
		`{"posture":{"max_fact_chars":0}}`:       "posture.max_fact_chars",
		`{"posture":{"max_fact_chars":4097}}`:    "posture.max_fact_chars",
	} {
		_, err := Parse(strings.NewReader(in))
		if err == nil || !strings.Contains(err.Error(), setting) {
			t.Errorf("%s: got %v, want a refusal that names %s", in, err, setting)
		}
	}
	for _, in := range []string{
		`{"posture":{"max_observations":"1000"}}`,
		`{"posture":{"max_evidence":1.5}}`,
		`{"posture":{"max_fact_chars":null,"max_observation":5}}`,
		`{"posture":{"max_findings":5}}`,
		`{"posture":5}`,
	} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("%s was accepted", in)
		}
	}
}

func TestPostureSettingsBuiltInCodeCannotSkipTheChecks(t *testing.T) {
	// Settings made in code, not read from a file, go through the same Validate.
	for _, set := range []func(*Settings){
		func(s *Settings) { s.Posture.MaxObservations = 0 },
		func(s *Settings) { s.Posture.MaxEvidence = 0 },
		func(s *Settings) { s.Posture.MaxFactChars = 0 },
		func(s *Settings) { s.Posture = PostureSettings{} },
	} {
		s := Default()
		set(&s)
		if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "posture.") {
			t.Errorf("got %v", err)
		}
	}
}

func TestTheLongestFactIsTheLongestHeaderARunKeeps(t *testing.T) {
	// A fact may quote a header value from a run, so the most a fact may hold is the
	// most a run keeps of one. If the two drift apart, a fact that quotes a long
	// header would be refused for being too long.
	if maxFactChars != EnumCeilings().HeaderChars {
		t.Errorf("a fact holds at most %d characters, a run keeps up to %d of a header", maxFactChars, EnumCeilings().HeaderChars)
	}
}
