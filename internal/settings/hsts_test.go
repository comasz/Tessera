package settings

import (
	"strings"
	"testing"
)

func TestHSTSMinAgeDefaultAndPartialOverride(t *testing.T) {
	if got := Default().Checks.HSTSMinAgeSeconds; got != 15552000 {
		t.Fatalf("documented default changed: %d", got)
	}
	// Naming another check setting leaves it alone, and naming it changes only it.
	s, err := Parse(strings.NewReader(`{"checks":{"cert_expiry_warn_days":10}}`))
	if err != nil {
		t.Fatal(err)
	}
	if s.Checks.HSTSMinAgeSeconds != 15552000 || s.Checks.CertExpiryWarnDays != 10 {
		t.Fatalf("got %+v", s.Checks)
	}
	s, err = Parse(strings.NewReader(`{"checks":{"hsts_min_age_seconds":31536000}}`))
	if err != nil {
		t.Fatal(err)
	}
	if s.Checks.HSTSMinAgeSeconds != 31536000 || s.Checks.CertExpiryWarnDays != 30 {
		t.Fatalf("got %+v", s.Checks)
	}
}

func TestHSTSMinAgeBoundsAreEnforcedAndNameTheSetting(t *testing.T) {
	for _, in := range []string{
		`{"checks":{"hsts_min_age_seconds":1}}`,
		`{"checks":{"hsts_min_age_seconds":63072000}}`,
	} {
		if _, err := Parse(strings.NewReader(in)); err != nil {
			t.Errorf("%s: %v", in, err)
		}
	}
	for _, in := range []string{
		`{"checks":{"hsts_min_age_seconds":0}}`,
		`{"checks":{"hsts_min_age_seconds":-1}}`,
		`{"checks":{"hsts_min_age_seconds":63072001}}`,
		`{"checks":{"hsts_min_age_seconds":9223372036854775807}}`,
	} {
		_, err := Parse(strings.NewReader(in))
		if err == nil || !strings.Contains(err.Error(), "checks.hsts_min_age_seconds") {
			t.Errorf("%s: got %v, want a refusal that names checks.hsts_min_age_seconds", in, err)
		}
	}
	for _, in := range []string{
		`{"checks":{"hsts_min_age_seconds":"15552000"}}`,
		`{"checks":{"hsts_min_age_seconds":1.5}}`,
		`{"checks":{"hsts_min_age":15552000}}`,
	} {
		if _, err := Parse(strings.NewReader(in)); err == nil {
			t.Errorf("%s was accepted", in)
		}
	}
}

func TestHSTSMinAgeBuiltInCodeCannotSkipTheBounds(t *testing.T) {
	for _, v := range []int{0, -5, 63072001} {
		s := Default()
		s.Checks.HSTSMinAgeSeconds = v
		if err := s.Validate(); err == nil {
			t.Errorf("%d passed Validate", v)
		}
	}
}
