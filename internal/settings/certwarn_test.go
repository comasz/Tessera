package settings

import (
	"strings"
	"testing"
	"time"
)

func TestCertExpiryWarnDaysIsBoundedAndTheErrorNamesTheSetting(t *testing.T) {
	if got := Default().Checks.CertExpiryWarnDays; got != 30 {
		t.Fatalf("documented default changed: %d", got)
	}
	for _, in := range []string{
		`{"checks":{"cert_expiry_warn_days":1}}`,
		`{"checks":{"cert_expiry_warn_days":3650}}`,
	} {
		if _, err := Parse(strings.NewReader(in)); err != nil {
			t.Errorf("%s: %v", in, err)
		}
	}
	for _, in := range []string{
		`{"checks":{"cert_expiry_warn_days":0}}`,
		`{"checks":{"cert_expiry_warn_days":-30}}`,
		`{"checks":{"cert_expiry_warn_days":3651}}`,
		`{"checks":{"cert_expiry_warn_days":9223372036854775807}}`,
	} {
		_, err := Parse(strings.NewReader(in))
		if err == nil || !strings.Contains(err.Error(), "checks.cert_expiry_warn_days") {
			t.Errorf("%s: got %v, want a refusal that names checks.cert_expiry_warn_days", in, err)
		}
	}
}

func TestCertExpiryWarnDaysCeilingIsOneADurationCanHold(t *testing.T) {
	// MaxCertWarnDays days of hours is a time.Duration well inside its range.
	if d := time.Duration(MaxCertWarnDays) * 24 * time.Hour; d <= 0 || d/(24*time.Hour) != MaxCertWarnDays {
		t.Fatal("the ceiling overflows a duration")
	}
}
