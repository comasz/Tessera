package posture

import (
	"strings"
	"testing"
	"time"

	"github.com/comasz/tessera/internal/enum"
)

// FuzzWhatTheCertificateCheckSaysIsAlwaysKept feeds the check any certificate
// text, dates, chain and limits and holds what it returns to the registry's own
// rules. A server chooses the names and subject of its certificate, so the check
// must never stop, never return a note the registry would throw away (which would
// hide every other note with it) and never quote a value past the limit it was
// given.
func FuzzWhatTheCertificateCheckSaysIsAlwaysKept(f *testing.F) {
	f.Add("a.example.com", "Example CA", "a.example.com", "*.example.com", "unknown authority", int64(0), int64(86400), uint8(2), true, uint8(1), uint8(8), uint8(16), uint8(30))
	f.Add("", "", "192.0.2.1", "*.", "", int64(-1), int64(-1), uint8(0), false, uint8(9), uint8(1), uint8(255), uint8(0))
	f.Add("\x00\xff", "\n", "A.EXAMPLE.COM.", "*.*.com", "\t;;", int64(1<<62), int64(-(1 << 62)), uint8(1), false, uint8(3), uint8(32), uint8(40), uint8(255))
	f.Add("x", "x", "a.example.com", "a.example.com.", "x", int64(5), int64(1<<40), uint8(1), true, uint8(0), uint8(2), uint8(17), uint8(7))
	f.Fuzz(func(t *testing.T, subject, issuer, asked, name, problem string, startSec, endSec int64, chain uint8, trusted bool, total, evidence, chars, days uint8) {
		cfg := testCertConfig()
		cfg.MaxEvidence = 1 + int(evidence)%32
		cfg.MaxFactChars = 16 + int(chars)*16
		cfg.ExpiryWarnDays = 1 + int(days)*14
		c, err := NewCertificates(cfg)
		if err != nil {
			t.Fatal(err)
		}
		// Any date a record could hold, from years before the check to years after.
		clamp := func(s int64) time.Time {
			const limit = 200 * 365 * 24 * 3600
			if s > limit {
				s = limit
			}
			if s < -limit {
				s = -limit
			}
			return checkedAt.Add(time.Duration(s) * time.Second)
		}
		x := &enum.TLSInfo{
			Addr: addr("192.0.2.10"), Version: "TLS 1.3", CipherSuite: "TLS_AES_128_GCM_SHA256",
			ServerName: asked, Trusted: trusted, Problem: problem, ChainLength: int(chain) % 4,
			Certificate: &enum.CertInfo{
				Subject: subject, Issuer: issuer, NotBefore: clamp(startSec), NotAfter: clamp(endSec),
				Names: []string{name, asked}, NamesTotal: 2 + int(total)%3,
			},
		}
		if chain%5 == 4 {
			x.Certificate = nil
		}
		run := svcRun(enum.HostServices{Name: "a.example.com", CheckedAt: checkedAt, Ports: []enum.PortResult{
			openTLS(443, x), {Port: 22, State: enum.PortOpen, Service: &enum.Service{Addr: addr("192.0.2.10")}},
		}})
		if total%7 == 0 {
			run.Services.Result.Hosts[0].CheckedAt = time.Time{}
		}
		out, err := c.Examine(run)
		if err != nil {
			t.Fatal(err)
		}
		if out.Examined != 1 || out.Unreached != 1 {
			t.Fatalf("counts %d and %d", out.Examined, out.Unreached)
		}
		lims := Limits{MaxObservations: 1000, MaxEvidence: cfg.MaxEvidence, MaxFactChars: cfg.MaxFactChars}
		obs, _, err := accept(c.Declare(), lims, run, out)
		if err != nil {
			t.Fatalf("the registry refused the output: %v", err)
		}
		for _, o := range obs {
			for _, fact := range o.Evidence {
				if len(fact.Value) > cfg.MaxFactChars || !printable(fact.Value) || fact.Step != enum.StepServices {
					t.Fatalf("fact %q of %q", fact.Label, o.Title)
				}
			}
		}
	})
}

// FuzzANameIsNeverMatchedByAPatternThatABrowserWouldRefuse holds the matcher to
// the three rules a wildcard has: it covers one whole label at the front and
// nothing else, it needs two labels after it, and a name with a star in it is
// only ever matched by itself, which no host name can be.
func FuzzANameIsNeverMatchedByAPatternThatABrowserWouldRefuse(f *testing.F) {
	for _, s := range [][2]string{{"*.example.com", "a.example.com"}, {"*.com", "a.com"}, {"a.*.com", "a.b.com"}, {"", ""}} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, pattern, host string) {
		if !nameMatches(pattern, host) {
			return
		}
		if host == "" {
			t.Fatal("matched an empty host")
		}
		// Whatever matched is either the same name or a wildcard over exactly one label.
		same := norm(pattern) == norm(host)
		if !same {
			p := norm(pattern)
			h := norm(host)
			if len(p) < 4 || p[:2] != "*." {
				t.Fatalf("%q matched %q", pattern, host)
			}
			rest := p[2:]
			if !strings.Contains(rest, ".") || strings.Contains(rest, "*") {
				t.Fatalf("%q matched %q", pattern, host)
			}
			label := h[:len(h)-len(rest)-1]
			if label == "" || strings.Contains(label, ".") || h[len(label):] != "."+rest {
				t.Fatalf("%q matched %q", pattern, host)
			}
		}
	})
}

func norm(s string) string { return strings.TrimSuffix(strings.ToLower(s), ".") }
