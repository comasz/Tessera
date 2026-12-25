package posture

import (
	"testing"

	"github.com/comasz/tessera/internal/enum"
)

// FuzzWhatTheHeaderCheckSaysIsAlwaysKept feeds the check any header text, status
// and limits and holds what it returns to the registry's own rules. A server
// chooses the text of a header, so the check must never stop, never return a
// note the registry would throw away (which would hide every other note with it)
// and never quote a value past the limit it was given.
func FuzzWhatTheHeaderCheckSaysIsAlwaysKept(f *testing.F) {
	f.Add("max-age=31536000", "default-src 'self'", "nosniff", "DENY", "same-origin", "Apache/2.4.1", true, 200, uint8(1), uint8(8), uint8(16), false)
	f.Add("max-age=0; max-age=1", "script-src * 'unsafe-inline' data:", "x", "ALLOW-FROM x", "unsafe-url,", "", false, 301, uint8(2), uint8(1), uint8(40), true)
	f.Add("\x00\xff\n", "\t;;;", "\xc3\xa9", " ", ",,,", "/9", true, 999, uint8(0), uint8(32), uint8(255), true)
	f.Add("max-age=99999999999999999999", "frame-ancestors", "", "", "", "9.9", true, 100, uint8(9), uint8(3), uint8(17), false)
	f.Fuzz(func(t *testing.T, hsts, csp, sniff, frame, ref, server string, secure bool, status int, count, evidence, chars uint8, cut bool) {
		cfg := testHeaderConfig()
		cfg.MaxEvidence = 1 + int(evidence)%32
		cfg.MaxFactChars = 16 + int(chars)*16
		c, err := NewSecurityHeaders(cfg)
		if err != nil {
			t.Fatal(err)
		}
		mk := func(name, v string) enum.HeaderFact {
			return enum.HeaderFact{Name: name, Value: v, Count: 1 + int(count)%3, Cut: cut}
		}
		hs := []enum.HeaderFact{mk("Server", server), mk(hdrHSTS, hsts), mk(hdrCSP, csp), mk(hdrNoSniff, sniff), mk(hdrFrame, frame), mk(hdrReferrer, ref)}
		var ep enum.EndpointResult
		if status%2 == 0 {
			ep = page(443, secure, status, hs)
		} else {
			ep = redirect(80, secure, status, enum.RedirectFact{Readable: count%2 == 0, Scheme: sniff, Host: frame, Port: status, Path: ref}, hs)
		}
		run := oneHost(ep, enum.EndpointResult{Port: 8080, State: enum.WebNoAnswer})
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
				if len(fact.Value) > cfg.MaxFactChars || !printable(fact.Value) || fact.Step != enum.StepWeb {
					t.Fatalf("fact %q of %q", fact.Label, o.Title)
				}
			}
		}
	})
}
