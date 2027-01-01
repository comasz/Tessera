package settings

import (
	"slices"
	"strings"
	"testing"
)

func TestTLSOffersDefaultToEveryKnownOfferInOrder(t *testing.T) {
	want := []string{"tls-1.0", "tls-1.1", "tls-1.2", "tls-1.3", "suites-rc4", "suites-3des", "suites-rsa-kex", "group-x25519mlkem768"}
	if got := KnownTLSOffers(); !slices.Equal(got, want) {
		t.Fatalf("the names or their order changed: %v", got)
	}
	if got := Default().TCP.TLSOffers; !slices.Equal(got, want) {
		t.Fatalf("documented default changed: %v", got)
	}
	if err := Default().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestTheListOfKnownOffersAndTheDefaultAreCopies(t *testing.T) {
	// Changing what one call returned must not change what the next one does, or
	// the list of what may be asked could be widened from outside this package.
	k := KnownTLSOffers()
	k[0] = "changed"
	if KnownTLSOffers()[0] != "tls-1.0" {
		t.Fatal("KnownTLSOffers shares its list")
	}
	d := Default()
	d.TCP.TLSOffers[0] = "changed"
	if Default().TCP.TLSOffers[0] != "tls-1.0" {
		t.Fatal("Default shares its list of offers")
	}
}

func TestTLSOffersCanBeNarrowedAndTurnedOff(t *testing.T) {
	s, err := Parse(strings.NewReader(`{"tcp":{"tls_offers":["suites-rc4","tls-1.0"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := s.TCP.TLSOffers; !slices.Equal(got, []string{"suites-rc4", "tls-1.0"}) {
		t.Fatalf("the order written was not kept: %v", got)
	}
	// The other TCP settings keep their defaults.
	if s.TCP.MaxBannerBytes != 4096 {
		t.Fatalf("a partial tcp section lost a default: %+v", s.TCP)
	}
	for _, in := range []string{`{"tcp":{"tls_offers":[]}}`, `{"tcp":{"tls_offers":null}}`} {
		s, err := Parse(strings.NewReader(in))
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if len(s.TCP.TLSOffers) != 0 {
			t.Fatalf("%s did not turn the offers off: %v", in, s.TCP.TLSOffers)
		}
	}
	// Naming another tcp setting leaves the offers alone.
	s, err = Parse(strings.NewReader(`{"tcp":{"max_banner_bytes":2048}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.TCP.TLSOffers) != len(KnownTLSOffers()) {
		t.Fatalf("a partial tcp section dropped the offers: %v", s.TCP.TLSOffers)
	}
}

func TestOffersThatAreNotKnownOrAreRepeatedAreRefusedByName(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"an unknown name":      {`["tls-1.4"]`, "is not an offer Tessera knows"},
		"another case":         {`["TLS-1.0"]`, "is not an offer Tessera knows"},
		"a space":              {`["tls-1.0 "]`, "is not an offer Tessera knows"},
		"empty":                {`[""]`, "is not an offer Tessera knows"},
		"a line break":         {`["tls-1.0\n"]`, "is not an offer Tessera knows"},
		"a protocol from past": {`["ssl-3.0"]`, "is not an offer Tessera knows"},
		"the group, cased":     {`["group-X25519MLKEM768"]`, "is not an offer Tessera knows"},
		"a group, not offered": {`["group-x25519"]`, "is not an offer Tessera knows"},
		"the group twice":      {`["group-x25519mlkem768","group-x25519mlkem768"]`, "is listed twice"},
		"one known, one not":   {`["tls-1.0","null"]`, "is not an offer Tessera knows"},
		"a name twice":         {`["tls-1.0","tls-1.0"]`, "is listed twice"},
		"twice, far apart":     {`["tls-1.0","tls-1.2","suites-rc4","tls-1.0"]`, "is listed twice"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(`{"tcp":{"tls_offers":` + tc.in + `}}`))
			if err == nil || !strings.Contains(err.Error(), "tcp.tls_offers") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want a refusal that names tcp.tls_offers and says %q", err, tc.want)
			}
		})
	}
	// The refusal lists the names that are accepted, so the operator can fix it.
	_, err := Parse(strings.NewReader(`{"tcp":{"tls_offers":["x"]}}`))
	if err == nil || !strings.Contains(err.Error(), strings.Join(KnownTLSOffers(), ", ")) {
		t.Fatalf("err = %v, want it to list the known names", err)
	}
	// The wrong shapes never reach the name check.
	for _, in := range []string{`"tls-1.0"`, `[1]`, `{"tls-1.0":true}`, `true`} {
		if _, err := Parse(strings.NewReader(`{"tcp":{"tls_offers":` + in + `}}`)); err == nil {
			t.Errorf("%s was accepted", in)
		}
	}
}

func TestOffersBuiltInCodeCannotSkipTheCheck(t *testing.T) {
	for _, offers := range [][]string{{"nope"}, {"tls-1.0", "tls-1.0"}, {""}} {
		s := Default()
		s.TCP.TLSOffers = offers
		if err := s.Validate(); err == nil {
			t.Errorf("%v passed Validate", offers)
		}
	}
}

func TestEveryKnownOfferNameIsPlainAndDistinct(t *testing.T) {
	seen := map[string]bool{}
	for _, n := range KnownTLSOffers() {
		if seen[n] {
			t.Errorf("%q appears twice", n)
		}
		seen[n] = true
		for _, r := range n {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '.' {
				t.Errorf("%q holds %q: a name is lower-case letters, digits, hyphens and dots", n, r)
			}
		}
	}
}
