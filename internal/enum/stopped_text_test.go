package enum

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/comasz/tessera/internal/transport"
)

// TestTheReasonARunStoppedForIsKeptWithinTheBoundARecordAllows gives every step a
// refusal that ends the whole run, with a reason far longer than the bound on an
// explanation. The names the run did not reach say that it stopped and why; that
// text must still be one a stored record accepts, so it is cut as a whole and not
// only in the part that quotes the reason.
func TestTheReasonARunStoppedForIsKeptWithinTheBoundARecordAllows(t *testing.T) {
	long := errors.New("the audit log could not be written: " + strings.Repeat("a very long path ", 60))
	stopsAtB := func(host string) error {
		if host == "b.example.com" {
			return refusal(long)
		}
		return nil
	}
	check := func(t *testing.T, what, why string) {
		t.Helper()
		if !isPlain(why, maxWhy, true) || !strings.Contains(why, "stopped") {
			t.Errorf("%s: why = %q (%d characters), want plain text of at most %d that says the run stopped", what, why, len([]rune(why)), maxWhy)
		}
	}

	t.Run("liveness", func(t *testing.T) {
		p := &fakeProber{resolve: func(_ context.Context, host string) (*transport.Resolution, error) {
			if err := stopsAtB(host); err != nil {
				return nil, err
			}
			return &transport.Resolution{Host: host, Addrs: []netip.Addr{docAddr}}, nil
		}}
		res, err := CheckLiveness(t.Context(), p, planOf("a.example.com", "b.example.com", "c.example.com"), config(443))
		if !errors.Is(err, transport.ErrRefused) {
			t.Fatalf("err = %v", err)
		}
		check(t, "liveness", byName(t, res, "c.example.com").Why)
	})
	t.Run("services", func(t *testing.T) {
		p := &fakeProber{banner: func(_ context.Context, host string, _ int) (*transport.Banner, error) {
			if err := stopsAtB(host); err != nil {
				return nil, err
			}
			return &transport.Banner{Addr: docAddr, Data: []byte("x")}, nil
		}}
		res, err := DetectServices(t.Context(), p, liveHosts("a.example.com", "b.example.com", "c.example.com"), serviceCfg(22))
		if !errors.Is(err, transport.ErrRefused) {
			t.Fatalf("err = %v", err)
		}
		check(t, "services", portOf(t, hostOf(t, res, "c.example.com"), 22).Why)
	})
	t.Run("web", func(t *testing.T) {
		p := &fakeProber{page: func(_ context.Context, host string, _ int, _ bool) (*transport.Page, error) {
			if err := stopsAtB(host); err != nil {
				return nil, err
			}
			return &transport.Page{Status: 200, Proto: "HTTP/1.1"}, nil
		}}
		res, err := ReadWeb(t.Context(), p, liveHosts("a.example.com", "b.example.com", "c.example.com"), webCfg())
		if !errors.Is(err, transport.ErrRefused) {
			t.Fatalf("err = %v", err)
		}
		check(t, "web", res.Hosts[2].Endpoints[0].Why)
	})
	t.Run("offers", func(t *testing.T) {
		p := &fakeProber{offer: func(_ context.Context, host string, port int, offer string) (*transport.OfferResult, error) {
			if err := stopsAtB(host); err != nil {
				return nil, err
			}
			return reply(offer, port, transport.AnswerAccepted), nil
		}}
		res, err := PutOffers(t.Context(), p, tlsHosts([]int{443}, "a.example.com", "b.example.com", "c.example.com"), offerCfg())
		if !errors.Is(err, transport.ErrRefused) {
			t.Fatalf("err = %v", err)
		}
		check(t, "offers", res.Hosts[2].Ports[0].Offers[0].Why)
	})
}
