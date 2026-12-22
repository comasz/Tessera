package enum

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestThePoolRunsEveryIndexOnceAndNeverMoreThanTheWorkersAtOnce(t *testing.T) {
	const n, workers = 40, 3
	var (
		mu        sync.Mutex
		ran       = map[int]int{}
		open, top int
	)
	forEach(n, workers, func() bool { return false }, func(i int) {
		mu.Lock()
		ran[i]++
		open++
		top = max(top, open)
		mu.Unlock()
		time.Sleep(time.Millisecond)
		mu.Lock()
		open--
		mu.Unlock()
	})
	if len(ran) != n {
		t.Fatalf("ran %d different indexes, want %d", len(ran), n)
	}
	for i, k := range ran {
		if k != 1 {
			t.Errorf("index %d ran %d times", i, k)
		}
	}
	if top > workers {
		t.Errorf("%d calls were open at once, the limit is %d", top, workers)
	}
}

func TestThePoolStartsNothingNewOnceHalted(t *testing.T) {
	var started atomic.Int64
	var halted atomic.Bool
	forEach(100, 1, halted.Load, func(int) {
		if started.Add(1) == 3 {
			halted.Store(true)
		}
	})
	if got := started.Load(); got != 3 {
		t.Errorf("%d calls started, want the 3 before the halt", got)
	}
}

func TestThePoolWithNothingToDoOrNoWorkersReturns(t *testing.T) {
	forEach(0, 4, func() bool { return false }, func(int) { t.Error("called with no work") })
	forEach(5, 0, func() bool { return false }, func(int) { t.Error("called with no workers") })
}

func TestPlainNCutsAtTheLimitItWasGiven(t *testing.T) {
	if got := plainN("a b\tc\n", 10); got != "a b c" {
		t.Errorf("got %q", got)
	}
	if got := plainN("abcdefgh", 5); got != "abcde…" {
		t.Errorf("got %q", got)
	}
	if got := plainN("abcde", 5); got != "abcde" {
		t.Errorf("text exactly at the limit was cut: %q", got)
	}
	if got := plain(strings.Repeat("y", maxWhy+5)); len([]rune(got)) != maxWhy+1 {
		t.Errorf("plain kept %d characters, want the %d of maxWhy and the mark", len([]rune(got)), maxWhy)
	}
}

func TestAStopperKeepsTheFirstCauseAndSaysNothingBeforeOne(t *testing.T) {
	var s stopper
	if s.cause() != nil || s.stopped.Load() {
		t.Fatal("a stopper that was not stopped has a cause")
	}
	first, second := errors.New("first"), errors.New("second")
	s.stop(first)
	s.stop(second)
	if !errors.Is(s.cause(), first) || errors.Is(s.cause(), second) || !s.stopped.Load() {
		t.Errorf("cause = %v: the first cause is the one kept", s.cause())
	}
}

func TestAStopperCalledFromManyWorkersKeepsOneCause(t *testing.T) {
	var s stopper
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.stop(fmt.Errorf("cause %d", i))
		}()
	}
	wg.Wait()
	if s.cause() == nil || !strings.HasPrefix(s.cause().Error(), "cause ") {
		t.Errorf("cause = %v", s.cause())
	}
}
