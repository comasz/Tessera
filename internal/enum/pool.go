package enum

import (
	"sync"
	"sync/atomic"
)

// forEach calls do(0) to do(n-1) on at most workers goroutines and returns when
// every call has ended. Indexes are handed out in order, and once halted reports
// true no further index is started; a call already running is left to end. It
// is the one place this package starts a goroutine, so how much a run does at
// once is set in one place.
func forEach(n, workers int, halted func() bool, do func(i int)) {
	var (
		next atomic.Int64
		wg   sync.WaitGroup
	)
	for range min(workers, n) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1)) - 1
				if i >= n || halted() {
					return
				}
				do(i)
			}
		}()
	}
	wg.Wait()
}

// stopper is how a run is ended from inside: the first cause is kept, and no
// name not yet started is started afterwards. A run that can be stopped by a
// refusal that applies to every name embeds one and passes stopped.Load to
// forEach.
type stopper struct {
	stopped  atomic.Bool
	stopOnce sync.Once
	stopErr  error // set once, before stopped is
}

// stop ends the run: no name that has not been started is started. The first
// cause is kept.
func (s *stopper) stop(err error) {
	s.stopOnce.Do(func() {
		s.stopErr = err
		s.stopped.Store(true)
	})
}

// cause is the error that stopped the run, or nil. It is only read after every
// worker has finished.
func (s *stopper) cause() error {
	if !s.stopped.Load() {
		return nil
	}
	return s.stopErr
}
