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
