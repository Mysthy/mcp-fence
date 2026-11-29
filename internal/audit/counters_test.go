package audit

import (
	"sync"
	"testing"
)

func TestCounters(t *testing.T) {
	for _, tc := range []struct {
		name    string
		counts  Snapshot
		summary string
	}{
		{"zero", Snapshot{}, "processed=0 allowed=0 blocked=0 skipped=0"},
		{"mixed", Snapshot{Processed: 21, Allowed: 12, Blocked: 6, Skipped: 3}, "processed=21 allowed=12 blocked=6 skipped=3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var c Counters
			c.Processed.Add(tc.counts.Processed)
			c.Allowed.Add(tc.counts.Allowed)
			c.Blocked.Add(tc.counts.Blocked)
			c.Skipped.Add(tc.counts.Skipped)
			s := c.Snapshot()
			if s != tc.counts || c.Summary() != tc.summary {
				t.Fatalf("Snapshot = %+v, Summary = %q", s, c.Summary())
			}
			c.Processed.Add(1)
			if s.Processed != tc.counts.Processed {
				t.Fatal("snapshot changed after increment")
			}
		})
	}
}

func TestConcurrentCounters(t *testing.T) {
	var c Counters
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.Processed.Add(3)
			c.Allowed.Add(1)
			c.Blocked.Add(1)
			c.Skipped.Add(1)
			_ = c.Snapshot()
		}()
	}
	wg.Wait()
	if got := c.Snapshot(); got != (Snapshot{Processed: 96, Allowed: 32, Blocked: 32, Skipped: 32}) {
		t.Fatalf("lost increments: %+v", got)
	}
}
