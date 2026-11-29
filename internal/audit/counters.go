package audit

import (
	"fmt"
	"sync/atomic"
)

// Counters is ready to use at its zero value. Do not copy it after first use.
type Counters struct {
	Processed atomic.Uint64
	Allowed   atomic.Uint64
	Blocked   atomic.Uint64
	Skipped   atomic.Uint64
}

type Snapshot struct {
	Processed uint64
	Allowed   uint64
	Blocked   uint64
	Skipped   uint64
}

// Snapshot reads each counter atomically. Concurrent increments may occur between reads.
func (c *Counters) Snapshot() Snapshot {
	return Snapshot{
		Processed: c.Processed.Load(),
		Allowed:   c.Allowed.Load(),
		Blocked:   c.Blocked.Load(),
		Skipped:   c.Skipped.Load(),
	}
}

func (c *Counters) Summary() string {
	s := c.Snapshot()
	return fmt.Sprintf("processed=%d allowed=%d blocked=%d skipped=%d", s.Processed, s.Allowed, s.Blocked, s.Skipped)
}
