package runner

import (
	"sync"
	"time"
)

// FakeClock provides a thread-safe deterministic clock for Hub and sidecar contracts.
type FakeClock struct {
	mu  sync.Mutex
	now time.Time
}

// NewFakeClock initializes a FakeClock anchored at a deterministic UTC timestamp.
func NewFakeClock() *FakeClock {
	return &FakeClock{
		now: time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC),
	}
}

// Now returns the current synthetic UTC time.
func (c *FakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance moves the synthetic clock forward by d.
func (c *FakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}
