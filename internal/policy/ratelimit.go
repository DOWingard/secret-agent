package policy

import (
	"sync"
	"time"
)

// Limiter enforces a per-proxy request cap over fixed one-minute windows. It is
// safe for concurrent use.
type Limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	now     func() time.Time // injectable clock for tests
}

type bucket struct {
	windowStart time.Time
	count       int
}

// NewLimiter returns an empty Limiter using the real wall clock.
func NewLimiter() *Limiter {
	return &Limiter{
		buckets: make(map[string]*bucket),
		now:     time.Now,
	}
}

// Allow reports whether a request for proxyID is permitted under perMin. A
// perMin of 0 (or less) means unlimited. Each accepted request consumes one
// unit of the current minute's budget.
func (l *Limiter) Allow(proxyID string, perMin int) bool {
	if perMin <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	b := l.buckets[proxyID]
	if b == nil || now.Sub(b.windowStart) >= time.Minute {
		l.buckets[proxyID] = &bucket{windowStart: now, count: 1}
		return true
	}
	if b.count >= perMin {
		return false
	}
	b.count++
	return true
}
