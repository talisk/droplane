package auth

import (
	"sync"
	"time"
)

// LoginLimiter enforces a bounded sliding-window rate limit on failed login/2FA attempts.
type LoginLimiter struct {
	mu          sync.Mutex
	maxFailures int
	window      time.Duration
	entries     map[string][]time.Time
	lastSweep   time.Time
}

// NewLoginLimiter creates a limiter allowing up to maxFailures within window per key.
func NewLoginLimiter(maxFailures int, window time.Duration) *LoginLimiter {
	if maxFailures <= 0 {
		maxFailures = 10
	}
	if window <= 0 {
		window = 15 * time.Minute
	}
	return &LoginLimiter{
		maxFailures: maxFailures,
		window:      window,
		entries:     make(map[string][]time.Time),
	}
}

// Allow reports whether key is allowed to attempt authentication at now.
// When blocked, retryAfter indicates how long until the oldest failure expires.
func (l *LoginLimiter) Allow(key string, now time.Time) (allowed bool, retryAfter time.Duration) {
	if key == "" {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweepLocked(now)

	recent := l.pruneLocked(key, now)
	if len(recent) < l.maxFailures {
		return true, 0
	}
	oldest := recent[0]
	wait := l.window - now.Sub(oldest)
	if wait < time.Second {
		wait = time.Second
	}
	return false, wait
}

// RecordFailure records a failed authentication attempt for key.
func (l *LoginLimiter) RecordFailure(key string, now time.Time) {
	if key == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sweepLocked(now)
	recent := l.pruneLocked(key, now)
	l.entries[key] = append(recent, now)
}

// Reset clears failure history for key after successful authentication.
func (l *LoginLimiter) Reset(key string) {
	if key == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

func (l *LoginLimiter) pruneLocked(key string, now time.Time) []time.Time {
	list := l.entries[key]
	if len(list) == 0 {
		return nil
	}
	cutoff := now.Add(-l.window)
	idx := 0
	for idx < len(list) && !list[idx].After(cutoff) {
		idx++
	}
	if idx == len(list) {
		delete(l.entries, key)
		return nil
	}
	if idx > 0 {
		trimmed := make([]time.Time, len(list)-idx)
		copy(trimmed, list[idx:])
		l.entries[key] = trimmed
		return trimmed
	}
	return list
}

func (l *LoginLimiter) sweepLocked(now time.Time) {
	if !l.lastSweep.IsZero() && now.Sub(l.lastSweep) < 5*time.Minute && len(l.entries) < 2048 {
		return
	}
	l.lastSweep = now
	for k := range l.entries {
		l.pruneLocked(k, now)
	}
	// Hard cap to prevent unbounded memory growth under distributed spray.
	if len(l.entries) > 4096 {
		l.entries = make(map[string][]time.Time)
	}
}
