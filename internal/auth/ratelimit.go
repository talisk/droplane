package auth

import (
	"strings"
	"sync"
	"time"
)

// LoginLimiter enforces a bounded sliding-window rate limit on failed login/2FA attempts.
type LoginLimiter struct {
	mu          sync.Mutex
	maxFailures int
	window      time.Duration
	maxEntries  int
	entries     map[string][]time.Time
	lastSweep   time.Time
}

// NewLoginLimiter creates a limiter allowing up to maxFailures within window per key.
func NewLoginLimiter(maxFailures int, window time.Duration) *LoginLimiter {
	return NewLoginLimiterWithMaxEntries(maxFailures, window, 4096)
}

// NewLoginLimiterWithMaxEntries creates a limiter with an explicit bounded key capacity.
func NewLoginLimiterWithMaxEntries(maxFailures int, window time.Duration, maxEntries int) *LoginLimiter {
	if maxFailures <= 0 {
		maxFailures = 10
	}
	if window <= 0 {
		window = 15 * time.Minute
	}
	if maxEntries <= 0 {
		maxEntries = 4096
	}
	return &LoginLimiter{
		maxFailures: maxFailures,
		window:      window,
		maxEntries:  maxEntries,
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
	if len(recent) == 0 && len(l.entries) >= l.maxEntries {
		// Reclaim expired entries first, then evict a single bounded candidate without wiping active state.
		l.pruneAllLocked(now)
		if len(l.entries) >= l.maxEntries {
			l.evictOneLocked(key)
		}
	}
	if len(recent) >= l.maxFailures {
		// Cap per-key slice length while preserving the newest sliding-window entries.
		recent = recent[len(recent)-l.maxFailures+1:]
	}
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
	if !l.lastSweep.IsZero() && now.Sub(l.lastSweep) < 5*time.Minute && len(l.entries) < l.maxEntries {
		return
	}
	l.lastSweep = now
	l.pruneAllLocked(now)
}

func (l *LoginLimiter) pruneAllLocked(now time.Time) {
	for k := range l.entries {
		l.pruneLocked(k, now)
	}
}

func isIPRateKey(key string) bool {
	return strings.HasPrefix(key, "ip:")
}

// evictOneLocked removes a single entry when at capacity, protecting account/challenge keys
// from being evicted by distributed IP sprays and preferring non-blocked oldest entries first.
func (l *LoginLimiter) evictOneLocked(incomingKey string) {
	incomingIsIP := isIPRateKey(incomingKey)
	var (
		bestKey     string
		bestBlocked bool
		bestLast    time.Time
		found       bool
	)
	consider := func(k string, list []time.Time) {
		blocked := len(list) >= l.maxFailures
		var last time.Time
		if len(list) > 0 {
			last = list[len(list)-1]
		}
		if !found || (bestBlocked && !blocked) || (blocked == bestBlocked && last.Before(bestLast)) {
			bestKey = k
			bestBlocked = blocked
			bestLast = last
			found = true
		}
	}

	// First pass: if an IP key is arriving, only evict among existing IP keys so account/challenge lockouts survive IP floods.
	if incomingIsIP {
		for k, list := range l.entries {
			if isIPRateKey(k) {
				consider(k, list)
			}
		}
	}
	if !found {
		for k, list := range l.entries {
			consider(k, list)
		}
	}
	if found {
		delete(l.entries, bestKey)
	}
}
