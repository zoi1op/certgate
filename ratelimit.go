package certgate

import (
	"context"
	"sync"
	"time"
)

// DistributedRateLimiter считает попытки входа сразу на всех узлах.
type DistributedRateLimiter interface {
	Allow(ctx context.Context, ip string, limit int, window time.Duration) (bool, error)
}

func (a *Authenticator) allowLogin(ctx context.Context, ip string) (bool, error) {
	if a.cfg.RateLimit < 0 {
		return true, nil
	}
	if a.cfg.RateLimiter != nil {
		return a.cfg.RateLimiter.Allow(ctx, ip, a.cfg.RateLimit, a.cfg.RateLimitWindow)
	}
	return a.limiter.allow(ip), nil
}

// Локальный счётчик по IP.
type rateLimiter struct {
	limit  int
	window time.Duration
	now    func() time.Time

	mu      sync.Mutex
	entries map[string]*limitEntry
}

// maxRateLimitEntries ограничивает память лимитера при разбросе IP.
const maxRateLimitEntries = 1 << 16

type limitEntry struct {
	count int
	reset time.Time
}

func newRateLimiter(limit int, window time.Duration, now func() time.Time) *rateLimiter {
	if now == nil {
		now = time.Now
	}
	return &rateLimiter{
		limit:   limit,
		window:  window,
		now:     now,
		entries: make(map[string]*limitEntry),
	}
}

// allow records one attempt for key and reports whether it is within the limit.
// Отрицательный лимит отключает проверку.
func (l *rateLimiter) allow(key string) bool {
	if l == nil || l.limit < 0 {
		return true
	}
	if l.limit == 0 {
		return false
	}
	now := l.now()
	if len(key) > 128 {
		key = key[:128]
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.entries == nil {
		l.entries = make(map[string]*limitEntry)
	}
	// При заполнении сначала убираем старые записи.
	if len(l.entries) >= maxRateLimitEntries {
		for k, e := range l.entries {
			if !now.Before(e.reset) {
				delete(l.entries, k)
			}
		}
		// Всё ещё под завязку - сбрасываем счётчики, лишь бы не съесть память.
		if len(l.entries) >= maxRateLimitEntries {
			l.entries = make(map[string]*limitEntry)
		}
	}
	e, ok := l.entries[key]
	if !ok || !now.Before(e.reset) {
		l.entries[key] = &limitEntry{count: 1, reset: now.Add(l.window)}
		return true
	}
	if e.count >= l.limit {
		return false
	}
	e.count++
	return true
}
