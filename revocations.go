package certgate

import (
	"context"
	"sync"
	"time"
)

// RevocationStore помнит ID сессий, которые уже разлогинены, до их истечения.
// Реализация должна быть потокобезопасной.
//
// Если приложение крутится в нескольких инстансах, нужен общий стор (Redis,
// БД и т.п.): иначе логаут убивает куку только на том узле, где был запрос.
// Кука при этом всё равно стирается у браузера, но её старая копия останется
// валидной на других узлах до истечения.
type RevocationStore interface {
	Revoke(id string, until time.Time)
	IsRevoked(id string, now time.Time) bool
}

// ContextRevocationStore сообщает об ошибках хранилища. При сбое вернём 503.
type ContextRevocationStore interface {
	RevocationStore
	RevokeContext(ctx context.Context, id string, until time.Time) error
	IsRevokedContext(ctx context.Context, id string, now time.Time) (bool, error)
}

func (a *Authenticator) revoke(ctx context.Context, s Session) error {
	if manager := a.Sessions(); manager != nil {
		if err := manager.Revoke(ctx, s.ID); err != nil {
			return err
		}
	}
	until := time.Unix(s.ExpiresAt, 0)
	if store, ok := a.revocations.(ContextRevocationStore); ok {
		return store.RevokeContext(ctx, s.ID, until)
	}
	a.revocations.Revoke(s.ID, until)
	return nil
}

const (
	defaultMaxRevocations = 1 << 16
)

// MemoryRevocations - стор в памяти процесса. После рестарта логауты забываются.
type MemoryRevocations struct {
	mu    sync.Mutex
	items map[string]int64
	max   int
}

// NewMemoryRevocations создаёт стор с разумным лимитом записей.
func NewMemoryRevocations() *MemoryRevocations {
	return &MemoryRevocations{
		items: make(map[string]int64),
		max:   defaultMaxRevocations,
	}
}

// Revoke запоминает сессию до момента until.
func (m *MemoryRevocations) Revoke(id string, until time.Time) {
	if id == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.items == nil {
		m.items = make(map[string]int64)
	}
	if m.max <= 0 {
		m.max = defaultMaxRevocations
	}
	if len(m.items) >= m.max {
		now := time.Now().UnixNano()
		for k, exp := range m.items {
			if now >= exp {
				delete(m.items, k)
			}
		}
		// Всё ещё полно - режем по одной записи, чтобы не съесть память.
		for k := range m.items {
			if len(m.items) < m.max {
				break
			}
			delete(m.items, k)
		}
	}
	m.items[id] = until.UnixNano()
}

// IsRevoked сообщает, отозвана ли сессия на момент now.
func (m *MemoryRevocations) IsRevoked(id string, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	exp, ok := m.items[id]
	if !ok {
		return false
	}
	if now.UnixNano() >= exp {
		delete(m.items, id)
		return false
	}
	return true
}
