package certgate

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"
)

// SessionRecord хранит только данные для поиска и отзыва. Время в Unix-секундах.
type SessionRecord struct {
	ID          string `json:"sid"`
	UserID      string `json:"uid"`
	Fingerprint string `json:"fp"`
	IssuedAt    int64  `json:"iat"`
	ExpiresAt   int64  `json:"exp"`
}

func sessionRecord(s Session) SessionRecord {
	userID := s.UserID
	if userID == "" {
		userID = s.Fingerprint
	}
	return SessionRecord{ID: s.ID, UserID: userID, Fingerprint: s.Fingerprint, IssuedAt: s.IssuedAt, ExpiresAt: s.ExpiresAt}
}

// SessionManager ведёт активные сессии. Отсутствие записи закрывает доступ.
type SessionManager interface {
	Register(context.Context, SessionRecord) error
	Active(context.Context, SessionRecord) (bool, error)
	List(ctx context.Context, userID string) ([]SessionRecord, error)
	Revoke(ctx context.Context, id string) error
	RevokeAll(ctx context.Context, userID string) error
	RevokeByFingerprint(ctx context.Context, fingerprint string) error
}

// ErrSessionLimit означает, что пользователь исчерпал лимит сессий.
var ErrSessionLimit = errors.New("certgate: session limit reached")

// LimitedSessionManager проверяет лимит и создаёт запись за одну операцию.
type LimitedSessionManager interface {
	SessionManager
	RegisterLimited(ctx context.Context, record SessionRecord, limit int) error
}

func (a *Authenticator) registerSession(ctx context.Context, s Session) error {
	if a.cfg.SessionLimit > 0 {
		return a.cfg.Sessions.(LimitedSessionManager).RegisterLimited(ctx, sessionRecord(s), a.cfg.SessionLimit)
	}
	return a.cfg.Sessions.Register(ctx, sessionRecord(s))
}

// Sessions возвращает nil, если учёт сессий отключён.
func (a *Authenticator) Sessions() SessionManager { return a.cfg.Sessions }

// MemorySessions предназначен для одного процесса.
type MemorySessions struct {
	mu          sync.Mutex
	items       map[string]SessionRecord
	nextCleanup int64
}

// NewMemorySessions создаёт пустое хранилище в памяти процесса.
func NewMemorySessions() *MemorySessions {
	return &MemorySessions{items: make(map[string]SessionRecord)}
}

// Register добавляет сессию без проверки лимита пользователя.
func (m *MemorySessions) Register(ctx context.Context, record SessionRecord) error {
	return m.RegisterLimited(ctx, record, 0)
}

// RegisterLimited проверяет лимит и добавляет сессию под одной блокировкой.
func (m *MemorySessions) RegisterLimited(ctx context.Context, record SessionRecord, limit int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().Unix()
	if limit < 0 || record.ID == "" || strings.TrimSpace(record.UserID) == "" || record.ExpiresAt <= now {
		return errors.New("certgate: invalid session record")
	}
	if m.items == nil {
		m.items = make(map[string]SessionRecord)
	}
	if now >= m.nextCleanup || len(m.items) >= defaultMaxRevocations {
		for id, s := range m.items {
			if s.ExpiresAt <= now {
				delete(m.items, id)
			}
		}
		m.nextCleanup = now + 60
	}
	if len(m.items) >= defaultMaxRevocations {
		return errors.New("certgate: session store full")
	}
	if limit > 0 {
		count := 0
		for id, s := range m.items {
			if id != record.ID && s.UserID == record.UserID && s.ExpiresAt > now {
				count++
				if count >= limit {
					return ErrSessionLimit
				}
			}
		}
	}
	m.items[record.ID] = record
	return nil
}

// Active сверяет запись и срок действия сессии.
func (m *MemorySessions) Active(ctx context.Context, record SessionRecord) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	current, ok := m.items[record.ID]
	return ok && current == record && current.ExpiresAt > time.Now().Unix(), nil
}

// List возвращает активные сессии пользователя от новых к старым.
func (m *MemorySessions) List(ctx context.Context, userID string) ([]SessionRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := []SessionRecord{}
	m.mu.Lock()
	now := time.Now().Unix()
	for _, s := range m.items {
		if s.UserID == userID && s.ExpiresAt > now {
			out = append(out, s)
		}
	}
	m.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].IssuedAt > out[j].IssuedAt })
	return out, nil
}

// Revoke завершает одну сессию по ID.
func (m *MemorySessions) Revoke(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	delete(m.items, id)
	m.mu.Unlock()
	return nil
}

// RevokeAll завершает все сессии пользователя.
func (m *MemorySessions) RevokeAll(ctx context.Context, userID string) error {
	if strings.TrimSpace(userID) == "" {
		return errors.New("certgate: empty user ID")
	}
	return m.remove(ctx, func(s SessionRecord) bool { return s.UserID == userID })
}

// RevokeByFingerprint завершает сессии с указанным отпечатком сертификата.
func (m *MemorySessions) RevokeByFingerprint(ctx context.Context, fp string) error {
	fp, ok := NormalizeFingerprint(fp)
	if !ok {
		return errors.New("certgate: invalid fingerprint")
	}
	return m.remove(ctx, func(s SessionRecord) bool { return s.Fingerprint == fp })
}

func (m *MemorySessions) remove(ctx context.Context, match func(SessionRecord) bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, s := range m.items {
		if match(s) {
			delete(m.items, id)
		}
	}
	return nil
}
