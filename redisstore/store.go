// Пакет redisstore хранит в Redis сессии, отметки об отзыве, лимиты и подключения OpenVPN.
package redisstore

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/zoi1op/certgate"
)

// Store разделяет данные приложений по префиксу ключей.
type Store struct {
	client redis.UniversalClient
	prefix string
}

var _ certgate.ContextRevocationStore = (*Store)(nil)

// New использует готовый клиент. Закрывает его приложение.
func New(client redis.UniversalClient, prefix string) (*Store, error) {
	if client == nil || strings.TrimSpace(prefix) == "" {
		return nil, errors.New("redisstore: client and key prefix are required")
	}
	return &Store{client: client, prefix: prefix + ":"}, nil
}

// RevokeContext хранит отметку до истечения куки.
func (s *Store) RevokeContext(ctx context.Context, id string, until time.Time) error {
	ttl := time.Until(until)
	if ttl <= 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	// Округляем вверх, чтобы отметка не пропала раньше куки.
	return s.client.Set(ctx, s.prefix+"revoked:"+id, "1", ttl.Truncate(time.Millisecond)+time.Millisecond).Err()
}

// IsRevokedContext проверяет отзыв сессии и возвращает ошибку при сбое Redis.
func (s *Store) IsRevokedContext(ctx context.Context, id string, _ time.Time) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	n, err := s.client.Exists(ctx, s.prefix+"revoked:"+id).Result()
	return n != 0 || err != nil, err
}

// Revoke отзывает сессию. Для обработки ошибок используй RevokeContext.
func (s *Store) Revoke(id string, until time.Time) {
	_ = s.RevokeContext(context.Background(), id, until)
}

// IsRevoked считает сессию отозванной и при сбое Redis.
func (s *Store) IsRevoked(id string, now time.Time) bool {
	revoked, _ := s.IsRevokedContext(context.Background(), id, now)
	return revoked
}
