package redisstore

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/zoi1op/certgate"
)

var _ certgate.DistributedRateLimiter = (*Store)(nil)

// Окно начинается с первой попытки и не продлевается при повторных.
const countLogin = `
local n = redis.call("INCR",KEYS[1])
if n == 1 then redis.call("PEXPIRE",KEYS[1],ARGV[1]) end
return n
`

// Allow учитывает попытку входа с IP и проверяет общий лимит.
func (s *Store) Allow(ctx context.Context, ip string, limit int, window time.Duration) (bool, error) {
	if limit < 0 {
		return true, nil
	}
	if window <= 0 || limit == 0 {
		return false, errors.New("redisstore: invalid rate limit")
	}
	key := fmt.Sprintf("%slogin:%x", s.prefix, sha256.Sum256([]byte(ip)))
	ms := (window-1)/time.Millisecond + 1
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	n, err := s.client.Eval(ctx, countLogin, []string{key}, int64(ms)).Int64()
	return err == nil && n <= int64(limit), err
}
