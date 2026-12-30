package redisstore

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/zoi1op/certgate"
)

type sessions struct {
	client redis.UniversalClient
	prefix string
}

// Sessions использует тот же клиент и отдельную группу ключей.
func (s *Store) Sessions() certgate.SessionManager {
	return &sessions{client: s.client, prefix: s.prefix + "{sessions}:"}
}

// Запись и оба индекса обновляем вместе. Индекс живёт до последней куки.
const registerSession = `
for i=2,3 do
 redis.call("ZREMRANGEBYSCORE",KEYS[i],"-inf",ARGV[1])
end
local limit = tonumber(ARGV[5])
if limit > 0 and redis.call("ZCARD",KEYS[2]) >= limit and not redis.call("ZSCORE",KEYS[2],ARGV[3]) then
 return 0
end
for i=2,3 do
 redis.call("ZADD",KEYS[i],ARGV[2],ARGV[3])
 local last=redis.call("ZREVRANGE",KEYS[i],0,0,"WITHSCORES")
 redis.call("EXPIREAT",KEYS[i],last[2])
end
redis.call("SET",KEYS[1],ARGV[4])
return redis.call("EXPIREAT",KEYS[1],ARGV[2])
`

func (s *sessions) Register(ctx context.Context, r certgate.SessionRecord) error {
	return s.RegisterLimited(ctx, r, 0)
}

func (s *sessions) RegisterLimited(ctx context.Context, r certgate.SessionRecord, limit int) error {
	now := time.Now().Unix()
	if limit < 0 || r.ID == "" || strings.TrimSpace(r.UserID) == "" || r.ExpiresAt <= now {
		return errors.New("redisstore: invalid session record")
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	keys := []string{s.prefix + "id:" + r.ID, s.prefix + "user:" + r.UserID, s.prefix + "fp:" + r.Fingerprint}
	n, err := s.client.Eval(ctx, registerSession, keys, now, r.ExpiresAt, r.ID, data, limit).Int()
	if err == nil && n == 0 {
		return certgate.ErrSessionLimit
	}
	return err
}

func (s *sessions) Active(ctx context.Context, r certgate.SessionRecord) (bool, error) {
	raw, err := s.client.Get(ctx, s.prefix+"id:"+r.ID).Bytes()
	if errors.Is(err, redis.Nil) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var stored certgate.SessionRecord
	if err := json.Unmarshal(raw, &stored); err != nil {
		return false, err
	}
	return stored == r && stored.ExpiresAt > time.Now().Unix(), nil
}

func (s *sessions) keys(ctx context.Context, index string) ([]string, error) {
	min := "(" + strconv.FormatInt(time.Now().Unix(), 10)
	ids, err := s.client.ZRangeByScore(ctx, s.prefix+index, &redis.ZRangeBy{Min: min, Max: "+inf"}).Result()
	if err != nil {
		return nil, err
	}
	for i, id := range ids {
		ids[i] = s.prefix + "id:" + id
	}
	return ids, nil
}

func (s *sessions) List(ctx context.Context, userID string) ([]certgate.SessionRecord, error) {
	keys, err := s.keys(ctx, "user:"+userID)
	if err != nil {
		return nil, err
	}
	out, err := s.records(ctx, keys)
	if err != nil {
		return nil, err
	}
	for _, r := range out {
		if r.UserID != userID {
			return nil, errors.New("redisstore: inconsistent user index")
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IssuedAt > out[j].IssuedAt })
	return out, nil
}

func (s *sessions) records(ctx context.Context, keys []string) ([]certgate.SessionRecord, error) {
	out := []certgate.SessionRecord{}
	if len(keys) == 0 {
		return out, nil
	}
	rows, err := s.client.MGet(ctx, keys...).Result()
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	for i, raw := range rows {
		if raw == nil {
			continue
		}
		data, ok := raw.(string)
		if !ok {
			return nil, errors.New("redisstore: invalid session data")
		}
		var r certgate.SessionRecord
		if err := json.Unmarshal([]byte(data), &r); err != nil {
			return nil, err
		}
		if r.ExpiresAt > now && keys[i] == s.prefix+"id:"+r.ID {
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *sessions) Revoke(ctx context.Context, id string) error {
	return s.removeRecords(ctx, []string{s.prefix + "id:" + id})
}

func (s *sessions) RevokeAll(ctx context.Context, userID string) error {
	if strings.TrimSpace(userID) == "" {
		return errors.New("redisstore: empty user ID")
	}
	return s.remove(ctx, "user:"+userID)
}

func (s *sessions) RevokeByFingerprint(ctx context.Context, fp string) error {
	fp, ok := certgate.NormalizeFingerprint(fp)
	if !ok {
		return errors.New("redisstore: invalid fingerprint")
	}
	return s.remove(ctx, "fp:"+fp)
}

func (s *sessions) remove(ctx context.Context, index string) error {
	keys, err := s.keys(ctx, index)
	if err != nil || len(keys) == 0 {
		return err
	}
	return s.removeRecords(ctx, keys)
}

// Вместе с сессией освобождаем место в лимите.
func (s *sessions) removeRecords(ctx context.Context, keys []string) error {
	rows, err := s.records(ctx, keys)
	if err != nil || len(rows) == 0 {
		return err
	}
	_, err = s.client.TxPipelined(ctx, func(pipe redis.Pipeliner) error {
		for _, r := range rows {
			pipe.Del(ctx, s.prefix+"id:"+r.ID)
			pipe.ZRem(ctx, s.prefix+"user:"+r.UserID, r.ID)
			pipe.ZRem(ctx, s.prefix+"fp:"+r.Fingerprint, r.ID)
		}
		return nil
	})
	return err
}
