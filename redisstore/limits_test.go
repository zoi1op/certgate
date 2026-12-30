package redisstore

import (
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zoi1op/certgate"
)

func TestRedisLimits(t *testing.T) {
	a, b := testRedis(t)
	prefix := "test:" + rand.Text()
	one, _ := New(a, prefix)
	two, _ := New(b, prefix)
	stores := []*Store{one, two}
	ctx := t.Context()
	var wg sync.WaitGroup
	var logins, active atomic.Int32
	for i := range 32 {
		wg.Go(func() {
			s := stores[i%2]
			ok, err := s.Allow(ctx, "192.0.2.1", 7, time.Minute)
			if err != nil {
				t.Error(err)
			}
			if ok {
				logins.Add(1)
			}
			rec := certgate.SessionRecord{ID: fmt.Sprint(i), UserID: "one", Fingerprint: strings.Repeat("cd", 32), ExpiresAt: time.Now().Unix() + 60}
			err = s.Sessions().(certgate.LimitedSessionManager).RegisterLimited(ctx, rec, 3)
			if err == nil {
				active.Add(1)
			} else if !errors.Is(err, certgate.ErrSessionLimit) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if logins.Load() != 7 || active.Load() != 3 {
		t.Fatalf("logins=%d sessions=%d", logins.Load(), active.Load())
	}
	if ok, err := one.Allow(ctx, "192.0.2.2", 1, time.Minute); !ok || err != nil {
		t.Fatalf("other IP: %v", err)
	}
	keys, err := a.Keys(ctx, prefix+":login:*").Result()
	if err != nil || len(keys) != 2 {
		t.Fatalf("rate limit keys: %v %v", keys, err)
	}
	for _, key := range keys {
		if ttl, err := a.PTTL(ctx, key).Result(); err != nil || ttl <= 0 || ttl > time.Minute {
			t.Fatalf("limiter TTL=%v err=%v", ttl, err)
		}
	}
	records, err := one.Sessions().List(ctx, "one")
	if err != nil || len(records) != 3 {
		t.Fatalf("list=%v err=%v", records, err)
	}
	if err := one.Sessions().Revoke(ctx, records[0].ID); err != nil {
		t.Fatal(err)
	}
	replacement := records[0]
	replacement.ID = "new"
	if err := two.Sessions().(certgate.LimitedSessionManager).RegisterLimited(ctx, replacement, 3); err != nil {
		t.Fatal(err)
	}
	if err := two.Sessions().RevokeByFingerprint(ctx, replacement.Fingerprint); err != nil {
		t.Fatal(err)
	}
	replacement.ID = "last"
	if err := one.Sessions().(certgate.LimitedSessionManager).RegisterLimited(ctx, replacement, 1); err != nil {
		t.Fatal(err)
	}
}
