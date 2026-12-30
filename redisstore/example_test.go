package redisstore_test

import (
	"fmt"

	"github.com/redis/go-redis/v9"
	"github.com/zoi1op/certgate"
	"github.com/zoi1op/certgate/redisstore"
)

func ExampleNew() {
	client := redis.NewClient(&redis.Options{
		Addr: "127.0.0.1:6379", ContextTimeoutEnabled: true,
	})
	defer client.Close()
	store, err := redisstore.New(client, "portal:dev")
	if err != nil {
		panic(err)
	}
	// Добавь эти поля к настройкам сертификатов и куки.
	cfg := certgate.Config{
		Revocations:  store,
		Sessions:     store.Sessions(),
		SessionLimit: 3,
		RateLimiter:  store,
	}
	_, limited := cfg.Sessions.(certgate.LimitedSessionManager)
	fmt.Println(limited)
	// Output: true
}
