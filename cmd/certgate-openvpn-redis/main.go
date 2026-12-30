// Хуки OpenVPN и обновление статуса в Redis.
package main

import (
	"context"
	"log"
	"os"
	"strings"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/zoi1op/certgate/redisstore"
)

func main() {
	if len(os.Args) < 4 || (os.Args[1] != "hook" && os.Args[1] != "sync") || (os.Args[1] == "sync" && len(os.Args) != 5) {
		log.Fatal("usage: certgate-openvpn-redis hook|sync <redis-url-file> <prefix> [status.tsv]")
	}
	data, err := os.ReadFile(os.Args[2])
	if err != nil {
		log.Fatal(err)
	}
	opts, err := redis.ParseURL(strings.TrimSpace(string(data)))
	if err != nil {
		log.Fatal("invalid Redis URL")
	}
	opts.ContextTimeoutEnabled = true
	opts.MaxRetries = -1
	opts.DialTimeout = time.Second
	opts.ReadTimeout = time.Second
	opts.WriteTimeout = time.Second
	client := redis.NewClient(opts)
	defer client.Close()
	store, err := redisstore.New(client, os.Args[3])
	if err != nil {
		log.Fatal(err)
	}
	if os.Args[1] == "hook" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := store.OpenVPNHook(ctx, os.Getenv); err != nil {
			log.Fatal(err)
		}
		return
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := store.SyncOpenVPN(ctx, os.Args[4])
		cancel()
		if err != nil {
			log.Printf("OpenVPN status: %v", err)
		}
		<-tick.C
	}
}
