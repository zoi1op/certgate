package redisstore

import (
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/zoi1op/certgate"
)

func TestRedisSessions(t *testing.T) {
	a, b := testRedis(t)
	prefix := "test:" + rand.Text()
	writer, _ := New(a, prefix)
	reader, _ := New(b, prefix)
	other, _ := New(b, prefix+"-other")
	first, second := writer.Sessions(), reader.Sessions()
	ctx := t.Context()
	now := time.Now().Unix()
	alice := certgate.SessionRecord{ID: "first", UserID: "alice", Fingerprint: strings.Repeat("ab", 32), IssuedAt: now - 5, ExpiresAt: now + 3600}
	next := alice
	next.ID = "second"
	next.IssuedAt = now
	next.ExpiresAt = now + 120
	token := alice
	token.ID = "third"
	token.Fingerprint = strings.Repeat("cd", 32)
	bob := token
	bob.ID = "last"
	bob.UserID = "bob"
	bob.Fingerprint = strings.Repeat("de", 32)
	for _, r := range []certgate.SessionRecord{alice, next, token, bob} {
		if err := first.Register(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	assertActive := func(r certgate.SessionRecord, want bool) {
		t.Helper()
		if got, err := second.Active(ctx, r); err != nil || got != want {
			t.Fatalf("%s active=%v want=%v err=%v", r.ID, got, want, err)
		}
	}
	assertActive(alice, true)
	if ok, err := other.Sessions().Active(ctx, alice); ok || err != nil {
		t.Fatal("unexpected session in other prefix")
	}
	changed := alice
	changed.UserID = "bob"
	assertActive(changed, false)
	if list, err := second.List(ctx, "alice"); err != nil || len(list) != 3 || list[0].ID != next.ID {
		t.Fatalf("list=%v err=%v", list, err)
	}
	if err := second.Revoke(ctx, next.ID); err != nil {
		t.Fatal(err)
	}
	assertActive(next, false)
	assertActive(alice, true)
	if err := second.RevokeByFingerprint(ctx, strings.ToUpper(alice.Fingerprint)); err != nil {
		t.Fatal(err)
	}
	assertActive(alice, false)
	assertActive(token, true)
	if list, err := first.List(ctx, "alice"); err != nil || len(list) != 1 || list[0] != token {
		t.Fatalf("list=%v err=%v", list, err)
	}
	if err := first.RevokeAll(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	assertActive(token, false)
	assertActive(bob, true)
	if err := first.RevokeAll(ctx, ""); err == nil {
		t.Fatal("accepted empty user ID")
	}
	if err := first.RevokeByFingerprint(ctx, "bad"); err == nil {
		t.Fatal("accepted invalid fingerprint")
	}
}
