package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/store"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
)

func TestMain(m *testing.M) { testkit.Main(m) }

func TestGrantTableStoreConditionalUpsert(t *testing.T) {
	pool := testkit.Database(t)
	repo := store.NewRepository(pool)
	ctx := context.Background()

	if _, ok, err := repo.GrantTableVersion(ctx); err != nil || ok {
		t.Fatalf("expected empty grant table, ok=%v err=%v", ok, err)
	}

	s1, err := repo.StoreGrantTable(ctx, 10, []byte(`{"version":10,"routes":[],"refused":[]}`), "application:qits-deployments")
	if err != nil || s1.Outcome != store.OutcomeStored || s1.Held != 10 {
		t.Fatalf("expected stored 10, got %+v err=%v", s1, err)
	}

	s2, err := repo.StoreGrantTable(ctx, 10, []byte(`{"version":10,"routes":[],"refused":[]}`), "application:qits-deployments")
	if err != nil || s2.Outcome != store.OutcomeUnchanged || s2.Held != 10 {
		t.Fatalf("expected unchanged 10, got %+v err=%v", s2, err)
	}

	s3, err := repo.StoreGrantTable(ctx, 5, []byte(`{"version":5,"routes":[],"refused":[]}`), "application:qits-deployments")
	if err != nil || s3.Outcome != store.OutcomeOlder || s3.Held != 10 {
		t.Fatalf("expected older held=10, got %+v err=%v", s3, err)
	}

	held, err := repo.HeldGrantTable(ctx)
	if err != nil || held == nil || held.Version != 10 || held.ReceivedFrom != "application:qits-deployments" {
		t.Fatalf("unexpected held table: %+v err=%v", held, err)
	}
}

func TestClaudeCredentialRefreshRowLock(t *testing.T) {
	pool := testkit.Database(t)
	repo := store.NewRepository(pool)
	ctx := context.Background()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	res, _, err := repo.RefreshClaudeCredential(ctx, time.Hour, now, func(store.ClaudeCredential) store.Rotation {
		t.Fatal("callback must not run when not held")
		return store.Rotation{}
	})
	if err != nil || res != store.RefreshNotHeld {
		t.Fatalf("expected RefreshNotHeld, got %v err=%v", res, err)
	}

	ok, err := repo.AdoptClaudeCredential(ctx, store.ClaudeLogin{
		AccessToken:  "a1",
		RefreshToken: "r1",
		ExpiresAt:    now.Add(2 * time.Hour),
		Scopes:       "user:inference",
		Source:       "hand-over test",
	})
	if err != nil || !ok {
		t.Fatalf("adopt failed: ok=%v err=%v", ok, err)
	}
	// Second adopt does nothing
	ok2, err := repo.AdoptClaudeCredential(ctx, store.ClaudeLogin{
		AccessToken:  "a2",
		RefreshToken: "r2",
		ExpiresAt:    now.Add(2 * time.Hour),
		Source:       "hand-over test",
	})
	if err != nil || ok2 {
		t.Fatalf("expected second adopt false, got ok=%v err=%v", ok2, err)
	}

	// Not due yet (2h left vs 1h margin)
	res, _, err = repo.RefreshClaudeCredential(ctx, time.Hour, now, func(store.ClaudeCredential) store.Rotation {
		t.Fatal("callback must not run when not due")
		return store.Rotation{}
	})
	if err != nil || res != store.RefreshNotDue {
		t.Fatalf("expected RefreshNotDue, got %v err=%v", res, err)
	}

	// Failed refresh records last_refresh_error
	dueNow := now.Add(90 * time.Minute)
	res, held, err := repo.RefreshClaudeCredential(ctx, time.Hour, dueNow, func(store.ClaudeCredential) store.Rotation {
		return store.Rotation{Error: "the token endpoint answered 400"}
	})
	if err != nil || res != store.RefreshFailed || held == nil || held.LastRefreshError == nil || *held.LastRefreshError != "the token endpoint answered 400" {
		t.Fatalf("expected RefreshFailed with error recorded, got res=%v held=%+v err=%v", res, held, err)
	}

	// Successful refresh rotates tokens and clears error
	newRef := "r2-rotated"
	newScope := "user:inference user:profile"
	res, held, err = repo.RefreshClaudeCredential(ctx, time.Hour, dueNow, func(h store.ClaudeCredential) store.Rotation {
		if h.RefreshToken != "r1" {
			t.Errorf("expected r1, got %q", h.RefreshToken)
		}
		return store.Rotation{
			AccessToken:  "a2-rotated",
			RefreshToken: &newRef,
			ExpiresAt:    dueNow.Add(4 * time.Hour),
			Scopes:       &newScope,
		}
	})
	if err != nil || res != store.RefreshRotated || held.AccessToken != "a2-rotated" || held.RefreshToken != "r2-rotated" || held.LastRefreshError != nil {
		t.Fatalf("expected RefreshRotated, got res=%v held=%+v err=%v", res, held, err)
	}
	// String() must never contain tokens
	if s := held.String(); errors.Is(nil, nil) && (s == "" || containsAny(s, "a2-rotated", "r2-rotated")) {
		t.Fatalf("String() leaked token: %q", s)
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
	}
	return false
}
