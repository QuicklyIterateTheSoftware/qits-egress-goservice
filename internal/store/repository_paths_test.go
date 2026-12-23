package store_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/store"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
	"qits.wohlben.eu/qits-integrations-golib/db"
)

func repoPathsStrPtr(s string) *string { return &s }

// repoPathsFailUpdates makes every UPDATE of the Claude credential row fail inside Postgres,
// so the refresh transaction's write errors can be observed.
func repoPathsFailUpdates(t *testing.T, pool *db.Pool) {
	t.Helper()
	ctx := context.Background()
	for _, stmt := range []string{
		`create function repo_paths_refuse() returns trigger language plpgsql as $$ begin raise exception 'refused by test'; end $$`,
		`create trigger repo_paths_refuse before update on egress_claude_credential for each row execute function repo_paths_refuse()`,
	} {
		if _, err := pool.Exec(ctx, stmt); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRepositoryStringsNeverPrintTokens(t *testing.T) {
	exp := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	cred := store.ClaudeCredential{AccessToken: "sk-access", RefreshToken: "sk-refresh", ExpiresAt: exp, Source: "hand-over r"}
	login := store.ClaudeLogin{AccessToken: "sk-access", RefreshToken: "sk-refresh", ExpiresAt: exp, Source: "sign-in r"}
	rot := store.Rotation{AccessToken: "sk-access", RefreshToken: repoPathsStrPtr("sk-refresh"), ExpiresAt: exp}
	failed := store.Rotation{AccessToken: "sk-access", Error: "the token endpoint answered 400"}

	for want, got := range map[string]string{
		"ClaudeCredential[expiresAt=2030-01-01T00:00:00Z, source=hand-over r]": cred.String(),
		"ClaudeLogin[expiresAt=2030-01-01T00:00:00Z, source=sign-in r]":        login.String(),
		"Rotation[expiresAt=2030-01-01T00:00:00Z]":                             rot.String(),
		"Rotation[error=the token endpoint answered 400]":                      failed.String(),
	} {
		if got != want {
			t.Errorf("String() = %q, want %q", got, want)
		}
		if strings.Contains(got, "sk-") {
			t.Errorf("String() leaked a token: %q", got)
		}
	}
	if !rot.Succeeded() || failed.Succeeded() {
		t.Error("Succeeded is an empty Error")
	}
}

func TestRepositoryGrantTableClearAndErrors(t *testing.T) {
	ctx := context.Background()
	pool := testkit.Database(t)
	repo := store.NewRepository(pool)

	if held, err := repo.HeldGrantTable(ctx); err != nil || held != nil {
		t.Fatalf("nothing held yet: %+v %v", held, err)
	}
	before := time.Now().Add(-time.Minute)
	if _, err := repo.StoreGrantTable(ctx, 3, []byte(`{"version":3,"routes":[],"refused":[]}`), "application:qits-deployments"); err != nil {
		t.Fatal(err)
	}
	if v, ok, err := repo.GrantTableVersion(ctx); err != nil || !ok || v != 3 {
		t.Fatalf("held version: v=%d ok=%v err=%v", v, ok, err)
	}
	held, err := repo.HeldGrantTable(ctx)
	if err != nil || held == nil || held.Version != 3 || held.ReceivedAt.Before(before) || held.ReceivedAt.Location() != time.UTC {
		t.Fatalf("held table: %+v %v", held, err)
	}
	if !strings.Contains(held.Body, `"version": 3`) && !strings.Contains(held.Body, `"version":3`) {
		t.Fatalf("held body: %s", held.Body)
	}
	if err := repo.ClearGrantTable(ctx); err != nil {
		t.Fatal(err)
	}
	if v, ok, err := repo.GrantTableVersion(ctx); err != nil || ok || v != 0 {
		t.Fatalf("cleared: v=%d ok=%v err=%v", v, ok, err)
	}
	// After a clear, an older version than before stores again.
	if s, err := repo.StoreGrantTable(ctx, 1, []byte(`{}`), "x"); err != nil || s.Outcome != store.OutcomeStored || s.Held != 1 {
		t.Fatalf("store after clear: %+v %v", s, err)
	}

	if _, err := pool.Exec(ctx, "drop table egress_grant_table"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := repo.GrantTableVersion(ctx); err == nil {
		t.Error("GrantTableVersion on a missing table must fail")
	}
	if _, err := repo.HeldGrantTable(ctx); err == nil {
		t.Error("HeldGrantTable on a missing table must fail")
	}
	if _, err := repo.StoreGrantTable(ctx, 2, []byte(`{}`), "x"); err == nil {
		t.Error("StoreGrantTable on a missing table must fail")
	}
	if err := repo.ClearGrantTable(ctx); err == nil {
		t.Error("ClearGrantTable on a missing table must fail")
	}
}

func TestRepositoryClaudeCredentialAdoptReplaceAndRead(t *testing.T) {
	ctx := context.Background()
	repo := store.NewRepository(testkit.Database(t))

	if c, err := repo.HeldClaudeCredential(ctx); err != nil || c != nil {
		t.Fatalf("nothing held yet: %+v %v", c, err)
	}

	exp := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	refreshExp := exp.Add(30 * 24 * time.Hour)
	ok, err := repo.AdoptClaudeCredential(ctx, store.ClaudeLogin{
		AccessToken: "a1", RefreshToken: "r1", ExpiresAt: exp, RefreshExpiresAt: &refreshExp,
		Scopes: "user:inference user:profile", SubscriptionType: repoPathsStrPtr("max"),
		RateLimitTier: repoPathsStrPtr("tier-x"), Source: "hand-over runner",
	})
	if err != nil || !ok {
		t.Fatalf("adopt: %v %v", ok, err)
	}
	c, err := repo.HeldClaudeCredential(ctx)
	if err != nil || c == nil {
		t.Fatalf("held: %+v %v", c, err)
	}
	if c.AccessToken != "a1" || c.RefreshToken != "r1" || !c.ExpiresAt.Equal(exp) || c.RefreshExpiresAt == nil ||
		!c.RefreshExpiresAt.Equal(refreshExp) || c.Scopes != "user:inference user:profile" ||
		*c.SubscriptionType != "max" || *c.RateLimitTier != "tier-x" || c.Source != "hand-over runner" ||
		c.LastRefreshAt != nil || c.LastRefreshError != nil || c.UpdatedAt.IsZero() {
		t.Fatalf("unexpected held credential: %+v", c)
	}

	// Replace overwrites unconditionally and clears optional fields.
	if err := repo.ReplaceClaudeCredential(ctx, store.ClaudeLogin{
		AccessToken: "a2", RefreshToken: "r2", ExpiresAt: exp.Add(time.Hour), Scopes: "user:inference", Source: "sign-in runner",
	}); err != nil {
		t.Fatal(err)
	}
	c, err = repo.HeldClaudeCredential(ctx)
	if err != nil || c.AccessToken != "a2" || c.RefreshToken != "r2" || c.RefreshExpiresAt != nil ||
		c.SubscriptionType != nil || c.Source != "sign-in runner" {
		t.Fatalf("replaced: %+v %v", c, err)
	}

	if err := repo.ClearClaudeCredential(ctx); err != nil {
		t.Fatal(err)
	}
	if c, err := repo.HeldClaudeCredential(ctx); err != nil || c != nil {
		t.Fatalf("cleared: %+v %v", c, err)
	}
	// Replace also inserts when nothing is held.
	if err := repo.ReplaceClaudeCredential(ctx, store.ClaudeLogin{AccessToken: "a3", RefreshToken: "r3", ExpiresAt: exp, Source: "s"}); err != nil {
		t.Fatal(err)
	}
	if c, _ := repo.HeldClaudeCredential(ctx); c == nil || c.AccessToken != "a3" {
		t.Fatalf("replace into an empty store: %+v", c)
	}
}

func TestRepositoryRefreshKeepsTheRefreshTokenAndScopesWhenNotRotated(t *testing.T) {
	ctx := context.Background()
	repo := store.NewRepository(testkit.Database(t))
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	if err := repo.ReplaceClaudeCredential(ctx, store.ClaudeLogin{
		AccessToken: "a1", RefreshToken: "r1", ExpiresAt: now.Add(-time.Hour), Scopes: "user:inference", Source: "s",
	}); err != nil {
		t.Fatal(err)
	}
	res, held, err := repo.RefreshClaudeCredential(ctx, time.Hour, now, func(store.ClaudeCredential) store.Rotation {
		return store.Rotation{AccessToken: "a2", RefreshToken: repoPathsStrPtr(""), ExpiresAt: now.Add(8 * time.Hour)}
	})
	if err != nil || res != store.RefreshRotated {
		t.Fatalf("rotate: %v %v", res, err)
	}
	if held.AccessToken != "a2" || held.RefreshToken != "r1" || held.Scopes != "user:inference" ||
		held.LastRefreshAt == nil || !held.LastRefreshAt.Equal(now) || !held.UpdatedAt.Equal(now) {
		t.Fatalf("an empty rotated refresh token keeps the held one, nil scopes keep the held scopes: %+v", held)
	}
	stored, _ := repo.HeldClaudeCredential(ctx)
	if stored.AccessToken != "a2" || stored.RefreshToken != "r1" || stored.Scopes != "user:inference" ||
		stored.LastRefreshAt == nil || stored.LastRefreshError != nil {
		t.Fatalf("stored after rotation: %+v", stored)
	}
}

func TestRepositoryRefreshMovesTheRefreshExpiryOnlyWhenGiven(t *testing.T) {
	ctx := context.Background()
	repo := store.NewRepository(testkit.Database(t))
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	signedIn := now.Add(5 * 24 * time.Hour)
	moved := now.Add(30 * 24 * time.Hour)
	if err := repo.ReplaceClaudeCredential(ctx, store.ClaudeLogin{
		AccessToken: "a1", RefreshToken: "r1", ExpiresAt: now, RefreshExpiresAt: &signedIn, Source: "s",
	}); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		name        string
		given, want *time.Time
	}{
		{"not given", nil, &signedIn},
		{"given", &moved, &moved},
		{"not given again", nil, &moved},
	} {
		res, held, err := repo.RefreshClaudeCredential(ctx, time.Hour, now, func(store.ClaudeCredential) store.Rotation {
			return store.Rotation{AccessToken: "a2", ExpiresAt: now, RefreshExpiresAt: step.given}
		})
		if err != nil || res != store.RefreshRotated {
			t.Fatalf("%s: %v %v", step.name, res, err)
		}
		stored, err := repo.HeldClaudeCredential(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for where, c := range map[string]*store.ClaudeCredential{"returned": held, "stored": stored} {
			if c.RefreshExpiresAt == nil || !c.RefreshExpiresAt.Equal(*step.want) {
				t.Fatalf("%s: %s refreshExpiresAt %v, want %v", step.name, where, c.RefreshExpiresAt, step.want)
			}
		}
	}
}

func TestRepositoryRefreshWriteFailuresAreReported(t *testing.T) {
	ctx := context.Background()
	pool := testkit.Database(t)
	repo := store.NewRepository(pool)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	if err := repo.ReplaceClaudeCredential(ctx, store.ClaudeLogin{
		AccessToken: "a1", RefreshToken: "r1", ExpiresAt: now.Add(-time.Hour), Scopes: "s", Source: "s",
	}); err != nil {
		t.Fatal(err)
	}
	repoPathsFailUpdates(t, pool)

	res, held, err := repo.RefreshClaudeCredential(ctx, time.Hour, now, func(store.ClaudeCredential) store.Rotation {
		return store.Rotation{Error: "the token endpoint answered 400"}
	})
	if err == nil || res != store.RefreshFailed || held == nil || held.LastRefreshError != nil {
		t.Fatalf("a failed error write: res=%v held=%+v err=%v", res, held, err)
	}
	res, held, err = repo.RefreshClaudeCredential(ctx, time.Hour, now, func(store.ClaudeCredential) store.Rotation {
		return store.Rotation{AccessToken: "a2", ExpiresAt: now.Add(time.Hour)}
	})
	if err == nil || res != store.RefreshFailed || held == nil || held.AccessToken != "a1" {
		t.Fatalf("a failed rotation write: res=%v held=%+v err=%v", res, held, err)
	}
	if c, _ := repo.HeldClaudeCredential(ctx); c.AccessToken != "a1" || c.LastRefreshError != nil {
		t.Fatalf("nothing was written: %+v", c)
	}
}

func TestRepositoryClaudeCredentialErrors(t *testing.T) {
	ctx := context.Background()
	pool := testkit.Database(t)
	repo := store.NewRepository(pool)

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := repo.RefreshClaudeCredential(cancelled, time.Hour, time.Now(), func(store.ClaudeCredential) store.Rotation {
		t.Fatal("no call without a transaction")
		return store.Rotation{}
	}); err == nil {
		t.Error("a refresh that cannot begin must fail")
	}

	if _, err := pool.Exec(ctx, "drop table egress_claude_credential"); err != nil {
		t.Fatal(err)
	}
	login := store.ClaudeLogin{AccessToken: "a", RefreshToken: "r", ExpiresAt: time.Now(), Source: "s"}
	if _, err := repo.HeldClaudeCredential(ctx); err == nil {
		t.Error("HeldClaudeCredential on a missing table must fail")
	}
	if _, err := repo.AdoptClaudeCredential(ctx, login); err == nil {
		t.Error("AdoptClaudeCredential on a missing table must fail")
	}
	if err := repo.ReplaceClaudeCredential(ctx, login); err == nil {
		t.Error("ReplaceClaudeCredential on a missing table must fail")
	}
	if err := repo.ClearClaudeCredential(ctx); err == nil {
		t.Error("ClearClaudeCredential on a missing table must fail")
	}
	if res, _, err := repo.RefreshClaudeCredential(ctx, time.Hour, time.Now(), func(store.ClaudeCredential) store.Rotation {
		t.Fatal("no call without a row")
		return store.Rotation{}
	}); err == nil || res != store.RefreshNotHeld {
		t.Errorf("a refresh on a missing table: %v %v", res, err)
	}
}
