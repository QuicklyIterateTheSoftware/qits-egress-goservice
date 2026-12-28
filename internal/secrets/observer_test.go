package secrets_test

import (
	"context"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/secrets"
	"qits.wohlben.eu/qits-egress-goservice/internal/store"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
)

func TestMain(m *testing.M) { testkit.Main(m) }

func strPtr(s string) *string { return &s }
func i32Ptr(v int32) *int32   { return &v }

func TestParseGitHubTokenExpiration(t *testing.T) {
	cases := []struct {
		raw  string
		want time.Time
		ok   bool
	}{
		{"2027-01-15 08:30:00 UTC", time.Date(2027, 1, 15, 8, 30, 0, 0, time.UTC), true},
		{"2027-01-15 03:30:00 -0500", time.Date(2027, 1, 15, 8, 30, 0, 0, time.UTC), true},
		{"2027-01-15T08:30:00Z", time.Date(2027, 1, 15, 8, 30, 0, 0, time.UTC), true},
		{"2027-01-15 08:30:00 GMT", time.Date(2027, 1, 15, 8, 30, 0, 0, time.UTC), true},
		{"", time.Time{}, false},
		{"not-a-date", time.Time{}, false},
	}
	for _, tc := range cases {
		got, ok := secrets.ParseGitHubTokenExpiration(tc.raw)
		if ok != tc.ok {
			t.Errorf("ParseGitHubTokenExpiration(%q) ok=%v, want %v", tc.raw, ok, tc.ok)
			continue
		}
		if ok && !got.Equal(tc.want) {
			t.Errorf("ParseGitHubTokenExpiration(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestObserverStatusSemanticsAndBatchOrdering(t *testing.T) {
	pool := testkit.Database(t)
	repo := store.NewRepository(pool)
	ctx := context.Background()

	clock := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	obs := secrets.NewObserver(secrets.ObserverOptions{
		Repo: repo,
		Now:  func() time.Time { return clock },
	})

	// 403, 404, 500, 502 are completely neutral
	obs.ObserveSecretResponse("HETZNER_DNS", "api.hetzner.cloud", 403, "")
	obs.ObserveSecretResponse("HETZNER_DNS", "api.hetzner.cloud", 404, "")
	obs.ObserveSecretResponse("HETZNER_DNS", "api.hetzner.cloud", 500, "")
	if err := obs.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if st, err := repo.GetSecretState(ctx, "HETZNER_DNS"); err != nil || st != nil {
		t.Fatalf("expected neutral statuses to create no state, got st=%+v err=%v", st, err)
	}

	// Two 401s accumulate consecutive_401=2 and preserve first_401_at
	t1 := clock
	obs.ObserveSecretResponse("HETZNER_DNS", "api.hetzner.cloud", 401, "")
	clock = clock.Add(2 * time.Minute)
	t2 := clock
	obs.ObserveSecretResponse("HETZNER_DNS", "api.hetzner.cloud", 401, "")
	if err := obs.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	st, err := repo.GetSecretState(ctx, "HETZNER_DNS")
	if err != nil || st == nil || st.Consecutive401 != 2 || !st.First401At.Equal(t1) || !st.Last401At.Equal(t2) {
		t.Fatalf("unexpected 401 state: %+v err=%v", st, err)
	}

	// 403 does NOT clear an active 401 streak
	clock = clock.Add(time.Minute)
	obs.ObserveSecretResponse("HETZNER_DNS", "api.hetzner.cloud", 403, "")
	if err := obs.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	st, _ = repo.GetSecretState(ctx, "HETZNER_DNS")
	if st.Consecutive401 != 2 {
		t.Fatalf("403 must not clear consecutive_401, got %d", st.Consecutive401)
	}

	// 200 clears streak, sets last_accepted_at, and parses expiry header
	clock = clock.Add(time.Minute)
	t3 := clock
	obs.ObserveSecretResponse("HETZNER_DNS", "api.hetzner.cloud", 200, "2027-03-01 00:00:00 UTC")
	if err := obs.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	st, _ = repo.GetSecretState(ctx, "HETZNER_DNS")
	wantExp := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	if st.Consecutive401 != 0 || st.First401At != nil || !st.LastAcceptedAt.Equal(t3) || st.ExpiresAt == nil || !st.ExpiresAt.Equal(wantExp) {
		t.Fatalf("unexpected accepted state: %+v", st)
	}

	// Same batch: 401 followed by 200 ends accepted (0 streak)
	clock = clock.Add(time.Minute)
	obs.ObserveSecretResponse("HETZNER_DNS", "api.hetzner.cloud", 401, "")
	clock = clock.Add(time.Second)
	obs.ObserveSecretResponse("HETZNER_DNS", "api.hetzner.cloud", 204, "")
	if err := obs.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	st, _ = repo.GetSecretState(ctx, "HETZNER_DNS")
	if st.Consecutive401 != 0 || st.First401At != nil {
		t.Fatalf("204 after 401 in same batch should clear streak: %+v", st)
	}
}
