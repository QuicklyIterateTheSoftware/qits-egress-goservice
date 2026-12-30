package api_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/apigen"
	"qits.wohlben.eu/qits-egress-goservice/internal/claude"
	"qits.wohlben.eu/qits-egress-goservice/internal/store"
	"qits.wohlben.eu/qits-egress-goservice/internal/testkit"
)

type quotaRoundTripFunc func(*http.Request) (*http.Response, error)

func (f quotaRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestClaudeQuotaDoorSnapshotAndRefresh(t *testing.T) {
	now := time.Date(2026, 12, 30, 16, 20, 0, 0, time.UTC)
	env := testkit.Start(t, testkit.Options{Now: func() time.Time { return now }})

	exp := now.Add(2 * time.Hour)
	if err := env.Repo.ReplaceClaudeCredential(context.Background(), store.ClaudeLogin{
		AccessToken:  "claude-tok-1",
		RefreshToken: "claude-ref-1",
		ExpiresAt:    exp,
		Scopes:       "user:inference user:profile",
		Source:       "test",
	}); err != nil {
		t.Fatal(err)
	}
	if err := env.ClaudeCreds.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	env.ClaudeQuotas.SetTransport(quotaRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(`{
				"five_hour": {"utilization": 42.5, "resets_at": "2026-12-30T21:00:00Z"},
				"seven_day": {"utilization": 98.0, "resets_at": "2027-01-03T20:00:00Z"}
			}`)),
		}, nil
	}))

	tok := env.Idp.Mint(t, []string{"qits:system"}, map[string]any{"sub": "dev-qits-workspaces-goservice"})
	get := func(path string) apigen.ClaudeQuotaStatus {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, env.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			t.Fatalf("%s answered %d: %s", path, resp.StatusCode, body)
		}
		var out apigen.ClaudeQuotaStatus
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	// Default read returns cached snapshot (empty) without contacting upstream.
	empty := get("/egress/api/claude-quota")
	if len(empty.Limits) != 0 || calls.Load() != 0 {
		t.Fatalf("expected empty snapshot with 0 calls, got %+v calls=%d", empty, calls.Load())
	}

	// Passive observation populates snapshot without upstream calls.
	env.ClaudeQuotas.ObserveResponse(&http.Response{
		Header: http.Header{
			"Anthropic-Ratelimit-Unified-7d-Utilization": {"0.975"},
			"Anthropic-Ratelimit-Unified-7d-Reset":       {"1799006400"},
		},
	})
	passive := get("/egress/api/claude-quota")
	if calls.Load() != 0 || len(passive.Limits) != 1 || passive.Limits[0].Window != apigen.ClaudeQuotaLimitWindowWeekly || passive.Limits[0].UsedPercent != 97.5 {
		t.Fatalf("unexpected passive snapshot: %+v calls=%d", passive, calls.Load())
	}

	// refresh=true fetches fresh values from Anthropic's usage endpoint.
	refreshed := get("/egress/api/claude-quota?refresh=true")
	if calls.Load() != 1 || len(refreshed.Limits) != 2 || refreshed.Limits[0].UsedPercent != 42.5 || refreshed.Limits[1].UsedPercent != 98 {
		t.Fatalf("unexpected refreshed snapshot: %+v calls=%d", refreshed, calls.Load())
	}

	// Subsequent snapshot read returns refreshed values with no extra upstream call.
	cached := get("/egress/api/claude-quota")
	if calls.Load() != 1 || len(cached.Limits) != 2 || cached.Limits[1].UsedPercent != 98 {
		t.Fatalf("unexpected cached snapshot: %+v calls=%d", cached, calls.Load())
	}
	_ = claude.QuotaWindowWeekly
}
