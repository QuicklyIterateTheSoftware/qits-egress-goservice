package claude

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/secretreg"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestQuotaTrackerObserveResponseCapturesUnifiedHeaders(t *testing.T) {
	now := time.Date(2026, 12, 30, 16, 20, 0, 0, time.UTC)
	qt := NewQuotaTracker(QuotaOptions{Now: func() time.Time { return now }})

	resp := &http.Response{
		StatusCode: http.StatusOK,
		Header: http.Header{
			"Anthropic-Ratelimit-Unified-5h-Utilization": {"0.415"},
			"Anthropic-Ratelimit-Unified-5h-Reset":       {"1798664400"},
			"Anthropic-Ratelimit-Unified-7d-Utilization": {"0.982"},
			"Anthropic-Ratelimit-Unified-7d-Reset":       {"1799006400"},
		},
	}
	qt.ObserveResponse(resp)

	snap := qt.Snapshot()
	if snap.RateLimitedUntil != nil || snap.RefreshError != nil {
		t.Fatalf("unexpected error/backoff: %+v", snap)
	}
	if len(snap.Limits) != 2 {
		t.Fatalf("expected 2 limits, got %+v", snap.Limits)
	}
	if snap.Limits[0].Window != QuotaWindowFiveHour || snap.Limits[0].UsedPercent != 41.5 ||
		snap.Limits[0].ResetsAt == nil || snap.Limits[0].ResetsAt.Unix() != 1798664400 ||
		!snap.Limits[0].ObservedAt.Equal(now) {
		t.Fatalf("unexpected 5h limit: %+v", snap.Limits[0])
	}
	if snap.Limits[1].Window != QuotaWindowWeekly || snap.Limits[1].UsedPercent != 98.2 ||
		snap.Limits[1].ResetsAt == nil || snap.Limits[1].ResetsAt.Unix() != 1799006400 {
		t.Fatalf("unexpected weekly limit: %+v", snap.Limits[1])
	}
}

func TestQuotaTrackerRefreshFetchesUsageAndHandles429Backoff(t *testing.T) {
	now := time.Date(2026, 12, 30, 16, 20, 0, 0, time.UTC)
	creds := NewCredentials(Options{Now: func() time.Time { return now }})
	creds.current.Store(&Held{
		AccessToken: "tok-live",
		ExpiresAt:   now.Add(2 * time.Hour),
	})

	var calls atomic.Int32
	var nextStatus atomic.Int32
	nextStatus.Store(http.StatusOK)

	reg := secretreg.NewRegistry()
	credsHandle := secretreg.Register(reg, creds, NewSecretProvider(creds, []string{"api.anthropic.com"}, 0))

	qt := NewQuotaTracker(QuotaOptions{
		Creds:    credsHandle,
		UsageURL: "https://api.anthropic.com/api/oauth/usage",
		Now:      func() time.Time { return now },
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			if r.Header.Get("Authorization") != "Bearer tok-live" {
				t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
			}
			if r.Header.Get("anthropic-beta") != anthropicUsageBetaHeader {
				t.Errorf("anthropic-beta = %q", r.Header.Get("anthropic-beta"))
			}
			switch nextStatus.Load() {
			case http.StatusTooManyRequests:
				return &http.Response{
					StatusCode: http.StatusTooManyRequests,
					Header:     http.Header{"Retry-After": {"600"}},
					Body:       io.NopCloser(strings.NewReader(`{"error":"rate_limited"}`)),
				}, nil
			default:
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     http.Header{"Content-Type": {"application/json"}},
					Body: io.NopCloser(strings.NewReader(`{
						"five_hour": {"utilization": 37.0, "resets_at": "2026-12-30T21:00:00Z"},
						"seven_day": {"utilization": 98.0, "resets_at": "2027-01-03T20:00:00Z"}
					}`)),
				}, nil
			}
		}),
	})

	snap := qt.Refresh(context.Background())
	if snap.RefreshError != nil || snap.RateLimitedUntil != nil {
		t.Fatalf("unexpected error/backoff: %+v", snap)
	}
	if len(snap.Limits) != 2 || snap.Limits[0].UsedPercent != 37 || snap.Limits[1].UsedPercent != 98 {
		t.Fatalf("unexpected limits: %+v", snap.Limits)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", calls.Load())
	}

	// Next refresh hits 429: preserves cached limits, records backoff, and suppresses subsequent calls.
	nextStatus.Store(http.StatusTooManyRequests)
	snap429 := qt.Refresh(context.Background())
	if snap429.RefreshError == nil || snap429.RateLimitedUntil == nil {
		t.Fatalf("expected error and RateLimitedUntil on 429: %+v", snap429)
	}
	if wantUntil := now.Add(10 * time.Minute); !snap429.RateLimitedUntil.Equal(wantUntil) {
		t.Fatalf("RateLimitedUntil = %v, want %v", snap429.RateLimitedUntil, wantUntil)
	}
	if len(snap429.Limits) != 2 || snap429.Limits[1].UsedPercent != 98 {
		t.Fatalf("expected cached limits preserved on 429: %+v", snap429.Limits)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2", calls.Load())
	}

	// While in backoff window, Refresh does not hit upstream at all.
	now = now.Add(5 * time.Minute)
	snapSuppressed := qt.Refresh(context.Background())
	if calls.Load() != 2 {
		t.Fatalf("expected backoff to suppress upstream call, got calls=%d", calls.Load())
	}
	if snapSuppressed.RateLimitedUntil == nil || len(snapSuppressed.Limits) != 2 {
		t.Fatalf("expected cached snapshot during backoff: %+v", snapSuppressed)
	}

	// After backoff expires, Refresh calls upstream again and clears RateLimitedUntil.
	now = now.Add(10 * time.Minute)
	nextStatus.Store(http.StatusOK)
	snapRecovered := qt.Refresh(context.Background())
	if calls.Load() != 3 {
		t.Fatalf("expected call after backoff expired, got calls=%d", calls.Load())
	}
	if snapRecovered.RateLimitedUntil != nil || snapRecovered.RefreshError != nil {
		t.Fatalf("expected clean recovery: %+v", snapRecovered)
	}
}

func TestQuotaTrackerRefreshWithoutUsableCredentialReturnsCachedSnapshot(t *testing.T) {
	now := time.Date(2026, 12, 30, 16, 20, 0, 0, time.UTC)
	creds := NewCredentials(Options{Now: func() time.Time { return now }})
	reg := secretreg.NewRegistry()
	credsHandle := secretreg.Register(reg, creds, NewSecretProvider(creds, []string{"api.anthropic.com"}, 0))
	qt := NewQuotaTracker(QuotaOptions{Creds: credsHandle, Now: func() time.Time { return now }})

	snap := qt.Refresh(context.Background())
	if len(snap.Limits) != 0 || snap.RefreshError == nil {
		t.Fatalf("expected empty limits with refreshError when no credential held: %+v", snap)
	}

	// Unregistered zero-value handle must also be refused.
	qtUnreg := NewQuotaTracker(QuotaOptions{Now: func() time.Time { return now }})
	snapUnreg := qtUnreg.Refresh(context.Background())
	if len(snapUnreg.Limits) != 0 || snapUnreg.RefreshError == nil {
		t.Fatalf("expected refreshError when creds handle is unregistered: %+v", snapUnreg)
	}
}
