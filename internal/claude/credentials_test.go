package claude

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestUsableRules(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	future := now.Add(time.Hour)
	past := now.Add(-time.Minute)
	errStr := "token endpoint answered 400"

	if !Usable(&future, nil, now) {
		t.Fatal("future with no error should be usable")
	}
	if !Usable(&past, nil, now) {
		t.Fatal("past with no refresh failure should remain usable until refresh fails")
	}
	if !Usable(&future, &errStr, now) {
		t.Fatal("future with refresh error should still be usable until expiry")
	}
	if Usable(&past, &errStr, now) {
		t.Fatal("expired AND failed refresh must be unusable")
	}
}

func TestTokenEndpointRefreshSuccessAndFailure(t *testing.T) {
	var mode atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 0:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "new-access",
				"refresh_token": "new-refresh",
				"expires_in":    3600,
				"scope":         "user:inference",
			})
		case 1:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","secret_body":"must-not-leak"}`))
		case 2:
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"expires_in":3600}`))
		}
	}))
	defer srv.Close()

	ep := &TokenEndpoint{URL: srv.URL, ClientID: "cid", Timeout: 5 * time.Second}
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	out := ep.Refresh(context.Background(), "old-refresh", now)
	if !out.Rotation.Succeeded() || out.Rotation.AccessToken != "new-access" || out.Rotation.RefreshToken == nil || *out.Rotation.RefreshToken != "new-refresh" {
		t.Fatalf("unexpected success outcome: %+v", out)
	}
	if !out.Rotation.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("unexpected expiresAt: %v", out.Rotation.ExpiresAt)
	}

	mode.Store(1)
	fail := ep.Refresh(context.Background(), "bad-refresh", now)
	if fail.Rotation.Succeeded() || fail.Status == nil || *fail.Status != 400 || fail.Rotation.Error != "the token endpoint answered 400" {
		t.Fatalf("unexpected failure outcome: %+v", fail)
	}

	mode.Store(2)
	missing := ep.Refresh(context.Background(), "bad-refresh", now)
	if missing.Rotation.Succeeded() || missing.Rotation.Error != "the token endpoint answered no access_token" {
		t.Fatalf("unexpected missing token outcome: %+v", missing)
	}
}
