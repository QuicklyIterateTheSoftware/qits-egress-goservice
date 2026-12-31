package agy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/secretreg"
)

func TestTokenEndpointRefresh(t *testing.T) {
	var gotForm url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Errorf("unexpected content-type: %q", r.Header.Get("Content-Type"))
		}
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		gotForm = r.PostForm
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "fresh-agy-access",
			"token_type":   "Bearer",
			"expires_in":   3599,
		})
	}))
	defer srv.Close()

	reg := secretreg.NewRegistry()
	creds := NewClientCredentials("cid-1", "csec-1")
	if got := creds.String(); strings.Contains(got, "cid-1") || strings.Contains(got, "csec-1") {
		t.Fatalf("ClientCredentials.String() leaked values: %q", got)
	}
	handle := secretreg.Register(reg, creds, NewClientSecretProvider(creds, "qits-egress-goservice", "dev"))

	ep := &TokenEndpoint{
		URL:         srv.URL + "/token",
		Credentials: handle,
	}
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	out := ep.Refresh(context.Background(), "ref-1", now)
	if !out.Rotation.Succeeded() {
		t.Fatalf("expected success, got %s", out.Rotation.Error)
	}
	if out.Rotation.AccessToken != "fresh-agy-access" {
		t.Errorf("access = %q", out.Rotation.AccessToken)
	}
	if gotForm.Get("grant_type") != "refresh_token" || gotForm.Get("refresh_token") != "ref-1" ||
		gotForm.Get("client_id") != "cid-1" || gotForm.Get("client_secret") != "csec-1" {
		t.Errorf("unexpected form: %v", gotForm)
	}
	if want := now.Add(3599 * time.Second); !out.Rotation.ExpiresAt.Equal(want) {
		t.Errorf("expires = %v, want %v", out.Rotation.ExpiresAt, want)
	}
}

func TestTokenEndpointMissingClientConfig(t *testing.T) {
	// Zero-value unregistered Handle must be refused.
	ep := &TokenEndpoint{URL: "https://oauth2.googleapis.com/token"}
	out := ep.Refresh(context.Background(), "ref-1", time.Now())
	if out.Rotation.Succeeded() || !strings.Contains(out.Rotation.Error, "not configured") {
		t.Fatalf("expected not configured error for unregistered handle, got %+v", out)
	}

	// Registered handle with empty values must also be refused.
	reg := secretreg.NewRegistry()
	empty := NewClientCredentials("", "")
	handle := secretreg.Register(reg, empty, NewClientSecretProvider(empty, "qits-egress-goservice", "dev"))
	ep2 := &TokenEndpoint{URL: "https://oauth2.googleapis.com/token", Credentials: handle}
	out2 := ep2.Refresh(context.Background(), "ref-1", time.Now())
	if out2.Rotation.Succeeded() || !strings.Contains(out2.Rotation.Error, "not configured") {
		t.Fatalf("expected not configured error for empty client creds, got %+v", out2)
	}
}
