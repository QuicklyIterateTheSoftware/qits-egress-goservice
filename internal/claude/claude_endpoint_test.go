package claude

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// endpointFake answers the Claude OAuth token endpoint with a fixed status and body.
func endpointFake(t *testing.T, status int, body string) (*httptest.Server, *map[string]string) {
	t.Helper()
	var mu sync.Mutex
	sent := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		_ = json.Unmarshal(raw, &sent)
		sent["_content_type"] = r.Header.Get("Content-Type")
		sent["_accept"] = r.Header.Get("Accept")
		sent["_method"] = r.Method
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv, &sent
}

func TestEndpointSendsTheRefreshGrant(t *testing.T) {
	srv, sent := endpointFake(t, http.StatusOK, `{"token_type":"Bearer","access_token":"a","refresh_token":"  ","expires_in":28800,"scope":" "}`)
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	ep := &TokenEndpoint{URL: srv.URL, ClientID: "9d1c250a", Client: srv.Client()}
	out := ep.Refresh(context.Background(), "sk-ant-ort01-old", now)
	if !out.Rotation.Succeeded() || out.Rotation.AccessToken != "a" || out.Status == nil || *out.Status != 200 {
		t.Fatalf("unexpected outcome: %+v", out)
	}
	if out.Rotation.RefreshToken != nil || out.Rotation.Scopes != nil {
		t.Fatalf("blank refresh_token and scope must be absent: %+v", out.Rotation)
	}
	if !out.Rotation.ExpiresAt.Equal(now.Add(8 * time.Hour)) {
		t.Fatalf("expiresAt %v", out.Rotation.ExpiresAt)
	}
	want := map[string]string{
		"grant_type": "refresh_token", "refresh_token": "sk-ant-ort01-old", "client_id": "9d1c250a",
		"_content_type": "application/json", "_accept": "application/json", "_method": http.MethodPost,
	}
	for k, v := range want {
		if (*sent)[k] != v {
			t.Fatalf("%s = %q, want %q", k, (*sent)[k], v)
		}
	}
}

// Ports ClaudeRefresherTest.anAnswerWithoutATokenIsAFailure and the endpoint's failure reasons.
func TestEndpointFailureReasons(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		reason string
	}{
		{"empty object", 200, `{}`, "the token endpoint answered no access_token"},
		{"array", 200, `[]`, "the token endpoint answered no JSON object"},
		{"not json", 200, `<html>`, "the token endpoint answered no JSON object"},
		{"blank access_token", 200, `{"access_token":" ","expires_in":60}`, "the token endpoint answered no access_token"},
		{"no expires_in", 200, `{"access_token":"a"}`, "the token endpoint answered no expires_in"},
		{"negative expires_in", 200, `{"access_token":"a","expires_in":-5}`, "the token endpoint answered no expires_in"},
		{"refused", 400, `{"error":"invalid_grant","echo":"sk-ant-ort01-old"}`, "the token endpoint answered 400"},
		{"unauthorized", 401, ``, "the token endpoint answered 401"},
		{"server error", 503, `x`, "the token endpoint answered 503"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := endpointFake(t, tc.status, tc.body)
			ep := &TokenEndpoint{URL: srv.URL, ClientID: "c"}
			out := ep.Refresh(context.Background(), "sk-ant-ort01-old", time.Now())
			if out.Rotation.Succeeded() || out.Rotation.Error != tc.reason {
				t.Fatalf("got %+v, want %q", out.Rotation, tc.reason)
			}
			if out.Status == nil || *out.Status != tc.status {
				t.Fatalf("status %v, want %d", out.Status, tc.status)
			}
			if strings.Contains(out.Rotation.Error, "sk-ant") || strings.Contains(out.Rotation.String(), "invalid_grant") {
				t.Fatalf("the body leaked: %v", out.Rotation)
			}
		})
	}
	// The minimal good answer succeeds.
	srv, _ := endpointFake(t, 200, `{"access_token":"a","expires_in":60}`)
	if out := (&TokenEndpoint{URL: srv.URL}).Refresh(context.Background(), "r", time.Now()); !out.Rotation.Succeeded() {
		t.Fatalf("unexpected: %+v", out)
	}
}

func TestEndpointRefreshExpiry(t *testing.T) {
	now := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name  string
		field string
		want  time.Duration // 0: no refresh expiry
	}{
		{"present", `,"refresh_token_expires_in":2592000`, 30 * 24 * time.Hour},
		{"absent", ``, 0},
		{"null", `,"refresh_token_expires_in":null`, 0},
		{"zero", `,"refresh_token_expires_in":0`, 0},
		{"negative", `,"refresh_token_expires_in":-5`, 0},
		{"string", `,"refresh_token_expires_in":"2592000"`, 0},
		{"object", `,"refresh_token_expires_in":{"seconds":5}`, 0},
		{"more than a duration holds", `,"refresh_token_expires_in":1e18`, 0},
		{"just over a duration", `,"refresh_token_expires_in":9223372037`, 0},
		{"more than a float holds", `,"refresh_token_expires_in":1e999`, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := endpointFake(t, http.StatusOK, `{"access_token":"a","refresh_token":"r2","expires_in":60`+tc.field+`}`)
			rot := (&TokenEndpoint{URL: srv.URL}).Refresh(context.Background(), "r", now).Rotation
			if !rot.Succeeded() || rot.AccessToken != "a" || rot.RefreshToken == nil || *rot.RefreshToken != "r2" {
				t.Fatalf("the refresh must succeed: %v", rot)
			}
			if tc.want == 0 {
				if rot.RefreshExpiresAt != nil {
					t.Fatalf("refreshExpiresAt %v, want none", rot.RefreshExpiresAt)
				}
				return
			}
			if rot.RefreshExpiresAt == nil || !rot.RefreshExpiresAt.Equal(now.Add(tc.want)) {
				t.Fatalf("refreshExpiresAt %v, want %v", rot.RefreshExpiresAt, now.Add(tc.want))
			}
		})
	}
}

func TestEndpointTransportFailures(t *testing.T) {
	t.Run("unreachable", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		url := srv.URL + "/v1/oauth/token"
		srv.Close()
		out := (&TokenEndpoint{URL: url, Timeout: 2 * time.Second}).Refresh(context.Background(), "r", time.Now())
		if out.Rotation.Succeeded() || !strings.HasPrefix(out.Rotation.Error, "the token endpoint cannot be reached") || out.Status != nil {
			t.Fatalf("unexpected: %+v", out)
		}
	})
	t.Run("invalid URL", func(t *testing.T) {
		out := (&TokenEndpoint{URL: "http://bad\x7fhost/"}).Refresh(context.Background(), "r", time.Now())
		if out.Rotation.Error != "the token endpoint cannot be reached: invalid URL" || out.Status != nil {
			t.Fatalf("unexpected: %+v", out)
		}
	})
	t.Run("interrupted", func(t *testing.T) {
		srv, _ := endpointFake(t, 200, `{}`)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		out := (&TokenEndpoint{URL: srv.URL}).Refresh(ctx, "r", time.Now())
		if out.Rotation.Error != "interrupted" || out.Status != nil {
			t.Fatalf("unexpected: %+v", out)
		}
	})
	t.Run("too slow", func(t *testing.T) {
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		defer srv.Close()
		defer close(release)
		ep := &TokenEndpoint{URL: srv.URL, Client: &http.Client{}, Timeout: 50 * time.Millisecond}
		out := ep.Refresh(context.Background(), "r", time.Now())
		if out.Rotation.Error != "the token endpoint did not answer in time" || out.Status != nil {
			t.Fatalf("unexpected: %+v", out)
		}
	})
}
