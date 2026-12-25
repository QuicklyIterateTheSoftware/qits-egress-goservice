// Package agy manages the held Antigravity (AGY) OAuth login, its in-memory
// copy, and its row-locked background refresh against Google's OAuth2 token
// endpoint (qits-5265).
package agy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/store"
)

// TokenOutcome pairs a store.Rotation with the upstream HTTP status (if any).
type TokenOutcome struct {
	Rotation store.Rotation
	Status   *int
}

// TokenEndpoint calls Google's OAuth2 token refresh endpoint (application/x-www-form-urlencoded).
type TokenEndpoint struct {
	URL          string
	ClientID     string
	ClientSecret string
	Client       *http.Client
	Timeout      time.Duration
}

// Refresh exchanges refreshToken for a fresh access token.
// Never logs or returns response bodies.
func (e *TokenEndpoint) Refresh(ctx context.Context, refreshToken string, now time.Time) TokenOutcome {
	if strings.TrimSpace(e.ClientID) == "" || strings.TrimSpace(e.ClientSecret) == "" {
		return TokenOutcome{Rotation: store.Rotation{Error: "the agy OAuth client is not configured"}}
	}
	timeout := e.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	client := e.Client
	if client == nil {
		client = &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				DisableKeepAlives: true,
			},
		}
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {e.ClientID},
		"client_secret": {e.ClientSecret},
	}
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, e.URL, strings.NewReader(form.Encode()))
	if err != nil {
		return TokenOutcome{Rotation: store.Rotation{Error: "the token endpoint cannot be reached: invalid URL"}}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	res, err := client.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return TokenOutcome{Rotation: store.Rotation{Error: "interrupted"}}
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return TokenOutcome{Rotation: store.Rotation{Error: "the token endpoint did not answer in time"}}
		}
		return TokenOutcome{Rotation: store.Rotation{Error: fmt.Sprintf("the token endpoint cannot be reached: %T", err)}}
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))

	status := res.StatusCode
	if status != http.StatusOK {
		return TokenOutcome{
			Rotation: store.Rotation{Error: fmt.Sprintf("the token endpoint answered %d", status)},
			Status:   &status,
		}
	}

	var parsed struct {
		AccessToken  string  `json:"access_token"`
		RefreshToken string  `json:"refresh_token"`
		ExpiresIn    float64 `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return TokenOutcome{
			Rotation: store.Rotation{Error: "the token endpoint answered no JSON object"},
			Status:   &status,
		}
	}
	if strings.TrimSpace(parsed.AccessToken) == "" {
		return TokenOutcome{
			Rotation: store.Rotation{Error: "the token endpoint answered no access_token"},
			Status:   &status,
		}
	}
	if parsed.ExpiresIn <= 0 {
		return TokenOutcome{
			Rotation: store.Rotation{Error: "the token endpoint answered no expires_in"},
			Status:   &status,
		}
	}

	var rotRefresh *string
	if s := strings.TrimSpace(parsed.RefreshToken); s != "" {
		rotRefresh = &s
	}
	return TokenOutcome{
		Rotation: store.Rotation{
			AccessToken:  parsed.AccessToken,
			RefreshToken: rotRefresh,
			ExpiresAt:    now.Add(time.Duration(int64(parsed.ExpiresIn)) * time.Second),
		},
		Status: &status,
	}
}
