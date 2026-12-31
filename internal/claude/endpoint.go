// Package claude manages the held Claude OAuth login, its in-memory copy,
// and its row-locked background refresh against Anthropic's OAuth token endpoint.
package claude

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/store"
)

// TokenOutcome pairs a store.Rotation with the upstream HTTP status (if any).
type TokenOutcome struct {
	Rotation store.Rotation
	Status   *int
}

// TokenEndpoint calls the Claude OAuth refresh endpoint.
type TokenEndpoint struct {
	URL      string
	ClientID string
	Client   *http.Client
	Timeout  time.Duration
}

// Refresh exchanges refreshToken for a rotated access/refresh token pair.
// When an optional non-empty scope string is passed, it is included in the refresh
// request to attempt a scope upgrade (e.g. adding user:voice).
// Never logs or returns response bodies.
func (e *TokenEndpoint) Refresh(ctx context.Context, refreshToken string, now time.Time, scopes ...string) TokenOutcome {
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

	bodyMap := map[string]string{
		"grant_type":    "refresh_token",
		"refresh_token": refreshToken,
		"client_id":     e.ClientID,
	}
	if len(scopes) > 0 {
		if sc := strings.TrimSpace(scopes[0]); sc != "" {
			bodyMap["scope"] = sc
		}
	}
	payload, _ := json.Marshal(bodyMap)
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, e.URL, bytes.NewReader(payload))
	if err != nil {
		return TokenOutcome{Rotation: store.Rotation{Error: "the token endpoint cannot be reached: invalid URL"}}
	}
	req.Header.Set("Content-Type", "application/json")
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
		Scope        string  `json:"scope"`
		// Raw, because a wrong type here must not fail the answer: the refresh token is spent.
		RefreshTokenExpiresIn json.RawMessage `json:"refresh_token_expires_in"`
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
	var rotScope *string
	if s := strings.TrimSpace(parsed.Scope); s != "" {
		rotScope = &s
	}
	return TokenOutcome{
		Rotation: store.Rotation{
			AccessToken:      parsed.AccessToken,
			RefreshToken:     rotRefresh,
			ExpiresAt:        now.Add(time.Duration(int64(parsed.ExpiresIn)) * time.Second),
			RefreshExpiresAt: refreshExpiry(parsed.RefreshTokenExpiresIn, now),
			Scopes:           rotScope,
		},
		Status: &status,
	}
}

// refreshExpiry returns now plus the seconds in raw, or nil when raw is absent, no number, not
// positive, or more than a time.Duration holds.
func refreshExpiry(raw json.RawMessage, now time.Time) *time.Time {
	var seconds float64
	if len(raw) == 0 || json.Unmarshal(raw, &seconds) != nil {
		return nil
	}
	nanos := seconds * float64(time.Second)
	if nanos <= 0 || nanos >= math.MaxInt64 {
		return nil
	}
	t := now.Add(time.Duration(nanos))
	return &t
}
