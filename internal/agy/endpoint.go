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
	"sync"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/secretreg"
	"qits.wohlben.eu/qits-egress-goservice/internal/store"
)

// ClientCredentials holds the Google OAuth2 client ID and client secret used to
// refresh the held Antigravity login. Never prints values in String().
type ClientCredentials struct {
	mu           sync.RWMutex
	clientID     string
	clientSecret string
}

// NewClientCredentials constructs a ClientCredentials holder from trimmed env values.
func NewClientCredentials(clientID, clientSecret string) *ClientCredentials {
	return &ClientCredentials{
		clientID:     strings.TrimSpace(clientID),
		clientSecret: strings.TrimSpace(clientSecret),
	}
}

// Pair returns the configured client ID and client secret.
func (c *ClientCredentials) Pair() (clientID, clientSecret string) {
	if c == nil {
		return "", ""
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.clientID, c.clientSecret
}

// Set updates the configured client ID and client secret (used in tests/contract states).
func (c *ClientCredentials) Set(clientID, clientSecret string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.clientID = strings.TrimSpace(clientID)
	c.clientSecret = strings.TrimSpace(clientSecret)
	c.mu.Unlock()
}

// String never exposes credential values.
func (c *ClientCredentials) String() string {
	return "AgyClientCredentials[redacted]"
}

// TokenOutcome pairs a store.Rotation with the upstream HTTP status (if any).
type TokenOutcome struct {
	Rotation store.Rotation
	Status   *int
}

// TokenEndpoint calls Google's OAuth2 token refresh endpoint (application/x-www-form-urlencoded).
type TokenEndpoint struct {
	URL         string
	Credentials secretreg.Handle[*ClientCredentials]
	Client      *http.Client
	Timeout     time.Duration
}

// Refresh exchanges refreshToken for a fresh access token.
// Never logs or returns response bodies.
func (e *TokenEndpoint) Refresh(ctx context.Context, refreshToken string, now time.Time) TokenOutcome {
	creds, ok := e.Credentials.Get()
	if !ok || creds == nil {
		return TokenOutcome{Rotation: store.Rotation{Error: "the agy OAuth client is not configured"}}
	}
	clientID, clientSecret := creds.Pair()
	if clientID == "" || clientSecret == "" {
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
		"client_id":     {clientID},
		"client_secret": {clientSecret},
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
