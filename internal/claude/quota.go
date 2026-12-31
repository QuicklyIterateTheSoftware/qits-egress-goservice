package claude

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"qits.wohlben.eu/qits-egress-goservice/internal/secretreg"
)

const (
	// DefaultUsageURL is Anthropic's OAuth usage endpoint returning 5-hour and 7-day utilization.
	DefaultUsageURL = "https://api.anthropic.com/api/oauth/usage"

	// QuotaWindowFiveHour and QuotaWindowWeekly match qits-workspaces' quota window names.
	QuotaWindowFiveHour = "FIVE_HOUR"
	QuotaWindowWeekly   = "WEEKLY"

	anthropicUsageBetaHeader = "oauth-2025-04-20"
	anthropicUsageUserAgent  = "claude-code/2.1.0"

	defaultRateLimitBackoff = 15 * time.Minute
	minRateLimitBackoff     = time.Minute
	maxRateLimitBackoff     = 2 * time.Hour
	defaultUsageTimeout     = 15 * time.Second
)

// QuotaLimit is one observed usage window for the held Claude account.
type QuotaLimit struct {
	Window      string
	UsedPercent float64
	ResetsAt    *time.Time
	ObservedAt  time.Time
}

// QuotaSnapshot is the latest observed Claude usage limits plus any active 429 backoff.
type QuotaSnapshot struct {
	Limits           []QuotaLimit
	RateLimitedUntil *time.Time
	RefreshError     *string
}

// QuotaOptions configures QuotaTracker.
type QuotaOptions struct {
	Creds     secretreg.Handle[*Credentials]
	UsageURL  string
	Transport http.RoundTripper
	Timeout   time.Duration
	Now       func() time.Time
	Log       *slog.Logger
}

// QuotaTracker passively captures Anthropic's unified rate-limit headers from proxied Claude
// responses and supports on-demand refresh via GET /api/oauth/usage using the held OAuth token
// (qits-6026).
type QuotaTracker struct {
	creds    secretreg.Handle[*Credentials]
	usageURL string
	timeout  time.Duration
	now      func() time.Time
	log      *slog.Logger

	mu               sync.Mutex
	transport        http.RoundTripper
	windows          map[string]QuotaLimit
	rateLimitedUntil *time.Time
	flight           singleflight.Group
}

// NewQuotaTracker constructs a QuotaTracker.
func NewQuotaTracker(opts QuotaOptions) *QuotaTracker {
	u := strings.TrimSpace(opts.UsageURL)
	if u == "" {
		u = DefaultUsageURL
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultUsageTimeout
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	log := opts.Log
	if log == nil {
		log = slog.Default()
	}
	return &QuotaTracker{
		creds:     opts.Creds,
		usageURL:  u,
		timeout:   timeout,
		now:       now,
		log:       log,
		transport: opts.Transport,
		windows:   make(map[string]QuotaLimit, 2),
	}
}

// SetTransport overrides the HTTP RoundTripper used by Refresh (tests/contract states).
func (t *QuotaTracker) SetTransport(rt http.RoundTripper) {
	t.mu.Lock()
	t.transport = rt
	t.mu.Unlock()
}

// Clear resets cached limits and backoff state (tests/contract states).
func (t *QuotaTracker) Clear() {
	t.mu.Lock()
	clear(t.windows)
	t.rateLimitedUntil = nil
	t.mu.Unlock()
}

// Seed installs limits directly (tests/contract states).
func (t *QuotaTracker) Seed(limits ...QuotaLimit) {
	t.mu.Lock()
	for _, l := range limits {
		t.windows[l.Window] = l
	}
	t.mu.Unlock()
}

// ObserveResponse extracts Anthropic's unified 5-hour and 7-day rate-limit headers from a
// proxied Claude response and updates the in-memory snapshot. Never mutates resp.
func (t *QuotaTracker) ObserveResponse(resp *http.Response) {
	if t == nil || resp == nil {
		return
	}
	observed := t.now().UTC().Truncate(time.Microsecond)
	limits := parseRateLimitHeaders(resp.Header, observed)
	if len(limits) == 0 {
		return
	}
	t.mu.Lock()
	for _, l := range limits {
		t.windows[l.Window] = l
	}
	t.mu.Unlock()
}

// Snapshot returns the currently cached limits without contacting Anthropic.
func (t *QuotaTracker) Snapshot() QuotaSnapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.snapshotLocked(nil)
}

func (t *QuotaTracker) snapshotLocked(refreshErr *string) QuotaSnapshot {
	now := t.now().UTC()
	var rl *time.Time
	if t.rateLimitedUntil != nil && t.rateLimitedUntil.After(now) {
		v := *t.rateLimitedUntil
		rl = &v
	}
	out := make([]QuotaLimit, 0, len(t.windows))
	for _, w := range []string{QuotaWindowFiveHour, QuotaWindowWeekly} {
		if l, ok := t.windows[w]; ok {
			out = append(out, l)
		}
	}
	return QuotaSnapshot{
		Limits:           out,
		RateLimitedUntil: rl,
		RefreshError:     refreshErr,
	}
}

// Refresh fetches fresh Claude usage limits from Anthropic's /api/oauth/usage endpoint using the
// held OAuth credential, deduplicating concurrent calls and honoring 429 backoff.
//
// On transient errors or 429 rate limits, Refresh returns the latest cached snapshot along with
// RateLimitedUntil / RefreshError so callers can back off cleanly without losing cached values.
func (t *QuotaTracker) Refresh(ctx context.Context) QuotaSnapshot {
	v, _, _ := t.flight.Do("refresh", func() (any, error) {
		return t.refreshOnce(ctx), nil
	})
	return v.(QuotaSnapshot)
}

func (t *QuotaTracker) refreshOnce(ctx context.Context) QuotaSnapshot {
	now := t.now().UTC()
	t.mu.Lock()
	if t.rateLimitedUntil != nil && t.rateLimitedUntil.After(now) {
		snap := t.snapshotLocked(nil)
		t.mu.Unlock()
		return snap
	}
	rt := t.transport
	t.mu.Unlock()

	creds, ok := t.creds.Get()
	if !ok || creds == nil {
		msg := "no claude credential manager configured"
		t.mu.Lock()
		defer t.mu.Unlock()
		return t.snapshotLocked(&msg)
	}
	held := creds.Current()
	if held == nil || !held.UsableAt(now) {
		msg := "no usable claude credential held"
		t.mu.Lock()
		defer t.mu.Unlock()
		return t.snapshotLocked(&msg)
	}

	client := &http.Client{Timeout: t.timeout}
	if rt != nil {
		client.Transport = rt
	}

	limits, status, retryAfter, err := t.fetchUsage(ctx, client, held.AccessToken)
	if err == nil && status == http.StatusUnauthorized {
		if renewed := creds.Renewed(ctx, held.AccessToken); renewed != nil && renewed.AccessToken != "" {
			limits, status, retryAfter, err = t.fetchUsage(ctx, client, renewed.AccessToken)
		}
	}

	if err != nil {
		t.log.Warn("claude quota refresh failed", "error", err)
		msg := "upstream usage request failed"
		t.mu.Lock()
		defer t.mu.Unlock()
		return t.snapshotLocked(&msg)
	}
	if status == http.StatusTooManyRequests {
		backoff := parseRetryAfter(retryAfter, now)
		until := now.Add(backoff).Truncate(time.Second)
		t.log.Warn("claude quota refresh rate limited", "backoff", backoff, "until", until)
		msg := "upstream usage endpoint rate limited"
		t.mu.Lock()
		t.rateLimitedUntil = &until
		snap := t.snapshotLocked(&msg)
		t.mu.Unlock()
		return snap
	}
	if status < 200 || status >= 300 {
		t.log.Warn("claude quota refresh returned unexpected status", "status", status)
		msg := fmt.Sprintf("upstream usage endpoint answered HTTP %d", status)
		t.mu.Lock()
		defer t.mu.Unlock()
		return t.snapshotLocked(&msg)
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	t.rateLimitedUntil = nil
	for _, l := range limits {
		t.windows[l.Window] = l
	}
	return t.snapshotLocked(nil)
}

func (t *QuotaTracker) fetchUsage(ctx context.Context, client *http.Client, accessToken string) (limits []QuotaLimit, status int, retryAfter string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.usageURL, nil)
	if err != nil {
		return nil, 0, "", err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("anthropic-beta", anthropicUsageBetaHeader)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", anthropicUsageUserAgent)

	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, resp.StatusCode, resp.Header.Get("Retry-After"), err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, resp.StatusCode, resp.Header.Get("Retry-After"), nil
	}
	observed := t.now().UTC().Truncate(time.Microsecond)
	parsed, err := parseUsageJSON(body, observed)
	if err != nil {
		return nil, resp.StatusCode, "", err
	}
	return parsed, resp.StatusCode, "", nil
}

// parseRateLimitHeaders extracts Anthropic's unified 5h and 7d utilization and reset headers.
// Header utilization is a 0..1 fraction (e.g. "0.98" -> 98.0%); reset is Unix epoch seconds.
func parseRateLimitHeaders(h http.Header, observed time.Time) []QuotaLimit {
	specs := []struct {
		window string
		util   string
		reset  string
	}{
		{QuotaWindowFiveHour, "anthropic-ratelimit-unified-5h-utilization", "anthropic-ratelimit-unified-5h-reset"},
		{QuotaWindowWeekly, "anthropic-ratelimit-unified-7d-utilization", "anthropic-ratelimit-unified-7d-reset"},
	}
	var out []QuotaLimit
	for _, s := range specs {
		raw := strings.TrimSpace(h.Get(s.util))
		if raw == "" {
			continue
		}
		frac, err := strconv.ParseFloat(raw, 64)
		if err != nil || math.IsNaN(frac) || math.IsInf(frac, 0) || frac < 0 {
			continue
		}
		pct := roundPercent(frac * 100)
		var resetsAt *time.Time
		if rawReset := strings.TrimSpace(h.Get(s.reset)); rawReset != "" {
			if secs, err := strconv.ParseInt(rawReset, 10, 64); err == nil && secs > 0 && secs < 1e11 {
				at := time.Unix(secs, 0).UTC()
				resetsAt = &at
			}
		}
		out = append(out, QuotaLimit{
			Window:      s.window,
			UsedPercent: pct,
			ResetsAt:    resetsAt,
			ObservedAt:  observed,
		})
	}
	return out
}

// parseUsageJSON parses Anthropic's /api/oauth/usage response body.
// Utilization in JSON is already a 0..100 percentage; resets_at is RFC3339.
func parseUsageJSON(body []byte, observed time.Time) ([]QuotaLimit, error) {
	type usageWindow struct {
		Utilization *float64 `json:"utilization"`
		ResetsAt    *string  `json:"resets_at"`
	}
	var doc struct {
		FiveHour *usageWindow `json:"five_hour"`
		SevenDay *usageWindow `json:"seven_day"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	var out []QuotaLimit
	for _, entry := range []struct {
		window string
		data   *usageWindow
	}{
		{QuotaWindowFiveHour, doc.FiveHour},
		{QuotaWindowWeekly, doc.SevenDay},
	} {
		if entry.data == nil || entry.data.Utilization == nil {
			continue
		}
		val := *entry.data.Utilization
		if math.IsNaN(val) || math.IsInf(val, 0) || val < 0 {
			continue
		}
		var resetsAt *time.Time
		if entry.data.ResetsAt != nil {
			raw := strings.TrimSpace(*entry.data.ResetsAt)
			if raw != "" {
				if at, err := time.Parse(time.RFC3339Nano, raw); err == nil {
					utc := at.UTC().Truncate(time.Microsecond)
					resetsAt = &utc
				}
			}
		}
		out = append(out, QuotaLimit{
			Window:      entry.window,
			UsedPercent: roundPercent(val),
			ResetsAt:    resetsAt,
			ObservedAt:  observed,
		})
	}
	return out, nil
}

func roundPercent(v float64) float64 {
	if v < 0 {
		v = 0
	}
	if v > 100 {
		v = 100
	}
	return math.Round(v*100) / 100
}

func parseRetryAfter(raw string, now time.Time) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return defaultRateLimitBackoff
	}
	var d time.Duration
	if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
		d = time.Duration(secs) * time.Second
	} else if at, err := http.ParseTime(raw); err == nil && at.After(now) {
		d = at.Sub(now)
	} else {
		return defaultRateLimitBackoff
	}
	if d < minRateLimitBackoff {
		return minRateLimitBackoff
	}
	if d > maxRateLimitBackoff {
		return maxRateLimitBackoff
	}
	return d
}
