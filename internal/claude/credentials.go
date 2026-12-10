package claude

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"qits.wohlben.eu/qits-egress-goservice/internal/store"
)

// Placeholder is the dummy token value agent containers hold in .credentials.json.
const Placeholder = "qits-egress-placeholder"

// Held is this replica's immutable in-memory copy of the Claude login.
type Held struct {
	AccessToken      string
	RefreshToken     string
	Scopes           string
	ExpiresAt        time.Time
	LastRefreshError *string
}

// Usable reports whether a login with the given expiry and refresh error is usable at now.
// Matches Java ClaudeCredentials.usable: unusable only when access token has expired AND
// last refresh failed.
func Usable(expiresAt *time.Time, lastRefreshError *string, now time.Time) bool {
	if lastRefreshError == nil {
		return true
	}
	if expiresAt == nil {
		return true
	}
	return expiresAt.After(now)
}

// UsableAt reports whether h is usable at now.
func (h *Held) UsableAt(now time.Time) bool {
	if h == nil {
		return false
	}
	exp := h.ExpiresAt
	return Usable(&exp, h.LastRefreshError, now)
}

// Credentials maintains the in-memory copy and runs background reread + refresh loops.
type Credentials struct {
	repo          *store.Repository
	endpoint      *TokenEndpoint
	refreshCheck  time.Duration
	refreshMargin time.Duration
	rereadEvery   time.Duration
	now           func() time.Time
	log           *slog.Logger

	current    atomic.Pointer[Held]
	refreshing atomic.Bool
	rereading  atomic.Bool
}

// Options configures Credentials.
type Options struct {
	Repo          *store.Repository
	Endpoint      *TokenEndpoint
	RefreshCheck  time.Duration
	RefreshMargin time.Duration
	RereadEvery   time.Duration
	Now           func() time.Time
	Log           *slog.Logger
}

// NewCredentials constructs a Credentials manager.
func NewCredentials(opts Options) *Credentials {
	if opts.RefreshCheck <= 0 {
		opts.RefreshCheck = 5 * time.Minute
	}
	if opts.RefreshMargin <= 0 {
		opts.RefreshMargin = 60 * time.Minute
	}
	if opts.RereadEvery <= 0 {
		opts.RereadEvery = 30 * time.Second
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Log == nil {
		opts.Log = slog.Default()
	}
	return &Credentials{
		repo:          opts.Repo,
		endpoint:      opts.Endpoint,
		refreshCheck:  opts.RefreshCheck,
		refreshMargin: opts.RefreshMargin,
		rereadEvery:   opts.RereadEvery,
		now:           opts.Now,
		log:           opts.Log,
	}
}

// RefreshMargin returns the configured pre-expiry refresh margin.
func (c *Credentials) RefreshMargin() time.Duration { return c.refreshMargin }

// Now returns the current clock time.
func (c *Credentials) Now() time.Time { return c.now().UTC() }

// Current returns the in-memory copy of the held login, or nil when none is held.
func (c *Credentials) Current() *Held { return c.current.Load() }

// Usable reports whether a usable Claude login is held in memory right now.
func (c *Credentials) Usable() bool {
	h := c.current.Load()
	return h != nil && h.UsableAt(c.now().UTC())
}

// Clear drops the in-memory copy (tests/provider states).
func (c *Credentials) Clear() { c.current.Store(nil) }

// Reload reads the current row from Postgres into memory.
func (c *Credentials) Reload(ctx context.Context) error {
	if c.repo == nil {
		return nil
	}
	row, err := c.repo.HeldClaudeCredential(ctx)
	if err != nil {
		return err
	}
	if row == nil {
		c.current.Store(nil)
		return nil
	}
	c.current.Store(&Held{
		AccessToken:      row.AccessToken,
		RefreshToken:     row.RefreshToken,
		Scopes:           row.Scopes,
		ExpiresAt:        row.ExpiresAt,
		LastRefreshError: row.LastRefreshError,
	})
	return nil
}

// RefreshUnstored refreshes a candidate login before storing it (outside any row lock).
func (c *Credentials) RefreshUnstored(ctx context.Context, refreshToken string) TokenOutcome {
	return c.endpoint.Refresh(ctx, refreshToken, c.now().UTC())
}

// RefreshIfDue checks under SELECT ... FOR UPDATE whether the held credential needs refresh.
func (c *Credentials) RefreshIfDue(ctx context.Context) (store.RefreshResult, error) {
	if c.repo == nil || c.endpoint == nil {
		return store.RefreshNotHeld, nil
	}
	now := c.now().UTC()
	res, held, err := c.repo.RefreshClaudeCredential(ctx, c.refreshMargin, now, func(h store.ClaudeCredential) store.Rotation {
		return c.endpoint.Refresh(ctx, h.RefreshToken, now).Rotation
	})
	if err != nil {
		return res, err
	}
	switch res {
	case store.RefreshRotated:
		c.log.Info("the claude credential is refreshed")
		_ = c.Reload(ctx)
	case store.RefreshFailed:
		reason := "unknown"
		exp := ""
		if held != nil {
			if held.LastRefreshError != nil {
				reason = *held.LastRefreshError
			}
			exp = held.ExpiresAt.UTC().Format(time.RFC3339)
		}
		c.log.Warn("the claude credential could not be refreshed, retrying at the next check",
			"reason", reason, "expiresAt", exp)
		_ = c.Reload(ctx)
	}
	return res, nil
}

// Run loads the credential once and runs the reread and refresh loops until ctx is canceled.
func (c *Credentials) Run(ctx context.Context) {
	if err := c.Reload(ctx); err != nil && ctx.Err() == nil {
		c.log.Warn("initial claude credential load failed", "error", err)
	}
	reread := time.NewTicker(c.rereadEvery)
	defer reread.Stop()
	refresh := time.NewTicker(c.refreshCheck)
	defer refresh.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-reread.C:
			if c.rereading.CompareAndSwap(false, true) {
				go func() {
					defer c.rereading.Store(false)
					if err := c.Reload(ctx); err != nil && ctx.Err() == nil {
						c.log.Warn("claude credential reread failed", "error", err)
					}
				}()
			}
		case <-refresh.C:
			if c.refreshing.CompareAndSwap(false, true) {
				go func() {
					defer c.refreshing.Store(false)
					if _, err := c.RefreshIfDue(ctx); err != nil && ctx.Err() == nil {
						c.log.Warn("claude credential refresh check failed", "error", err)
					}
				}()
			}
		}
	}
}
