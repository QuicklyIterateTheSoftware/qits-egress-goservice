package claude

import (
	"context"
	"log/slog"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"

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

	current      atomic.Pointer[Held]
	refreshing   atomic.Bool
	rereading    atomic.Bool
	refused      singleflight.Group
	scopeUpgrade singleflight.Group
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
	c.adopt(row)
	return nil
}

// adopt makes row the in-memory copy and returns it (nil when no row is stored).
func (c *Credentials) adopt(row *store.ClaudeCredential) *Held {
	if row == nil {
		c.current.Store(nil)
		return nil
	}
	held := &Held{
		AccessToken:      row.AccessToken,
		RefreshToken:     row.RefreshToken,
		Scopes:           row.Scopes,
		ExpiresAt:        row.ExpiresAt,
		LastRefreshError: row.LastRefreshError,
	}
	c.current.Store(held)
	return held
}

// refusedRereadTimeout bounds the reread after a 401, including the wait for a refresh that is
// running in either replica.
const refusedRereadTimeout = 5 * time.Second

// Renewed returns the login that replaced sent, the access token an upstream just refused, or nil
// when the stored login still carries sent (or cannot be read). Callers refused at the same time
// share one reread, and a reread waits for a running refresh to be stored.
func (c *Credentials) Renewed(ctx context.Context, sent string) *Held {
	if cur := c.current.Load(); cur != nil && cur.AccessToken != sent {
		return cur
	}
	if c.repo == nil {
		return nil
	}
	reread := c.refused.DoChan(sent, func() (any, error) {
		// The reread this caller just missed may have ended after its look at the copy above.
		if cur := c.current.Load(); cur != nil && cur.AccessToken != sent {
			return cur, nil
		}
		// Shared by every waiting caller, so it must not end with the first one's request.
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), refusedRereadTimeout)
		defer cancel()
		row, err := c.repo.SettledClaudeCredential(rctx)
		if err != nil {
			c.log.Warn("claude credential reread after a 401 failed", "error", err)
			return (*Held)(nil), err
		}
		held := c.adopt(row)
		c.log.Info("claude credential reread after a 401", "changed", held != nil && held.AccessToken != sent)
		return held, nil
	})
	select {
	case <-ctx.Done():
		return nil
	case res := <-reread:
		held, _ := res.Val.(*Held)
		if res.Err != nil || held == nil || held.AccessToken == sent {
			return nil
		}
		return held
	}
}

// MissingScopes returns the deduplicated scopes present in requestedScopes that are absent
// from heldScopes, preserving their first-seen order.
func MissingScopes(heldScopes, requestedScopes string) []string {
	req := strings.Fields(requestedScopes)
	if len(req) == 0 {
		return nil
	}
	have := make(map[string]struct{})
	for _, s := range strings.Fields(heldScopes) {
		have[s] = struct{}{}
	}
	seen := make(map[string]struct{})
	var missing []string
	for _, s := range req {
		if _, ok := have[s]; ok {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		missing = append(missing, s)
	}
	return missing
}

// MergeScopes returns a space-delimited union of heldScopes and requestedScopes,
// preserving order and removing duplicates.
func MergeScopes(heldScopes, requestedScopes string) string {
	seen := make(map[string]struct{})
	var out []string
	for _, src := range []string{heldScopes, requestedScopes} {
		for _, s := range strings.Fields(src) {
			if _, ok := seen[s]; ok {
				continue
			}
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return strings.Join(out, " ")
}

// UpgradeScopes attempts a single-flight, row-locked (SELECT ... FOR UPDATE) refresh to
// acquire any scopes in requestedScopes that are missing from the held login.
// On 200 OK, rotated tokens and updated scopes are persisted and adopted into memory.
// On upstream refusal, the held credential is left untouched and usable, and the existing
// held copy is returned.
func (c *Credentials) UpgradeScopes(ctx context.Context, requestedScopes string) *Held {
	cur := c.current.Load()
	if cur == nil {
		return nil
	}
	missing := MissingScopes(cur.Scopes, requestedScopes)
	if len(missing) == 0 {
		return cur
	}
	if c.repo == nil || c.endpoint == nil {
		return cur
	}
	keyParts := append([]string(nil), missing...)
	sort.Strings(keyParts)
	key := strings.Join(keyParts, " ")

	ch := c.scopeUpgrade.DoChan(key, func() (any, error) {
		if latest := c.current.Load(); latest == nil || len(MissingScopes(latest.Scopes, requestedScopes)) == 0 {
			return latest, nil
		}
		timeout := c.endpoint.Timeout
		if timeout <= 0 {
			timeout = 30 * time.Second
		}
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout+5*time.Second)
		defer cancel()

		now := c.now().UTC()
		var failReason string
		res, held, err := c.repo.UpgradeClaudeCredentialScopes(
			rctx,
			now,
			func(h store.ClaudeCredential) bool {
				return len(MissingScopes(h.Scopes, requestedScopes)) > 0
			},
			func(h store.ClaudeCredential) store.Rotation {
				merged := MergeScopes(h.Scopes, requestedScopes)
				rot := c.endpoint.Refresh(rctx, h.RefreshToken, now, merged).Rotation
				if !rot.Succeeded() {
					failReason = rot.Error
				}
				return rot
			},
		)
		if err != nil {
			c.log.Warn("claude credential scope upgrade failed", "error", err)
			return c.current.Load(), err
		}
		switch res {
		case store.RefreshRotated:
			updated := c.adopt(held)
			c.log.Info("the claude credential scopes are upgraded", "scopes", held.Scopes)
			return updated, nil
		case store.RefreshNotDue:
			if held != nil {
				return c.adopt(held), nil
			}
			return c.current.Load(), nil
		case store.RefreshNotHeld:
			c.current.Store(nil)
			return (*Held)(nil), nil
		default:
			if failReason == "" {
				failReason = "unknown"
			}
			c.log.Warn("claude credential scope upgrade refused, keeping held login", "reason", failReason)
			if held != nil {
				return c.adopt(held), nil
			}
			return c.current.Load(), nil
		}
	})

	select {
	case <-ctx.Done():
		return c.current.Load()
	case res := <-ch:
		if h, ok := res.Val.(*Held); ok {
			return h
		}
		return c.current.Load()
	}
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
	refreshExpiryAnswered := false
	res, held, err := c.repo.RefreshClaudeCredential(ctx, c.refreshMargin, now, func(h store.ClaudeCredential) store.Rotation {
		rot := c.endpoint.Refresh(ctx, h.RefreshToken, now).Rotation
		refreshExpiryAnswered = rot.RefreshExpiresAt != nil
		return rot
	})
	if err != nil {
		return res, err
	}
	switch res {
	case store.RefreshRotated:
		refreshExp := ""
		if held != nil && held.RefreshExpiresAt != nil {
			refreshExp = held.RefreshExpiresAt.UTC().Format(time.RFC3339)
		}
		c.log.Info("the claude credential is refreshed",
			"refreshExpiryAnswered", refreshExpiryAnswered, "refreshExpiresAt", refreshExp)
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
