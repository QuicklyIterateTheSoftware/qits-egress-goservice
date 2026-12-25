package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"qits.wohlben.eu/qits-integrations-golib/db"
)

const (
	// GrantTableRowID is the singleton primary key in egress_grant_table.
	GrantTableRowID = "egress"
	// ClaudeCredentialRowID is the singleton primary key in egress_claude_credential.
	ClaudeCredentialRowID int16 = 1
	// AgyCredentialRowID is the singleton primary key in egress_agy_credential.
	AgyCredentialRowID int16 = 1
)

// StoreOutcome is the result of a conditional grant-table upsert.
type StoreOutcome int

const (
	OutcomeStored StoreOutcome = iota
	OutcomeUnchanged
	OutcomeOlder
)

// StoredGrantTable reports what StoreGrantTable did and what version is held.
type StoredGrantTable struct {
	Outcome StoreOutcome
	Held    int64
}

// HeldGrantTable is the stored grant-table row.
type HeldGrantTable struct {
	Version      int64
	Body         string
	ReceivedAt   time.Time
	ReceivedFrom string
}

// ClaudeCredential is the held Claude OAuth login. Its String method omits tokens.
type ClaudeCredential struct {
	AccessToken      string
	RefreshToken     string
	ExpiresAt        time.Time
	RefreshExpiresAt *time.Time
	Scopes           string
	SubscriptionType *string
	RateLimitTier    *string
	Source           string
	UpdatedAt        time.Time
	LastRefreshAt    *time.Time
	LastRefreshError *string
}

// String never prints tokens.
func (c ClaudeCredential) String() string {
	return fmt.Sprintf("ClaudeCredential[expiresAt=%s, source=%s]", c.ExpiresAt.UTC().Format(time.RFC3339), c.Source)
}

// ClaudeLogin is the input to Adopt/Replace. Its String method omits tokens.
type ClaudeLogin struct {
	AccessToken      string
	RefreshToken     string
	ExpiresAt        time.Time
	RefreshExpiresAt *time.Time
	Scopes           string
	SubscriptionType *string
	RateLimitTier    *string
	Source           string
}

// String never prints tokens.
func (l ClaudeLogin) String() string {
	return fmt.Sprintf("ClaudeLogin[expiresAt=%s, source=%s]", l.ExpiresAt.UTC().Format(time.RFC3339), l.Source)
}

// AgyCredential is the held Antigravity (AGY) OAuth login. Its String method omits tokens.
type AgyCredential struct {
	AccessToken      string
	RefreshToken     string
	ExpiresAt        time.Time
	AuthMethod       *string
	IDTokenEmail     *string
	Source           string
	UpdatedAt        time.Time
	LastRefreshAt    *time.Time
	LastRefreshError *string
}

// String never prints tokens.
func (c AgyCredential) String() string {
	return fmt.Sprintf("AgyCredential[expiresAt=%s, source=%s]", c.ExpiresAt.UTC().Format(time.RFC3339), c.Source)
}

// AgyLogin is the input to Adopt/Replace. Its String method omits tokens.
type AgyLogin struct {
	AccessToken  string
	RefreshToken string
	ExpiresAt    time.Time
	AuthMethod   *string
	IDTokenEmail *string
	Source       string
}

// String never prints tokens.
func (l AgyLogin) String() string {
	return fmt.Sprintf("AgyLogin[expiresAt=%s, source=%s]", l.ExpiresAt.UTC().Format(time.RFC3339), l.Source)
}

// Rotation is the result of calling the Claude OAuth token refresh endpoint.
type Rotation struct {
	AccessToken  string
	RefreshToken *string
	ExpiresAt    time.Time
	// RefreshExpiresAt is nil when the endpoint named no refresh expiry: the stored one stays.
	RefreshExpiresAt *time.Time
	Scopes           *string
	Error            string
}

// Succeeded reports whether the refresh succeeded.
func (r Rotation) Succeeded() bool { return r.Error == "" }

// String never prints tokens.
func (r Rotation) String() string {
	if !r.Succeeded() {
		return fmt.Sprintf("Rotation[error=%s]", r.Error)
	}
	return fmt.Sprintf("Rotation[expiresAt=%s]", r.ExpiresAt.UTC().Format(time.RFC3339))
}

// RefreshResult describes the outcome of RefreshClaudeCredential.
type RefreshResult int

const (
	RefreshNotHeld RefreshResult = iota
	RefreshNotDue
	RefreshRotated
	RefreshFailed
)

// Repository wraps the sqlc Queries and *db.Pool with domain-level operations.
type Repository struct {
	pool *db.Pool
	q    *Queries
}

// NewRepository constructs a Repository backed by pool.
func NewRepository(pool *db.Pool) *Repository {
	return &Repository{pool: pool, q: New(pool)}
}

// GrantTableVersion returns the held grant-table version, or ok=false when none is held.
func (r *Repository) GrantTableVersion(ctx context.Context) (int64, bool, error) {
	var v int64
	var ok bool
	err := db.Retry(ctx, func(ctx context.Context) error {
		got, err := r.q.GetGrantTableVersion(ctx, GrantTableRowID)
		if errors.Is(err, pgx.ErrNoRows) {
			ok = false
			return nil
		}
		if err != nil {
			return err
		}
		v, ok = got, true
		return nil
	})
	return v, ok, err
}

// HeldGrantTable returns the stored grant table, or nil when none is held.
func (r *Repository) HeldGrantTable(ctx context.Context) (*HeldGrantTable, error) {
	var out *HeldGrantTable
	err := db.Retry(ctx, func(ctx context.Context) error {
		row, err := r.q.GetGrantTable(ctx, GrantTableRowID)
		if errors.Is(err, pgx.ErrNoRows) {
			out = nil
			return nil
		}
		if err != nil {
			return err
		}
		out = &HeldGrantTable{
			Version:      row.Version,
			Body:         row.Body,
			ReceivedAt:   row.ReceivedAt.Time.UTC(),
			ReceivedFrom: row.ReceivedFrom,
		}
		return nil
	})
	return out, err
}

// StoreGrantTable stores body only when no row exists or version > held version.
func (r *Repository) StoreGrantTable(ctx context.Context, version int64, body []byte, receivedFrom string) (StoredGrantTable, error) {
	var res StoredGrantTable
	err := db.Retry(ctx, func(ctx context.Context) error {
		got, err := r.q.UpsertGrantTableIfNewer(ctx, UpsertGrantTableIfNewerParams{
			ID:           GrantTableRowID,
			Version:      version,
			Body:         body,
			ReceivedFrom: receivedFrom,
		})
		if err == nil {
			res = StoredGrantTable{Outcome: OutcomeStored, Held: got}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		held, err := r.q.GetGrantTableVersion(ctx, GrantTableRowID)
		if errors.Is(err, pgx.ErrNoRows) {
			return errors.New("the grant table refused a write and holds none")
		}
		if err != nil {
			return err
		}
		if held == version {
			res = StoredGrantTable{Outcome: OutcomeUnchanged, Held: held}
		} else {
			res = StoredGrantTable{Outcome: OutcomeOlder, Held: held}
		}
		return nil
	})
	return res, err
}

// ClearGrantTable deletes the singleton grant-table row (used in tests/provider states).
func (r *Repository) ClearGrantTable(ctx context.Context) error {
	return db.Retry(ctx, func(ctx context.Context) error {
		return r.q.DeleteGrantTable(ctx, GrantTableRowID)
	})
}

// HeldClaudeCredential returns the stored Claude login, or nil when none is held.
func (r *Repository) HeldClaudeCredential(ctx context.Context) (*ClaudeCredential, error) {
	return r.readClaudeCredential(ctx, r.q.GetClaudeCredential)
}

// SettledClaudeCredential is HeldClaudeCredential, but waits for a refresh that is running:
// RefreshClaudeCredential holds the row's lock from before its token call until it has stored
// the outcome.
func (r *Repository) SettledClaudeCredential(ctx context.Context) (*ClaudeCredential, error) {
	return r.readClaudeCredential(ctx, r.q.GetClaudeCredentialForShare)
}

func (r *Repository) readClaudeCredential(ctx context.Context, read func(context.Context, int16) (EgressClaudeCredential, error)) (*ClaudeCredential, error) {
	var out *ClaudeCredential
	err := db.Retry(ctx, func(ctx context.Context) error {
		row, err := read(ctx, ClaudeCredentialRowID)
		if errors.Is(err, pgx.ErrNoRows) {
			out = nil
			return nil
		}
		if err != nil {
			return err
		}
		c := toClaudeCredential(row)
		out = &c
		return nil
	})
	return out, err
}

// AdoptClaudeCredential inserts the login only if no row exists yet.
func (r *Repository) AdoptClaudeCredential(ctx context.Context, login ClaudeLogin) (bool, error) {
	var adopted bool
	err := db.Retry(ctx, func(ctx context.Context) error {
		n, err := r.q.AdoptClaudeCredential(ctx, AdoptClaudeCredentialParams{
			ID:               ClaudeCredentialRowID,
			AccessToken:      login.AccessToken,
			RefreshToken:     login.RefreshToken,
			ExpiresAt:        ts(login.ExpiresAt),
			RefreshExpiresAt: tsPtr(login.RefreshExpiresAt),
			Scopes:           login.Scopes,
			SubscriptionType: login.SubscriptionType,
			RateLimitTier:    login.RateLimitTier,
			Source:           login.Source,
		})
		if err != nil {
			return err
		}
		adopted = n > 0
		return nil
	})
	return adopted, err
}

// ReplaceClaudeCredential inserts or unconditionally overwrites the held Claude login.
func (r *Repository) ReplaceClaudeCredential(ctx context.Context, login ClaudeLogin) error {
	return db.Retry(ctx, func(ctx context.Context) error {
		return r.q.ReplaceClaudeCredential(ctx, ReplaceClaudeCredentialParams{
			ID:               ClaudeCredentialRowID,
			AccessToken:      login.AccessToken,
			RefreshToken:     login.RefreshToken,
			ExpiresAt:        ts(login.ExpiresAt),
			RefreshExpiresAt: tsPtr(login.RefreshExpiresAt),
			Scopes:           login.Scopes,
			SubscriptionType: login.SubscriptionType,
			RateLimitTier:    login.RateLimitTier,
			Source:           login.Source,
		})
	})
}

// RefreshClaudeCredential refreshes the held login inside ONE transaction holding
// SELECT ... FOR UPDATE. Never wrapped in db.Retry: retrying would spend a rotated-away
// refresh token.
func (r *Repository) RefreshClaudeCredential(
	ctx context.Context,
	margin time.Duration,
	now time.Time,
	call func(held ClaudeCredential) Rotation,
) (RefreshResult, *ClaudeCredential, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return RefreshNotHeld, nil, err
	}
	defer tx.Rollback(ctx)

	qtx := r.q.WithTx(tx)
	row, err := qtx.GetClaudeCredentialForUpdate(ctx, ClaudeCredentialRowID)
	if errors.Is(err, pgx.ErrNoRows) {
		return RefreshNotHeld, nil, tx.Commit(ctx)
	}
	if err != nil {
		return RefreshNotHeld, nil, err
	}
	held := toClaudeCredential(row)
	if held.ExpiresAt.Sub(now) >= margin {
		return RefreshNotDue, &held, tx.Commit(ctx)
	}

	rot := call(held)
	if !rot.Succeeded() {
		reason := rot.Error
		if reason == "" {
			reason = "no answer"
		}
		if err := qtx.UpdateClaudeCredentialRefreshError(ctx, UpdateClaudeCredentialRefreshErrorParams{
			ID:               ClaudeCredentialRowID,
			LastRefreshError: &reason,
		}); err != nil {
			return RefreshFailed, &held, err
		}
		if err := tx.Commit(ctx); err != nil {
			return RefreshFailed, &held, err
		}
		held.LastRefreshError = &reason
		return RefreshFailed, &held, nil
	}

	nextRefresh := held.RefreshToken
	if rot.RefreshToken != nil && *rot.RefreshToken != "" {
		nextRefresh = *rot.RefreshToken
	}
	if err := qtx.UpdateClaudeCredentialRotated(ctx, UpdateClaudeCredentialRotatedParams{
		ID:               ClaudeCredentialRowID,
		AccessToken:      rot.AccessToken,
		RefreshToken:     nextRefresh,
		ExpiresAt:        ts(rot.ExpiresAt),
		RefreshExpiresAt: tsPtr(rot.RefreshExpiresAt),
		UpdatedAt:        ts(now),
		Scopes:           rot.Scopes,
	}); err != nil {
		return RefreshFailed, &held, err
	}
	if err := tx.Commit(ctx); err != nil {
		return RefreshFailed, &held, err
	}
	held.AccessToken = rot.AccessToken
	held.RefreshToken = nextRefresh
	held.ExpiresAt = rot.ExpiresAt
	if rot.RefreshExpiresAt != nil {
		held.RefreshExpiresAt = rot.RefreshExpiresAt
	}
	if rot.Scopes != nil {
		held.Scopes = *rot.Scopes
	}
	held.UpdatedAt = now
	t := now
	held.LastRefreshAt = &t
	held.LastRefreshError = nil
	return RefreshRotated, &held, nil
}

// ClearClaudeCredential deletes the singleton Claude credential row (tests/provider states).
func (r *Repository) ClearClaudeCredential(ctx context.Context) error {
	return db.Retry(ctx, func(ctx context.Context) error {
		return r.q.DeleteClaudeCredential(ctx, ClaudeCredentialRowID)
	})
}

// HeldAgyCredential returns the stored AGY login, or nil when none is held.
func (r *Repository) HeldAgyCredential(ctx context.Context) (*AgyCredential, error) {
	return r.readAgyCredential(ctx, r.q.GetAgyCredential)
}

// SettledAgyCredential is HeldAgyCredential, waiting for any in-progress refresh transaction.
func (r *Repository) SettledAgyCredential(ctx context.Context) (*AgyCredential, error) {
	return r.readAgyCredential(ctx, r.q.GetAgyCredentialForShare)
}

func (r *Repository) readAgyCredential(ctx context.Context, read func(context.Context, int16) (EgressAgyCredential, error)) (*AgyCredential, error) {
	var out *AgyCredential
	err := db.Retry(ctx, func(ctx context.Context) error {
		row, err := read(ctx, AgyCredentialRowID)
		if errors.Is(err, pgx.ErrNoRows) {
			out = nil
			return nil
		}
		if err != nil {
			return err
		}
		c := toAgyCredential(row)
		out = &c
		return nil
	})
	return out, err
}

// AdoptAgyCredential inserts the AGY login only if no row exists yet.
func (r *Repository) AdoptAgyCredential(ctx context.Context, login AgyLogin) (bool, error) {
	var adopted bool
	err := db.Retry(ctx, func(ctx context.Context) error {
		n, err := r.q.AdoptAgyCredential(ctx, AdoptAgyCredentialParams{
			ID:           AgyCredentialRowID,
			AccessToken:  login.AccessToken,
			RefreshToken: login.RefreshToken,
			ExpiresAt:    ts(login.ExpiresAt),
			AuthMethod:   login.AuthMethod,
			IDTokenEmail: login.IDTokenEmail,
			Source:       login.Source,
		})
		if err != nil {
			return err
		}
		adopted = n > 0
		return nil
	})
	return adopted, err
}

// ReplaceAgyCredential inserts or unconditionally overwrites the held AGY login.
func (r *Repository) ReplaceAgyCredential(ctx context.Context, login AgyLogin) error {
	return db.Retry(ctx, func(ctx context.Context) error {
		return r.q.ReplaceAgyCredential(ctx, ReplaceAgyCredentialParams{
			ID:           AgyCredentialRowID,
			AccessToken:  login.AccessToken,
			RefreshToken: login.RefreshToken,
			ExpiresAt:    ts(login.ExpiresAt),
			AuthMethod:   login.AuthMethod,
			IDTokenEmail: login.IDTokenEmail,
			Source:       login.Source,
		})
	})
}

// RefreshAgyCredential refreshes the held AGY login inside ONE transaction holding SELECT ... FOR UPDATE.
func (r *Repository) RefreshAgyCredential(
	ctx context.Context,
	margin time.Duration,
	now time.Time,
	call func(held AgyCredential) Rotation,
) (RefreshResult, *AgyCredential, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return RefreshNotHeld, nil, err
	}
	defer tx.Rollback(ctx)

	qtx := r.q.WithTx(tx)
	row, err := qtx.GetAgyCredentialForUpdate(ctx, AgyCredentialRowID)
	if errors.Is(err, pgx.ErrNoRows) {
		return RefreshNotHeld, nil, tx.Commit(ctx)
	}
	if err != nil {
		return RefreshNotHeld, nil, err
	}
	held := toAgyCredential(row)
	if held.ExpiresAt.Sub(now) >= margin {
		return RefreshNotDue, &held, tx.Commit(ctx)
	}

	rot := call(held)
	if !rot.Succeeded() {
		reason := rot.Error
		if reason == "" {
			reason = "no answer"
		}
		if err := qtx.UpdateAgyCredentialRefreshError(ctx, UpdateAgyCredentialRefreshErrorParams{
			ID:               AgyCredentialRowID,
			LastRefreshError: &reason,
		}); err != nil {
			return RefreshFailed, &held, err
		}
		if err := tx.Commit(ctx); err != nil {
			return RefreshFailed, &held, err
		}
		held.LastRefreshError = &reason
		return RefreshFailed, &held, nil
	}

	nextRefresh := held.RefreshToken
	if rot.RefreshToken != nil && *rot.RefreshToken != "" {
		nextRefresh = *rot.RefreshToken
	}
	if err := qtx.UpdateAgyCredentialRotated(ctx, UpdateAgyCredentialRotatedParams{
		ID:           AgyCredentialRowID,
		AccessToken:  rot.AccessToken,
		RefreshToken: nextRefresh,
		ExpiresAt:    ts(rot.ExpiresAt),
		UpdatedAt:    ts(now),
	}); err != nil {
		return RefreshFailed, &held, err
	}
	if err := tx.Commit(ctx); err != nil {
		return RefreshFailed, &held, err
	}
	held.AccessToken = rot.AccessToken
	held.RefreshToken = nextRefresh
	held.ExpiresAt = rot.ExpiresAt
	held.UpdatedAt = now
	t := now
	held.LastRefreshAt = &t
	held.LastRefreshError = nil
	return RefreshRotated, &held, nil
}

// ClearAgyCredential deletes the singleton AGY credential row (tests/provider states).
func (r *Repository) ClearAgyCredential(ctx context.Context) error {
	return db.Retry(ctx, func(ctx context.Context) error {
		return r.q.DeleteAgyCredential(ctx, AgyCredentialRowID)
	})
}

func toAgyCredential(row EgressAgyCredential) AgyCredential {
	var lastRef *time.Time
	if row.LastRefreshAt.Valid {
		t := row.LastRefreshAt.Time.UTC()
		lastRef = &t
	}
	return AgyCredential{
		AccessToken:      row.AccessToken,
		RefreshToken:     row.RefreshToken,
		ExpiresAt:        row.ExpiresAt.Time.UTC(),
		AuthMethod:       row.AuthMethod,
		IDTokenEmail:     row.IDTokenEmail,
		Source:           row.Source,
		UpdatedAt:        row.UpdatedAt.Time.UTC(),
		LastRefreshAt:    lastRef,
		LastRefreshError: row.LastRefreshError,
	}
}

func toClaudeCredential(row EgressClaudeCredential) ClaudeCredential {
	var refreshExp, lastRef *time.Time
	if row.RefreshExpiresAt.Valid {
		t := row.RefreshExpiresAt.Time.UTC()
		refreshExp = &t
	}
	if row.LastRefreshAt.Valid {
		t := row.LastRefreshAt.Time.UTC()
		lastRef = &t
	}
	return ClaudeCredential{
		AccessToken:      row.AccessToken,
		RefreshToken:     row.RefreshToken,
		ExpiresAt:        row.ExpiresAt.Time.UTC(),
		RefreshExpiresAt: refreshExp,
		Scopes:           row.Scopes,
		SubscriptionType: row.SubscriptionType,
		RateLimitTier:    row.RateLimitTier,
		Source:           row.Source,
		UpdatedAt:        row.UpdatedAt.Time.UTC(),
		LastRefreshAt:    lastRef,
		LastRefreshError: row.LastRefreshError,
	}
}

func ts(t time.Time) pgtype.Timestamptz {
	return pgtype.Timestamptz{Time: t.UTC(), Valid: true}
}

func tsPtr(t *time.Time) pgtype.Timestamptz {
	if t == nil {
		return pgtype.Timestamptz{Valid: false}
	}
	return pgtype.Timestamptz{Time: t.UTC(), Valid: true}
}
