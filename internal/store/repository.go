package store

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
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

func secretIssueLockKey(secretName string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte("qits-egress-secret-issue:"))
	_, _ = h.Write([]byte(secretName))
	return int64(h.Sum64())
}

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
	inTx bool
}

// NewRepository constructs a Repository backed by pool.
func NewRepository(pool *db.Pool) *Repository {
	return &Repository{pool: pool, q: New(pool)}
}

func (r *Repository) run(ctx context.Context, fn func(context.Context) error) error {
	if r.inTx {
		return fn(ctx)
	}
	return db.Retry(ctx, fn)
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

// UpgradeClaudeCredentialScopes attempts an on-demand scope-upgrade refresh inside ONE
// transaction holding SELECT ... FOR UPDATE. Unlike RefreshClaudeCredential, an upstream
// refusal leaves the stored credential completely untouched (no last_refresh_error recorded)
// so existing sessions remain usable. Never wrapped in db.Retry: retrying would spend a
// rotated-away refresh token.
func (r *Repository) UpgradeClaudeCredentialScopes(
	ctx context.Context,
	now time.Time,
	needsUpgrade func(held ClaudeCredential) bool,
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
	if needsUpgrade != nil && !needsUpgrade(held) {
		return RefreshNotDue, &held, tx.Commit(ctx)
	}

	rot := call(held)
	if !rot.Succeeded() {
		if err := tx.Commit(ctx); err != nil {
			return RefreshFailed, &held, err
		}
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

// SecretState is the persisted health/observation state of one egress secret (qits-5777).
// ValueSHA256 is strictly internal to PostgreSQL (rotation detection only) and omitted from String().
type SecretState struct {
	SecretName      string
	ValueSHA256     *string
	Configured      bool
	Consecutive401  int32
	First401At      *time.Time
	Last401At       *time.Time
	LastAcceptedAt  *time.Time
	ExpiresAt       *time.Time
	LastProbeAt     *time.Time
	LastProbeStatus *int32
	UpdatedAt       time.Time
}

// String never prints value_sha256.
func (s SecretState) String() string {
	return fmt.Sprintf("SecretState[name=%s, configured=%t, consecutive401=%d]", s.SecretName, s.Configured, s.Consecutive401)
}

// SecretIssue is one issue row filed in qits-projects for an egress secret (qits-5777).
type SecretIssue struct {
	ID          string
	SecretName  string
	ProjectSlug string
	ReasonKind  string
	Issue       string
	OpenedAt    time.Time
	ResolvedAt  *time.Time
	Resolution  *string
}

// ListSecretStates returns every tracked secret state ordered by secret_name.
func (r *Repository) ListSecretStates(ctx context.Context) ([]SecretState, error) {
	var out []SecretState
	err := r.run(ctx, func(ctx context.Context) error {
		rows, err := r.q.ListSecretStates(ctx)
		if err != nil {
			return err
		}
		out = make([]SecretState, len(rows))
		for i, row := range rows {
			out[i] = toSecretState(row)
		}
		return nil
	})
	return out, err
}

// GetSecretState returns the persisted state of secretName, or nil if none exists.
func (r *Repository) GetSecretState(ctx context.Context, secretName string) (*SecretState, error) {
	var out *SecretState
	err := r.run(ctx, func(ctx context.Context) error {
		row, err := r.q.GetSecretState(ctx, secretName)
		if errors.Is(err, pgx.ErrNoRows) {
			out = nil
			return nil
		}
		if err != nil {
			return err
		}
		s := toSecretState(row)
		out = &s
		return nil
	})
	return out, err
}

// SyncSecretConfig records the current env-configured presence and internal SHA-256 hash of
// secretName. When value_sha256 changed from what PostgreSQL held, stale 401 and expiry state
// is cleared; returns rotated=true when the secret is now configured with a different hash.
func (r *Repository) SyncSecretConfig(ctx context.Context, secretName string, configured bool, valueSHA256 *string, now time.Time) (bool, error) {
	var rotated bool
	err := r.run(ctx, func(ctx context.Context) error {
		tx, err := r.pool.Begin(ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback(ctx)

		qtx := r.q.WithTx(tx)
		row, err := qtx.GetSecretStateForUpdate(ctx, secretName)
		if errors.Is(err, pgx.ErrNoRows) {
			if err := qtx.InsertSecretStateConfig(ctx, InsertSecretStateConfigParams{
				SecretName:  secretName,
				ValueSha256: valueSHA256,
				Configured:  configured,
				UpdatedAt:   ts(now),
			}); err != nil {
				return err
			}
			rotated = false
			return tx.Commit(ctx)
		}
		if err != nil {
			return err
		}

		prevHash := derefStr(row.ValueSha256)
		nextHash := derefStr(valueSHA256)
		if prevHash != nextHash {
			if err := qtx.UpdateSecretStateRotated(ctx, UpdateSecretStateRotatedParams{
				SecretName:  secretName,
				ValueSha256: valueSHA256,
				Configured:  configured,
				UpdatedAt:   ts(now),
			}); err != nil {
				return err
			}
			rotated = configured && nextHash != ""
			return tx.Commit(ctx)
		}

		if row.Configured != configured {
			if err := qtx.UpdateSecretStateConfigured(ctx, UpdateSecretStateConfiguredParams{
				SecretName: secretName,
				Configured: configured,
				UpdatedAt:  ts(now),
			}); err != nil {
				return err
			}
		}
		rotated = false
		return tx.Commit(ctx)
	})
	return rotated, err
}

// SecretAcceptedResult reports the persisted expiry and any currently open issue reason kind
// for a secret after recording an upstream 2xx acceptance.
type SecretAcceptedResult struct {
	ExpiresAt       *time.Time
	OpenIssueReason string
}

// RecordSecretAccepted records an upstream 2xx acceptance for secretName and reports its
// effective expires_at and any open issue reason kind in the same round-trip.
func (r *Repository) RecordSecretAccepted(ctx context.Context, secretName string, at time.Time, expiresAt *time.Time) (SecretAcceptedResult, error) {
	var res SecretAcceptedResult
	err := r.run(ctx, func(ctx context.Context) error {
		row, err := r.q.RecordSecretAccepted(ctx, RecordSecretAcceptedParams{
			SecretName:     secretName,
			LastAcceptedAt: ts(at),
			ExpiresAt:      tsPtr(expiresAt),
		})
		if err != nil {
			return err
		}
		res = SecretAcceptedResult{
			ExpiresAt:       fromTS(row.ExpiresAt),
			OpenIssueReason: row.OpenIssueReason,
		}
		return nil
	})
	return res, err
}

// RecordSecret401 increments the consecutive 401 counter and updates 401 timestamps.
func (r *Repository) RecordSecret401(ctx context.Context, secretName string, delta int32, firstAt, lastAt time.Time) error {
	return r.run(ctx, func(ctx context.Context) error {
		return r.q.RecordSecret401(ctx, RecordSecret401Params{
			SecretName:     secretName,
			Consecutive401: delta,
			First401At:     ts(firstAt),
			Last401At:      ts(lastAt),
		})
	})
}

// RecordSecretProbe records the outcome of probing the stored secret value.
func (r *Repository) RecordSecretProbe(ctx context.Context, secretName string, at time.Time, status int32, accepted bool, expiresAt *time.Time) error {
	st := status
	return r.run(ctx, func(ctx context.Context) error {
		if accepted {
			return r.q.RecordSecretProbeAccepted(ctx, RecordSecretProbeAcceptedParams{
				SecretName:      secretName,
				LastAcceptedAt:  ts(at),
				ExpiresAt:       tsPtr(expiresAt),
				LastProbeStatus: &st,
			})
		}
		return r.q.RecordSecretProbeOther(ctx, RecordSecretProbeOtherParams{
			SecretName:      secretName,
			LastProbeAt:     ts(at),
			LastProbeStatus: &st,
		})
	})
}

// UpsertSecretStateFull writes a complete secret state row (used in tests/provider states).
func (r *Repository) UpsertSecretStateFull(ctx context.Context, s SecretState) error {
	return r.run(ctx, func(ctx context.Context) error {
		return r.q.UpsertSecretStateFull(ctx, UpsertSecretStateFullParams{
			SecretName:      s.SecretName,
			ValueSha256:     s.ValueSHA256,
			Configured:      s.Configured,
			Consecutive401:  s.Consecutive401,
			First401At:      tsPtr(s.First401At),
			Last401At:       tsPtr(s.Last401At),
			LastAcceptedAt:  tsPtr(s.LastAcceptedAt),
			ExpiresAt:       tsPtr(s.ExpiresAt),
			LastProbeAt:     tsPtr(s.LastProbeAt),
			LastProbeStatus: s.LastProbeStatus,
			UpdatedAt:       ts(s.UpdatedAt),
		})
	})
}

// ClearSecretStates deletes all egress_secret_state rows (tests/provider states).
func (r *Repository) ClearSecretStates(ctx context.Context) error {
	return r.run(ctx, func(ctx context.Context) error {
		return r.q.DeleteAllSecretStates(ctx)
	})
}

// ListOpenSecretIssues returns every currently unresolved secret issue.
func (r *Repository) ListOpenSecretIssues(ctx context.Context) ([]SecretIssue, error) {
	var out []SecretIssue
	err := r.run(ctx, func(ctx context.Context) error {
		rows, err := r.q.ListOpenSecretIssues(ctx)
		if err != nil {
			return err
		}
		out = make([]SecretIssue, len(rows))
		for i, row := range rows {
			out[i] = toSecretIssue(row)
		}
		return nil
	})
	return out, err
}

// GetOpenSecretIssue returns the single open issue for secretName, or nil if none exists.
func (r *Repository) GetOpenSecretIssue(ctx context.Context, secretName string) (*SecretIssue, error) {
	var out *SecretIssue
	err := r.run(ctx, func(ctx context.Context) error {
		row, err := r.q.GetOpenSecretIssue(ctx, secretName)
		if errors.Is(err, pgx.ErrNoRows) {
			out = nil
			return nil
		}
		if err != nil {
			return err
		}
		iss := toSecretIssue(row)
		out = &iss
		return nil
	})
	return out, err
}

// InsertSecretIssue inserts a newly filed secret issue row.
func (r *Repository) InsertSecretIssue(ctx context.Context, issue SecretIssue) error {
	return r.run(ctx, func(ctx context.Context) error {
		return r.q.InsertSecretIssue(ctx, InsertSecretIssueParams{
			ID:          issue.ID,
			SecretName:  issue.SecretName,
			ProjectSlug: issue.ProjectSlug,
			ReasonKind:  issue.ReasonKind,
			Issue:       issue.Issue,
			OpenedAt:    ts(issue.OpenedAt),
		})
	})
}

// ResolveSecretIssue marks an open issue row resolved.
func (r *Repository) ResolveSecretIssue(ctx context.Context, id string, at time.Time, resolution string) error {
	res := resolution
	return r.run(ctx, func(ctx context.Context) error {
		return r.q.ResolveSecretIssue(ctx, ResolveSecretIssueParams{
			ID:         id,
			ResolvedAt: ts(at),
			Resolution: &res,
		})
	})
}

// ClearSecretIssues deletes all egress_secret_issue rows (tests/provider states).
func (r *Repository) ClearSecretIssues(ctx context.Context) error {
	return r.run(ctx, func(ctx context.Context) error {
		return r.q.DeleteAllSecretIssues(ctx)
	})
}

// WithSecretIssueLock runs fn inside a transaction holding a per-secret PostgreSQL advisory
// lock so multiple replicas never race on the same secret, while isolating each secret in its
// own transaction. When tryOnly is true, returns (false, nil) immediately if another replica
// currently holds the lock for secretName.
func (r *Repository) WithSecretIssueLock(
	ctx context.Context,
	secretName string,
	tryOnly bool,
	fn func(ctx context.Context, txRepo *Repository) error,
) (bool, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)

	key := secretIssueLockKey(secretName)
	qtx := r.q.WithTx(tx)
	if tryOnly {
		acquired, err := qtx.TryAdvisoryXactLock(ctx, key)
		if err != nil {
			return false, err
		}
		if !acquired {
			return false, nil
		}
	} else {
		if err := qtx.AdvisoryXactLock(ctx, key); err != nil {
			return false, err
		}
	}

	txRepo := &Repository{pool: r.pool, q: qtx, inTx: true}
	if err := fn(ctx, txRepo); err != nil {
		return true, err
	}
	if err := tx.Commit(ctx); err != nil {
		return true, err
	}
	return true, nil
}

// VoiceMediaSession holds ephemeral cross-replica WebRTC routing state for an active
// Claude Code /voice call signaling session (qits-6089).
type VoiceMediaSession struct {
	ID        [16]byte
	IceUfrag  string
	Principal string
	UDPTarget *string
	TCPTarget *string
	ExpiresAt time.Time
	CreatedAt time.Time
}

// UpsertVoiceMediaSession records or updates an active voice media session, prunes expired
// rows, and trims the principal to at most maxPerPrincipal active sessions atomically.
func (r *Repository) UpsertVoiceMediaSession(ctx context.Context, s VoiceMediaSession, now time.Time, maxPerPrincipal int) error {
	return r.run(ctx, func(ctx context.Context) error {
		tx, err := r.pool.Begin(ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback(ctx)

		qtx := r.q.WithTx(tx)
		if err := qtx.DeleteExpiredVoiceMediaSessions(ctx, ts(now)); err != nil {
			return err
		}
		if err := qtx.UpsertVoiceMediaSession(ctx, UpsertVoiceMediaSessionParams{
			ID:        pgtype.UUID{Bytes: s.ID, Valid: true},
			IceUfrag:  s.IceUfrag,
			Principal: s.Principal,
			UdpTarget: s.UDPTarget,
			TcpTarget: s.TCPTarget,
			ExpiresAt: ts(s.ExpiresAt),
			CreatedAt: ts(s.CreatedAt),
		}); err != nil {
			return err
		}
		if maxPerPrincipal > 0 {
			if err := qtx.TrimVoiceMediaSessionsForPrincipal(ctx, TrimVoiceMediaSessionsForPrincipalParams{
				Principal: s.Principal,
				ExpiresAt: ts(now),
				Limit:     int32(maxPerPrincipal),
			}); err != nil {
				return err
			}
		}
		return tx.Commit(ctx)
	})
}

// LookupVoiceMediaSession returns the newest non-expired session for (iceUfrag, principal),
// or nil if none exists.
func (r *Repository) LookupVoiceMediaSession(ctx context.Context, iceUfrag, principal string, now time.Time) (*VoiceMediaSession, error) {
	var out *VoiceMediaSession
	err := r.run(ctx, func(ctx context.Context) error {
		row, err := r.q.GetActiveVoiceMediaSession(ctx, GetActiveVoiceMediaSessionParams{
			IceUfrag:  iceUfrag,
			Principal: principal,
			ExpiresAt: ts(now),
		})
		if errors.Is(err, pgx.ErrNoRows) {
			out = nil
			return nil
		}
		if err != nil {
			return err
		}
		s := VoiceMediaSession{
			ID:        row.ID.Bytes,
			IceUfrag:  row.IceUfrag,
			Principal: row.Principal,
			UDPTarget: row.UdpTarget,
			TCPTarget: row.TcpTarget,
			ExpiresAt: row.ExpiresAt.Time.UTC(),
			CreatedAt: row.CreatedAt.Time.UTC(),
		}
		out = &s
		return nil
	})
	return out, err
}

// VoiceMediaSessionActive reports whether session id still exists and has not expired.
func (r *Repository) VoiceMediaSessionActive(ctx context.Context, id [16]byte, now time.Time) (bool, error) {
	var active bool
	err := r.run(ctx, func(ctx context.Context) error {
		got, err := r.q.VoiceMediaSessionExists(ctx, VoiceMediaSessionExistsParams{
			ID:        pgtype.UUID{Bytes: id, Valid: true},
			ExpiresAt: ts(now),
		})
		if err != nil {
			return err
		}
		active = got
		return nil
	})
	return active, err
}

// DeleteVoiceMediaSession removes one voice media session row by ID.
func (r *Repository) DeleteVoiceMediaSession(ctx context.Context, id [16]byte) error {
	return r.run(ctx, func(ctx context.Context) error {
		return r.q.DeleteVoiceMediaSession(ctx, pgtype.UUID{Bytes: id, Valid: true})
	})
}

// DeleteExpiredVoiceMediaSessions removes all expired voice media session rows.
func (r *Repository) DeleteExpiredVoiceMediaSessions(ctx context.Context, now time.Time) error {
	return r.run(ctx, func(ctx context.Context) error {
		return r.q.DeleteExpiredVoiceMediaSessions(ctx, ts(now))
	})
}

// ClearVoiceMediaSessions deletes all egress_voice_media_session rows (tests/provider states).
func (r *Repository) ClearVoiceMediaSessions(ctx context.Context) error {
	return r.run(ctx, func(ctx context.Context) error {
		return r.q.DeleteAllVoiceMediaSessions(ctx)
	})
}

func toSecretState(row EgressSecretState) SecretState {
	return SecretState{
		SecretName:      row.SecretName,
		ValueSHA256:     row.ValueSha256,
		Configured:      row.Configured,
		Consecutive401:  row.Consecutive401,
		First401At:      fromTS(row.First401At),
		Last401At:       fromTS(row.Last401At),
		LastAcceptedAt:  fromTS(row.LastAcceptedAt),
		ExpiresAt:       fromTS(row.ExpiresAt),
		LastProbeAt:     fromTS(row.LastProbeAt),
		LastProbeStatus: row.LastProbeStatus,
		UpdatedAt:       row.UpdatedAt.Time.UTC(),
	}
}

func toSecretIssue(row EgressSecretIssue) SecretIssue {
	return SecretIssue{
		ID:          row.ID,
		SecretName:  row.SecretName,
		ProjectSlug: row.ProjectSlug,
		ReasonKind:  row.ReasonKind,
		Issue:       row.Issue,
		OpenedAt:    row.OpenedAt.Time.UTC(),
		ResolvedAt:  fromTS(row.ResolvedAt),
		Resolution:  row.Resolution,
	}
}

func fromTS(v pgtype.Timestamptz) *time.Time {
	if !v.Valid {
		return nil
	}
	t := v.Time.UTC()
	return &t
}

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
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
