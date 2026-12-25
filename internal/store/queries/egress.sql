-- name: GetGrantTableVersion :one
SELECT version
FROM egress_grant_table
WHERE id = $1;

-- name: GetGrantTable :one
SELECT id, version, body::text AS body, received_at, received_from
FROM egress_grant_table
WHERE id = $1;

-- name: UpsertGrantTableIfNewer :one
INSERT INTO egress_grant_table (id, version, body, received_at, received_from)
VALUES ($1, $2, sqlc.arg(body)::jsonb, now(), $3)
ON CONFLICT (id) DO UPDATE SET
    version       = EXCLUDED.version,
    body          = EXCLUDED.body,
    received_at   = EXCLUDED.received_at,
    received_from = EXCLUDED.received_from
WHERE egress_grant_table.version < EXCLUDED.version
RETURNING version;

-- name: DeleteGrantTable :exec
DELETE FROM egress_grant_table
WHERE id = $1;

-- name: GetClaudeCredential :one
SELECT id, access_token, refresh_token, expires_at, refresh_expires_at,
       scopes, subscription_type, rate_limit_tier, source,
       updated_at, last_refresh_at, last_refresh_error
FROM egress_claude_credential
WHERE id = $1;

-- name: GetClaudeCredentialForUpdate :one
SELECT id, access_token, refresh_token, expires_at, refresh_expires_at,
       scopes, subscription_type, rate_limit_tier, source,
       updated_at, last_refresh_at, last_refresh_error
FROM egress_claude_credential
WHERE id = $1
FOR UPDATE;

-- name: GetClaudeCredentialForShare :one
SELECT id, access_token, refresh_token, expires_at, refresh_expires_at,
       scopes, subscription_type, rate_limit_tier, source,
       updated_at, last_refresh_at, last_refresh_error
FROM egress_claude_credential
WHERE id = $1
FOR SHARE;

-- name: AdoptClaudeCredential :execrows
INSERT INTO egress_claude_credential (
    id, access_token, refresh_token, expires_at, refresh_expires_at,
    scopes, subscription_type, rate_limit_tier, source,
    updated_at, last_refresh_at, last_refresh_error
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now(), NULL, NULL)
ON CONFLICT (id) DO NOTHING;

-- name: ReplaceClaudeCredential :exec
INSERT INTO egress_claude_credential (
    id, access_token, refresh_token, expires_at, refresh_expires_at,
    scopes, subscription_type, rate_limit_tier, source,
    updated_at, last_refresh_at, last_refresh_error
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now(), NULL, NULL)
ON CONFLICT (id) DO UPDATE SET
    access_token       = EXCLUDED.access_token,
    refresh_token      = EXCLUDED.refresh_token,
    expires_at         = EXCLUDED.expires_at,
    refresh_expires_at = EXCLUDED.refresh_expires_at,
    scopes             = EXCLUDED.scopes,
    subscription_type  = EXCLUDED.subscription_type,
    rate_limit_tier    = EXCLUDED.rate_limit_tier,
    source             = EXCLUDED.source,
    updated_at         = EXCLUDED.updated_at,
    last_refresh_at    = NULL,
    last_refresh_error = NULL;

-- name: UpdateClaudeCredentialRotated :exec
UPDATE egress_claude_credential
SET access_token       = $2,
    refresh_token      = $3,
    expires_at         = $4,
    refresh_expires_at = COALESCE(sqlc.narg(refresh_expires_at), refresh_expires_at),
    scopes             = COALESCE(sqlc.narg(scopes), scopes),
    updated_at         = $5,
    last_refresh_at    = $5,
    last_refresh_error = NULL
WHERE id = $1;

-- name: UpdateClaudeCredentialRefreshError :exec
UPDATE egress_claude_credential
SET last_refresh_error = $2
WHERE id = $1;

-- name: DeleteClaudeCredential :exec
DELETE FROM egress_claude_credential
WHERE id = $1;

-- name: GetAgyCredential :one
SELECT id, access_token, refresh_token, expires_at,
       auth_method, id_token_email, source,
       updated_at, last_refresh_at, last_refresh_error
FROM egress_agy_credential
WHERE id = $1;

-- name: GetAgyCredentialForUpdate :one
SELECT id, access_token, refresh_token, expires_at,
       auth_method, id_token_email, source,
       updated_at, last_refresh_at, last_refresh_error
FROM egress_agy_credential
WHERE id = $1
FOR UPDATE;

-- name: GetAgyCredentialForShare :one
SELECT id, access_token, refresh_token, expires_at,
       auth_method, id_token_email, source,
       updated_at, last_refresh_at, last_refresh_error
FROM egress_agy_credential
WHERE id = $1
FOR SHARE;

-- name: AdoptAgyCredential :execrows
INSERT INTO egress_agy_credential (
    id, access_token, refresh_token, expires_at,
    auth_method, id_token_email, source,
    updated_at, last_refresh_at, last_refresh_error
)
VALUES ($1, $2, $3, $4, $5, $6, $7, now(), NULL, NULL)
ON CONFLICT (id) DO NOTHING;

-- name: ReplaceAgyCredential :exec
INSERT INTO egress_agy_credential (
    id, access_token, refresh_token, expires_at,
    auth_method, id_token_email, source,
    updated_at, last_refresh_at, last_refresh_error
)
VALUES ($1, $2, $3, $4, $5, $6, $7, now(), NULL, NULL)
ON CONFLICT (id) DO UPDATE SET
    access_token       = EXCLUDED.access_token,
    refresh_token      = EXCLUDED.refresh_token,
    expires_at         = EXCLUDED.expires_at,
    auth_method        = EXCLUDED.auth_method,
    id_token_email     = EXCLUDED.id_token_email,
    source             = EXCLUDED.source,
    updated_at         = EXCLUDED.updated_at,
    last_refresh_at    = NULL,
    last_refresh_error = NULL;

-- name: UpdateAgyCredentialRotated :exec
UPDATE egress_agy_credential
SET access_token       = $2,
    refresh_token      = $3,
    expires_at         = $4,
    updated_at         = $5,
    last_refresh_at    = $5,
    last_refresh_error = NULL
WHERE id = $1;

-- name: UpdateAgyCredentialRefreshError :exec
UPDATE egress_agy_credential
SET last_refresh_error = $2
WHERE id = $1;

-- name: DeleteAgyCredential :exec
DELETE FROM egress_agy_credential
WHERE id = $1;
