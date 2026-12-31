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

-- name: ListSecretStates :many
SELECT secret_name, value_sha256, configured, consecutive_401,
       first_401_at, last_401_at, last_accepted_at, expires_at,
       last_probe_at, last_probe_status, updated_at
FROM egress_secret_state
ORDER BY secret_name ASC;

-- name: GetSecretState :one
SELECT secret_name, value_sha256, configured, consecutive_401,
       first_401_at, last_401_at, last_accepted_at, expires_at,
       last_probe_at, last_probe_status, updated_at
FROM egress_secret_state
WHERE secret_name = $1;

-- name: GetSecretStateForUpdate :one
SELECT secret_name, value_sha256, configured, consecutive_401,
       first_401_at, last_401_at, last_accepted_at, expires_at,
       last_probe_at, last_probe_status, updated_at
FROM egress_secret_state
WHERE secret_name = $1
FOR UPDATE;

-- name: InsertSecretStateConfig :exec
INSERT INTO egress_secret_state (
    secret_name, value_sha256, configured, consecutive_401, updated_at
)
VALUES ($1, $2, $3, 0, $4);

-- name: UpdateSecretStateRotated :exec
UPDATE egress_secret_state
SET value_sha256      = $2,
    configured        = $3,
    consecutive_401   = 0,
    first_401_at      = NULL,
    expires_at        = NULL,
    last_probe_at     = NULL,
    last_probe_status = NULL,
    updated_at        = $4
WHERE secret_name = $1;

-- name: UpdateSecretStateConfigured :exec
UPDATE egress_secret_state
SET configured = $2,
    updated_at = $3
WHERE secret_name = $1;

-- name: RecordSecretAccepted :one
WITH upserted AS (
    INSERT INTO egress_secret_state (
        secret_name, configured, consecutive_401, first_401_at,
        last_accepted_at, expires_at, updated_at
    )
    VALUES ($1, TRUE, 0, NULL, $2, sqlc.narg(expires_at), $2)
    ON CONFLICT (secret_name) DO UPDATE SET
        configured       = TRUE,
        consecutive_401  = 0,
        first_401_at     = NULL,
        last_accepted_at = GREATEST(COALESCE(egress_secret_state.last_accepted_at, EXCLUDED.last_accepted_at), EXCLUDED.last_accepted_at),
        expires_at       = COALESCE(EXCLUDED.expires_at, egress_secret_state.expires_at),
        updated_at       = EXCLUDED.updated_at
    RETURNING secret_name, expires_at
)
SELECT
    u.expires_at,
    COALESCE((SELECT i.reason_kind
     FROM egress_secret_issue i
     WHERE i.secret_name = u.secret_name
       AND i.resolved_at IS NULL
     LIMIT 1), '')::text AS open_issue_reason
FROM upserted u;

-- name: RecordSecret401 :exec
INSERT INTO egress_secret_state (
    secret_name, configured, consecutive_401, first_401_at, last_401_at, updated_at
)
VALUES ($1, TRUE, $2, $3, $4, $4)
ON CONFLICT (secret_name) DO UPDATE SET
    configured      = TRUE,
    consecutive_401 = egress_secret_state.consecutive_401 + EXCLUDED.consecutive_401,
    first_401_at    = COALESCE(egress_secret_state.first_401_at, EXCLUDED.first_401_at),
    last_401_at     = GREATEST(COALESCE(egress_secret_state.last_401_at, EXCLUDED.last_401_at), EXCLUDED.last_401_at),
    updated_at      = EXCLUDED.updated_at;

-- name: RecordSecretProbeAccepted :exec
INSERT INTO egress_secret_state (
    secret_name, configured, consecutive_401, first_401_at,
    last_accepted_at, expires_at, last_probe_at, last_probe_status, updated_at
)
VALUES ($1, TRUE, 0, NULL, $2, sqlc.narg(expires_at), $2, $3, $2)
ON CONFLICT (secret_name) DO UPDATE SET
    configured        = TRUE,
    consecutive_401   = 0,
    first_401_at      = NULL,
    last_accepted_at  = GREATEST(COALESCE(egress_secret_state.last_accepted_at, EXCLUDED.last_accepted_at), EXCLUDED.last_accepted_at),
    expires_at        = COALESCE(EXCLUDED.expires_at, egress_secret_state.expires_at),
    last_probe_at     = EXCLUDED.last_probe_at,
    last_probe_status = EXCLUDED.last_probe_status,
    updated_at        = EXCLUDED.updated_at;

-- name: RecordSecretProbeOther :exec
INSERT INTO egress_secret_state (
    secret_name, configured, last_probe_at, last_probe_status, updated_at
)
VALUES ($1, TRUE, $2, $3, $2)
ON CONFLICT (secret_name) DO UPDATE SET
    configured        = TRUE,
    last_probe_at     = EXCLUDED.last_probe_at,
    last_probe_status = EXCLUDED.last_probe_status,
    updated_at        = EXCLUDED.updated_at;

-- name: UpsertSecretStateFull :exec
INSERT INTO egress_secret_state (
    secret_name, value_sha256, configured, consecutive_401,
    first_401_at, last_401_at, last_accepted_at, expires_at,
    last_probe_at, last_probe_status, updated_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
ON CONFLICT (secret_name) DO UPDATE SET
    value_sha256      = EXCLUDED.value_sha256,
    configured        = EXCLUDED.configured,
    consecutive_401   = EXCLUDED.consecutive_401,
    first_401_at      = EXCLUDED.first_401_at,
    last_401_at       = EXCLUDED.last_401_at,
    last_accepted_at  = EXCLUDED.last_accepted_at,
    expires_at        = EXCLUDED.expires_at,
    last_probe_at     = EXCLUDED.last_probe_at,
    last_probe_status = EXCLUDED.last_probe_status,
    updated_at        = EXCLUDED.updated_at;

-- name: DeleteAllSecretStates :exec
DELETE FROM egress_secret_state;

-- name: ListOpenSecretIssues :many
SELECT id, secret_name, project_slug, reason_kind, issue, opened_at, resolved_at, resolution
FROM egress_secret_issue
WHERE resolved_at IS NULL
ORDER BY opened_at ASC;

-- name: GetOpenSecretIssue :one
SELECT id, secret_name, project_slug, reason_kind, issue, opened_at, resolved_at, resolution
FROM egress_secret_issue
WHERE secret_name = $1 AND resolved_at IS NULL;

-- name: InsertSecretIssue :exec
INSERT INTO egress_secret_issue (
    id, secret_name, project_slug, reason_kind, issue, opened_at
)
VALUES ($1, $2, $3, $4, $5, $6);

-- name: ResolveSecretIssue :exec
UPDATE egress_secret_issue
SET resolved_at = $2,
    resolution  = $3
WHERE id = $1 AND resolved_at IS NULL;

-- name: DeleteAllSecretIssues :exec
DELETE FROM egress_secret_issue;

-- name: TryAdvisoryXactLock :one
SELECT pg_try_advisory_xact_lock(sqlc.arg(lock_key)::bigint)::boolean AS acquired;

-- name: AdvisoryXactLock :exec
SELECT pg_advisory_xact_lock(sqlc.arg(lock_key)::bigint);

-- name: UpsertVoiceMediaSession :exec
INSERT INTO egress_voice_media_session (
    id, ice_ufrag, principal, udp_target, tcp_target, expires_at, created_at
)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (id) DO UPDATE SET
    ice_ufrag  = EXCLUDED.ice_ufrag,
    udp_target = EXCLUDED.udp_target,
    tcp_target = EXCLUDED.tcp_target,
    expires_at = EXCLUDED.expires_at;

-- name: GetActiveVoiceMediaSession :one
SELECT id, ice_ufrag, principal, udp_target, tcp_target, expires_at, created_at
FROM egress_voice_media_session
WHERE ice_ufrag = $1
  AND principal = $2
  AND expires_at > $3
ORDER BY created_at DESC
LIMIT 1;

-- name: VoiceMediaSessionExists :one
SELECT EXISTS (
    SELECT 1
    FROM egress_voice_media_session
    WHERE id = $1
      AND expires_at > $2
)::boolean AS active;

-- name: DeleteVoiceMediaSession :exec
DELETE FROM egress_voice_media_session
WHERE id = $1;

-- name: DeleteExpiredVoiceMediaSessions :exec
DELETE FROM egress_voice_media_session
WHERE expires_at <= $1;

-- name: TrimVoiceMediaSessionsForPrincipal :exec
DELETE FROM egress_voice_media_session AS s
WHERE s.principal = $1
  AND s.id NOT IN (
      SELECT s2.id
      FROM egress_voice_media_session AS s2
      WHERE s2.principal = $1
        AND s2.expires_at > $2
      ORDER BY s2.created_at DESC, s2.id DESC
      LIMIT $3
  );

-- name: DeleteAllVoiceMediaSessions :exec
DELETE FROM egress_voice_media_session;
