-- egress_agy_credential holds the single Antigravity (AGY) OAuth login (id = 1) handed over
-- by qits-system-runner-daemon or replaced after a sign-in (qits-5265).
-- Refresh runs under SELECT ... FOR UPDATE against Google's OAuth token endpoint.
create table egress_agy_credential (
    id                 smallint    primary key check (id = 1),
    access_token       text        not null,
    refresh_token      text        not null,
    expires_at         timestamptz not null,
    auth_method        text,
    id_token_email     text,
    source             text        not null,
    updated_at         timestamptz not null,
    last_refresh_at    timestamptz,
    last_refresh_error text
);
