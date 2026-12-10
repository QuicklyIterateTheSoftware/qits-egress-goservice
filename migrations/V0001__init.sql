-- qits-egress-goservice initial schema (qits-3709).
--
-- egress_grant_table holds the one grant table in force pushed by qits-deployments
-- (PUT /egress/api/grant-table). Every replica loads it at boot and re-reads when version moves.
create table egress_grant_table (
    id            text        primary key,
    version       bigint      not null,
    body          jsonb       not null,
    received_at   timestamptz not null,
    received_from text        not null
);

-- egress_claude_credential holds the single Claude subscription login (id = 1) handed over
-- by qits-system-runner-daemon or replaced after a sign-in. Refresh runs under SELECT ... FOR UPDATE.
create table egress_claude_credential (
    id                 smallint    primary key check (id = 1),
    access_token       text        not null,
    refresh_token      text        not null,
    expires_at         timestamptz not null,
    refresh_expires_at timestamptz,
    scopes             text        not null,
    subscription_type  text,
    rate_limit_tier    text,
    source             text        not null,
    updated_at         timestamptz not null,
    last_refresh_at    timestamptz,
    last_refresh_error text
);
