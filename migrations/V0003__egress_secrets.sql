-- egress_secret_state and egress_secret_issue track upstream acceptance, 401 streaks,
-- token expiration, probes, and at most one open issue per egress secret across replicas (qits-5777).
-- value_sha256 is strictly internal to PostgreSQL (rotation detection only) and never exposed.
create table egress_secret_state (
    secret_name       text        primary key,
    value_sha256      text,
    configured        boolean     not null default false,
    consecutive_401   integer     not null default 0,
    first_401_at      timestamptz,
    last_401_at       timestamptz,
    last_accepted_at  timestamptz,
    expires_at        timestamptz,
    last_probe_at     timestamptz,
    last_probe_status integer,
    updated_at        timestamptz not null
);

create table egress_secret_issue (
    id           text        primary key,
    secret_name  text        not null,
    project_slug text        not null,
    reason_kind  text        not null check (reason_kind in ('REFUSED', 'EXPIRING')),
    issue        text        not null,
    opened_at    timestamptz not null,
    resolved_at  timestamptz,
    resolution   text
);

create unique index egress_secret_issue_open_uidx
    on egress_secret_issue (secret_name)
    where resolved_at is null;
