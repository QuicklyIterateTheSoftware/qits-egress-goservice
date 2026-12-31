-- egress_voice_media_session holds ephemeral cross-replica routing state for active
-- Claude Code /voice call WebRTC signaling sessions (qits-6089).
create table egress_voice_media_session (
    id         uuid        primary key,
    ice_ufrag  text        not null,
    principal  text        not null,
    udp_target text,
    tcp_target text,
    expires_at timestamptz not null,
    created_at timestamptz not null
);

create index egress_voice_media_session_ufrag_principal_idx
    on egress_voice_media_session (ice_ufrag, principal);

create index egress_voice_media_session_principal_idx
    on egress_voice_media_session (principal, created_at);

create index egress_voice_media_session_expires_idx
    on egress_voice_media_session (expires_at);
