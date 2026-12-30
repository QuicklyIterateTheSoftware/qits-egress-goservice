# qits-egress-goservice

The platform's egress gateway in Go, replacing the native Quarkus `qits-egress-service` (`qits-3709`).

## Listeners

- `8080` / `443` (management, direct ingress with `tls: wildcard`, in-memory cert reload):
  - `PUT`/`GET /egress/api/grant-table` (deployer-only push, conditional version upsert, 5s replica refresh)
  - `PUT`/`GET /egress/api/claude-credential` (hand-over/replace, unstored refresh-before-store, row-locked refresh)
  - `PUT`/`GET /egress/api/agy-credential` (the same for the Antigravity login)
  - `GET /egress/api/forward` (WebSocket forward door splicing to `127.0.0.1:8081` with caller attribution)
  - `/egress/q/health/live`, `/egress/q/health/ready`, `/egress/q/openapi`
- `8081` (plain HTTP/1.1 proxy): gateway form `/<route>/<rest>`, absolute-form, `CONNECT`, WebSocket splice, passthrough SSRF filtering, secret injection & streaming response scrubbing, platform RFC 8693 token exchange, Claude placeholder rewriting & synthetic refresh, one retry with the reread login when an injected Claude token is refused (bodies up to 8 MiB), structured audit logging (`eu.wohlben.qits.egress.audit`), and graceful drain.
- `8082` (mTLS proxy): same handler over TLS with rotating workload certificate (`trust.Workload`) and anchors-only client cert authentication (`trust.Anchors`).
- `127.0.0.1:8443` (loopback TLS interception): per-host leaf certificates issued by `qits-certificates` (`POST /certificates/api/leaves`), picked per handshake by SNI.

## Who writes the model logins

Two callers may `PUT` a Claude or Antigravity login:

- a target runner (`qits:target-runner`)
- the credential writer, one service client: `QITS_EGRESS_CREDENTIAL_WRITER`, default
  `<env>-qits-workspaces-goservice`. Its token needs that `sub`, `clients/<sub>` and `qits:system`.

Every other `qits:system` client gets a 403. No answer holds a token: the `GET` says only whether a
login is held, and its state. A refused `PUT` (400, 422) leaves the stored login as it was.

## What the proxy enforces

The proxy checks what is sent to it. It checks grants. For projects and their agents it also lets
calls pass through to public hosts on ports 443 and 80. It adds credentials and logs each call.

A token with a `project` claim has the grants of that project. An agent, a workspace or the delivery
desk whose token has no such claim serves all projects: it gets the pass-through, the model logins
and the grants of every project. It is known by `qits:agent`, without `qits:admin` or `qits:system`,
and by its `context_kind` (the list is `agentKinds` in `internal/identity`). When both `agent` and
`agent_id` are there and differ, the token is no agent's. Any other caller without a project gets
only its own grants.

Two projects can each have a route of one name, with different targets and secrets. For an agent of
all projects its own route counts first, then the projects in the order of their ids:

- By name (`/<route>/...`) the first route of that name counts.
- By host (absolute form and `CONNECT`) the first holder whose route reaches the host and allows the
  method counts. So a route is never hidden by another project's route of the same name to another
  host.

It is not a network barrier. Containers are only pointed at it by proxy settings. A process that leaves
them out connects directly, also to its node's own network. Enforcing this in the network is idea
`qits-i-17`.

There is one extra rule, for our own public ingress: whoever has the pass-through may `CONNECT` to
`<project>.public.<domain>` on port 8443. Two settings control it:

- `QITS_EGRESS_PASSTHROUGH_PUBLIC_DOMAIN`: default `public.<QITS_DOMAIN>`. Set it to empty to switch
  the rule off.
- `QITS_EGRESS_PASSTHROUGH_PUBLIC_PORTS`: default `8443`.

Such a call starts on the platform host. So it shows that the path answers. It does not show that the
internet can reach it.

## Build & test

```bash
sqlc diff && sqlc vet
go run qits.wohlben.eu/qits-integrations-golib/openapigen generate   # after a change in docs/openapi.yml
go vet ./...
go test -race ./...
```

`docs/openapi.yml` is the source of the management API: `internal/apigen`, its types and routes, is
generated from it and committed with it (qits-4859). The release refuses stale code, and any route
registered by hand that `openapigen.yaml` does not name with a reason.

## Golden masters

`golden-masters/` holds this service's recorded answers, one directory per provider state. A release
publishes them as a Maven, an npm and a Go package (`.config/qits/release.yml`), and the consumers'
pact tests read them there. A version stays available only while its release tag does: a new platform
packs the Go module from that tag.
