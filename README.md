# qits-egress-goservice

The platform's egress gateway in Go, replacing the native Quarkus `qits-egress-service` (`qits-3709`).

## Listeners

- `8080` / `443` (management, direct ingress with `tls: wildcard`, in-memory cert reload):
  - `PUT`/`GET /egress/api/grant-table` (deployer-only push, conditional version upsert, 5s replica refresh)
  - `PUT`/`GET /egress/api/claude-credential` (runner hand-over/replace, unstored refresh-before-store, row-locked refresh)
  - `GET /egress/api/forward` (WebSocket forward door splicing to `127.0.0.1:8081` with caller attribution)
  - `/egress/q/health/live`, `/egress/q/health/ready`, `/egress/q/openapi`
- `8081` (plain HTTP/1.1 proxy): gateway form `/<route>/<rest>`, absolute-form, `CONNECT`, WebSocket splice, passthrough SSRF filtering, secret injection & streaming response scrubbing, platform RFC 8693 token exchange, Claude placeholder rewriting & synthetic refresh, one retry with the reread login when an injected Claude token is refused (bodies up to 8 MiB), structured audit logging (`eu.wohlben.qits.egress.audit`), and graceful drain.
- `8082` (mTLS proxy): same handler over TLS with rotating workload certificate (`trust.Workload`) and anchors-only client cert authentication (`trust.Anchors`).
- `127.0.0.1:8443` (loopback TLS interception): per-host leaf certificates issued by `qits-certificates` (`POST /certificates/api/leaves`), picked per handshake by SNI.

## What the proxy enforces

The proxy checks what is sent to it. It checks grants. For projects it also lets calls pass through to
public hosts on ports 443 and 80. It adds credentials and logs each call.

It is not a network barrier. Containers are only pointed at it by proxy settings. A process that leaves
them out connects directly, also to its node's own network. Enforcing this in the network is idea
`qits-i-17`.

There is one extra rule, for our own public ingress: a project may `CONNECT` to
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
