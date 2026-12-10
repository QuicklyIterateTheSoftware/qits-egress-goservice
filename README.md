# qits-egress-goservice

The platform's egress gateway in Go, replacing the native Quarkus `qits-egress-service` (`qits-3709`).

## Listeners

- `8080` / `443` (management, direct ingress with `tls: wildcard`, in-memory cert reload):
  - `PUT`/`GET /egress/api/grant-table` (deployer-only push, conditional version upsert, 5s replica refresh)
  - `PUT`/`GET /egress/api/claude-credential` (runner hand-over/replace, unstored refresh-before-store, row-locked refresh)
  - `GET /egress/api/forward` (WebSocket forward door splicing to `127.0.0.1:8081` with caller attribution)
  - `/egress/q/health/live`, `/egress/q/health/ready`, `/egress/q/openapi`
- `8081` (plain HTTP/1.1 proxy): gateway form `/<route>/<rest>`, absolute-form, `CONNECT`, WebSocket splice, passthrough SSRF filtering, secret injection & streaming response scrubbing, platform RFC 8693 token exchange, Claude placeholder rewriting & synthetic refresh, structured audit logging (`eu.wohlben.qits.egress.audit`), and graceful drain.
- `8082` (mTLS proxy): same handler over TLS with rotating workload certificate (`trust.Workload`) and anchors-only client cert authentication (`trust.Anchors`).
- `127.0.0.1:8443` (loopback TLS interception): per-host leaf certificates issued by `qits-certificates` (`POST /certificates/api/leaves`), picked per handshake by SNI.

## Cutover proxy

During the cutover beside Java `qits-egress`, `QITS_EGRESS_JAVA_ORIGIN` (default `http://<env>-qits-egress:8080`) and `QITS_EGRESS_JAVA_PROXY_ORIGIN` (default `http://<env>-qits-egress:8081`) forward only unmigrated secret routes and Claude traffic (while Go holds no Claude credential yet) to Java `qits-egress`. Set both to `off` once secrets and the Claude credential live in Go.

## Build & test

```bash
sqlc diff && sqlc vet
go vet ./...
go test -race ./...
```
