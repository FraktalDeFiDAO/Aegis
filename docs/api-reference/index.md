# API Reference

Aegis exposes a small local REST API for starting crawls and checking health.
It is not a general coordinator service.

## Listener and authentication

The server binds only to loopback (default: `127.0.0.1:8080`).
For remote access, use an independently authenticated and TLS-protected local
reverse proxy. Do not expose the unauthenticated development mode through a proxy.

`GET /health` is public. `POST /crawl` requires one of:

- `Authorization: Bearer <token>`
- `X-API-Key: <token>`

Startup requires `AEGIS_API_TOKEN` (or the legacy `API_TOKEN`) unless
`AEGIS_API_ALLOW_UNAUTH=true` is explicitly configured.

## Admission and rate limits

- Request bodies are limited to 64 KiB; unknown fields and trailing JSON are rejected.
- At most two crawl requests can be validating or running per server.
- Limits: eight workers, five levels of depth, 100 pages, 60 seconds per page,
  and 8 MiB for a caller-supplied render response limit.
- Private-host access, external scope expansion, connector mode, bridge overrides,
  and session-key input are rejected at the API boundary.
- Caller-supplied artifact paths are ignored.

The IP-keyed token bucket is configured through:

| Setting | Default |
| --- | --- |
| AEGIS_API_RATE_PER_MIN | 60 |
| AEGIS_API_RATE_BURST | 10 |
| AEGIS_API_BUCKET_TTL_SEC | 600 |
| AEGIS_API_MAX_BUCKETS | 10000 |
| AEGIS_API_SWEEP_EVERY_SEC | 60 |

## Artifact retention

Crawl artifacts are written to timestamped directories under
`AEGIS_API_DUMP_ROOT` (default `api_dump`). The retention count is configured by
`AEGIS_API_DUMP_MAX_DIRS` (default 16). Active jobs are protected from pruning
within the server process. Only timestamped directories with the private
Aegis ownership marker are eligible for automatic deletion. Older unmarked
dumps and unrelated directories are preserved and require administrator review.
Use a dedicated, private, administrator-controlled output directory that is
not group- or world-writable.

## GET /health

Returns HTTP 200 with:

```json
{"status":"ok"}
```

## POST /crawl

The built-in browser crawl endpoint currently fails closed with HTTP 503 until
browser egress isolation is implemented and verified. The following request and
202 response describe the admission contract exercised by isolated in-process
test fixtures, not a currently enabled production crawl service.

Example request:

```json
{"target":"https://example.com","maxDepth":1,"maxPages":10,"workerCount":1}
```

A successful admission returns HTTP 202:

```json
{"message":"Crawl started"}
```

This means a job was admitted, not that it completed. There is not yet a durable
job-status endpoint. Background job failures are recorded in server logs.

| Status | Meaning |
| --- | --- |
| 400 | Invalid or unsupported configuration |
| 401 | Missing or invalid credentials |
| 405 | Unsupported HTTP method |
| 429 | Rate limit or concurrent-job capacity exceeded |
| 503 | Browser runner unavailable or unable to reserve artifact storage |

Errors use plain-text HTTP error responses. The tests are in
`internal/api/api_test.go`.

## Release limitation

The HTTP target policy and API admission restrictions do not establish complete
browser network isolation. Do not consider the crawler safe for untrusted
remote workloads until the browser egress acceptance gate is satisfied.
