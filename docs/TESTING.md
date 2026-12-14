# Testing Aegis

## Local test gate

Use Podman because the host may not have Go installed:

```bash
podman run --rm --userns keep-id \
  -v "$(pwd):/workspace" -w /workspace \
  -e GOCACHE=/workspace/.cache/go-build \
  -e GOMODCACHE=/workspace/.cache/gomod \
  docker.io/library/golang:1.26.12-bookworm bash -c '
    gofmt -l cmd internal
    go vet ./...
    go build ./...
    go test -count=1 ./...
  '
```

Release gate adds race detector:

```bash
./scripts/go-run.sh go test -count=1 -race ./...
```

## Detector false-positive gates

Every detector in `internal/scanner`, `internal/owasp25`, `internal/xss`, and
`internal/waf` must have:

1. Positive test: known-vulnerable input produces findings
2. Negative test: realistic safe input produces no findings
3. Edge-case test: empty, huge, unicode, binary, and truncated input does not panic

A detector without all three test types is not considered complete.

## Determinism gates

- Crawler: same config and same mock server must produce the same page set
- Session: same encrypted session and key must round-trip through a fresh manager
- API: `/health`, `/crawl`, auth, malformed JSON, rate limit, and dump quota must be contract-tested

## Network tests

Network-dependent tests must be skippable in offline CI. Prefer `httptest.NewServer`
for unit and integration tests. External targets such as `scanme.nmap.org` should be
used only in explicitly marked integration tests.

## Coverage target

CI target: 80% branch coverage on `internal/**`. If a package cannot reasonably hit
80% because it wraps Rod/Chromium or external network behavior, add focused mockable
units rather than lowering the global target.

## Plan conformance regression checks (2026-11-27)

Current status and outstanding acceptance gates are tracked in
[the plan-conformance matrix](plans/2026-11-27-plan-conformance.md).

```sh
go test -race ./internal/exploitable ./internal/workflow ./internal/connector
go test -count=1 -race -coverprofile=/tmp/aegis-coverage.out ./...
go vet ./...
go build ./...
node --test extension/tests/*.test.cjs
go build -o /tmp/aegis-candidate ./cmd/aegis
node scripts/test-browser-connector.cjs /tmp/aegis-candidate
```

Service tests use local fixtures, including deliberately fragmented/malformed
RESP frames and an old Redis banner that must never trigger Lua execution.
Worker tests cover CIDR bounds, zero workers, panic isolation, and completion.
Workflow tests distinguish unsupported/partial/failed outcomes and verify nested
cancellation, concurrency limits and safe runner reuse. Connector tests verify
full-page routing and rejection of malformed image data/unsupported injection.

The Go coverage profile measures statements, not branches. Do not describe it as
meeting the SPEC's branch-coverage criterion. Lint and security diagnostics need
triage rather than being erased by blanket exclusions. Browser integration uses
an isolated profile; it does not prove live Firefox or clean store installation.

## Follow-up acquisition and quality gates

The HTTP acquisition path denies private destinations by default. Local
`httptest` fixtures must explicitly opt in. Acquisition and platform detection
limit decompressed HTTP response bodies to 8 MiB and reject incomplete reads.
Rendered acquisition is temporarily unavailable until browser network isolation
is validated; AutoDetect returns static content only.

CI runs uncapped golangci-lint v2.16.0, HIGH-severity gosec v2.30.0, govulncheck
v1.1.4, gofmt, and fresh race/statement-coverage checks. Release candidate
packaging depends on successful reusable CI. The statement coverage artifact is
not proof of the 80% branch-coverage requirement; manual release acceptance
remains necessary.

## Container build and developer isolation

The runtime image uses a non-root UID/GID (10001), matching Debian build/runtime
releases and a distro-managed Chromium package. Prepare host bind-mounted output
directories for the container user; for rootless Podman, use an appropriate
user-namespace mapping (for example, `--userns=keep-id:uid=10001,gid=10001`).
The default developer wrapper no longer mounts the host Podman/Docker socket or
uses host networking. If an isolated test specifically requires host network
access, opt in with `AEGIS_DEV_HOST_NETWORK=1`. Only trusted local tooling that
actually needs container-engine access should use `AEGIS_DEV_PODMAN_SOCKET=1`.

The CI container smoke job builds with both engines and checks non-root
execution of the CLI. It does not demonstrate browser sandboxing, complete
crawl egress isolation, or compatibility with every host bind-mount layout.

```sh
podman build -f deploy/compose/Containerfile -t aegis-local .
podman run --rm --network none aegis-local --help
docker build -f deploy/compose/Containerfile -t aegis-local .
docker run --rm --network none aegis-local --help
```

## Portable security regressions

The release workflow also invokes the portable-security-tests job on Linux,
macOS and Windows. It executes the validator package's filesystem confinement,
atomic output, size-limit and network-policy regressions under the race
detector. These are portable component tests, not full native-host installation
or browser acceptance. If a platform cannot create a fixture symlink, the
relevant test explicitly reports a skip; the skip is not proof of confinement.

The portable security matrix also executes native-host installer fixture
tests using the running Python executable as a stand-in binary. Installation
writes use exclusive temporary files and atomic replacement. These tests
exercise isolated manifest paths and Windows registry dry-run output; they
do not register a real browser native host or validate Windows ACLs.

## Linux-first acceptance

Initial release and mandatory CI target Linux only. Windows/macOS support and
packaging are deferred; previous portable fixture passes are historical
evidence, not current platform certification. The Linux quality gates remain
mandatory. The real native-messaging browser test uses normal popup approvals
for sensitive DOM inspection and verifies denial has no side effects, then
tests explicit reconnect and token rotation. It does not use a real account.
