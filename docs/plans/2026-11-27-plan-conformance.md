# Aegis plan conformance — 2026-11-27

**Verdict: partially implemented; not fully to specification.**

This reconciles the June hardening plan, July v4 remediation plan, July browser
connector design, November feasible-features plan, and current SPEC/PRD. It does
not replace acceptance criteria or mark old checklists complete based on test
counts. Historical execution entries remain historical, not current status.

## Evidence baseline

Baseline commit: `afd7bf3`. Full `go test -count=1 -race -coverprofile=... ./...`
passed on Linux with Go 1.24.3. The baseline has 36.5% total and **44.4% internal
statement coverage** (3,478/7,827 internal statements). This is not branch
coverage and does not satisfy the SPEC's 80% branch-coverage gate. Lint/security
scanner gates and live Firefox/macOS/Windows/store-install acceptance remain
separate from unit/race test success. A green test suite alone does not establish readiness.

## Confirmed fixes in this batch

- V4 2.5: reject CIDRs above 256 addresses before allocating/enumerating; copy
  the IP iterator; bound workers and queue state; handle zero/negative workers;
  join workers and close results deterministically. A recovered scanner panic
  produces an explicit typed `ScanFailure`, while other targets continue.
  Service result APIs now return the closed `Finding` interface rather than
  unconstrained `interface{}` values. Result order remains completion order.
- V4 2.4 / SPEC detection-only: removed the Redis Lua `io.popen('id')` execution
  probe instead of adding an authorization warning around active exploitation.
  TLS scanning no longer opens a plaintext Lua-probe connection. Redis INFO
  uses a bounded complete RESP bulk read; malformed, oversized and truncated
  replies fail. `ScanURL` validates scheme/host/port and routes `rediss` to TLS.
- V4 2.1: removed the local `min` shadow so the builtin is used.
- V4 3.4: serialize reuse of a Go workflow runner; propagate parent deadlines to
  nested steps; honor parallel limits and join workers before exposing results.
  Nested failure propagates, and continued failures produce `partial` status.
- V4 4.1–4.3 safety correction: unsupported Go workflow crawl/inject/extract steps
  now fail explicitly instead of inventing successful results. Their actual
  integrations remain **unimplemented**, not closed by this safety correction.
- Connector phase 5: Go `Page.Screenshot(true, ...)` dispatches the real full-page
  command; malformed base64 returns an error. Unsupported document-script
  injection also returns an error instead of an empty successful identifier.
- CI uses the setup action's actual Chrome-for-Testing executable for isolated
  integration, rather than assuming an Ubuntu `chromium` apt package/path. PRs
  targeting release branches now run CI, supporting stacked review.

## Findings that must not be applied literally

- The v4 text says only the last deferred body close runs. Go runs all registered
  defers. The inspected Elasticsearch/Jenkins fallback paths advance only after
  request errors; they do not demonstrate the claimed sequence of successful
  response leaks. Keep bounds/close/error testing, but do not manufacture a fix
  from that explanation. Mongo wire-protocol correctness is a separate open issue.
- The v4 Redis task requests a warning around an active shell probe. The current
  SPEC/PRD explicitly require detection-only service probes; that constraint wins.
- Removing arbitrary extension evaluation for store safety supersedes the older
  connector examples that promise arbitrary script execution. Dedicated commands
  are the supported contract. Unsupported methods must not pretend to succeed.

## Connector phase matrix

| Phase | Status | Evidence and remaining acceptance gap |
| --- | --- | --- |
| 0 Foundation | Partial | Authenticated hello, private discovery, rotation/reconnect and one reader are tested. Cancellation/resume/worker-suspension semantics still need a complete failure matrix. |
| 1 Observability | Partial | Debugger capture, bounded/redacted records, snapshots and crawler flags exist. Browser-specific fallback and complete event/capture contracts remain to verify. |
| 2 Tabs/frames | Partial | Native groups, saved workspace, strict ARIA controls, child frames and open shadow roots are covered by Chromium fixtures. Go `Frame`/`MainFrame` remain rod placeholders; request-idle is approximate; live Firefox acceptance is open. |
| 3 Recording/replay | Partial | Recording, storage, replay, CLI and policy gates exist. Version/schema validation, retries, variable substitution and full shortcut/artifact UI are not established. Current replay's `screenshots` field contains DOM snapshots, not an image timeline. |
| 4 Scheduling | Partial | Interval alarms, run history and missed-run records exist. Alarm and keepalive dispatch can overlap without a persisted run lease; one-shot/cron choices, bounded concurrency and complete management UI remain open. |
| 5 Transfers/capture | Partial | Native/stream upload and download hash tests, trusted input and full-page PNG exist. Go full-page routing fixed here; element clipping and capture-context/redaction contracts remain open. |
| 6 Permissions | Implemented, acceptance partial | Real one-time approvals, exact scopes, remote self-grant/evaluation rejection, private bridge auth and deletion are tested. Manual browser/platform matrix and exhaustive dispatch coverage remain release gates. |
| 7 Product/release | Partial | CLI, skills, compatibility docs, manifests, installers and package verification exist. Clean store-assigned ID/native install, external publisher details, live platform matrix, and full quality-gate parity remain open. |

## Core remediation matrix

| Area | Status and next acceptance evidence |
| --- | --- |
| June detector/crawl/session/API contracts | Existing tests pass; audit individual positive/negative/edge contracts before closing the whole plan. Root instructions still contain stale environment/CLI descriptions. |
| V4 phase 0/toolchain | Module says Go 1.24; SPEC says Go 1.25+. Resolve the supported-version contract and wrapper/container docs together; do not claim aligned from a Go 1.24.3 test. |
| V4 phase 1 HTTP | Pending hardening was committed earlier; verify all outbound clients, TLS opt-ins, response limits and redirects against the per-task list. |
| V4 phase 2 protocols/resources | Worker/CIDR/Redis issues fixed here. Mongo OP_MSG builders lack required sections/$db; reply matching reads the wrong field and mock responses are synthetic. Real protocol tests and bounded BSON parsing remain open. |
| V4 phase 3 races/lifecycle | Workflow fixes covered here. Browser injector still appends console state without a mutex and its dialog listener lifecycle is incomplete; automation/runner cleanup tasks remain open. |
| V4 phase 4 stubs | Go workflow integrations remain unsupported and now report failure honestly. Recon still returns three invented subdomains; replace it with resolved results and deterministic resolver tests. |
| V4 phase 5 defaults | Content acquisition still permits private hosts by default, uses MustConnect, and reads bodies without a bound. Brute-force limits, platform bounds, scope protocol and scrape lifecycle tasks remain open. |
| V4 phase 6 quality | Version/URL deduplication, config errors, integration consistency and Elasticsearch parsing require task-level evidence; not closed by the present tests. |
| V4 phases 7–8 final verification | Current matrix linked from plan pointers and SPEC/PRD. Full closure of 115 historic findings, lint/gosec results, coverage and manual gates is outstanding. No final v4 closure claim. |

## Verification for this change

- Full fresh Go race suite with coverage, vet, build and gofmt: passed.
- Internal statement coverage after this batch: **45.7%**, below the target;
  branch coverage remains unmeasured.
- Extension unit tests: 23 passed. Python: native installer 4, skill installer 3,
  browser helper 5, release planner 6 passed.
- Isolated Chromium integration: passed, including authenticated connections,
  real popup approval/denial, strict targeting, transfers and full-page capture.
  Remote CI exposed a Chrome-for-Testing 158 harness defect: a built-in extension
  also had a `background.js` worker and was selected by filename alone. Reproduced
  with CI's exact browser; fixed worker selection to verify the manifest name and
  assert policy setup/readback before testing approvals. The complete suite then
  passed locally on both system Chromium and Chrome for Testing 158.
- `golangci-lint v1.64.8` (default linters, uncapped diagnostics): **failed**,
  79 diagnostics across production/tests: 67 errcheck, 4 gosimple, 4 unused,
  4 staticcheck (the latter include related-location diagnostics). No diagnostics
  point to the new conformance test files. Existing issues remain a release gate.
- `gosec v2.22.0 -severity high`: **failed**, 18 HIGH-rated diagnostics,
  with no package-load errors. Rule counts: G115 integer conversions 4, G404
  non-cryptographic randomness 1, G402 TLS 11, G101 credential-pattern matches 2.
  These require triage; they are not automatic confirmation of exploitable
  vulnerabilities. Explicit TLS test-mode options, type-conversion bounds,
  reconnect jitter and enum labels need contextual assessment.


Regression tests cover oversized IPv4/IPv6 CIDRs, worker panic/zero-worker cases,
fragmented/malformed Redis frames, invalid Redis URLs, absence of Lua execution on
an old-version fixture, full-page command routing, invalid screenshot encoding,
unsupported script injection, false workflow success, partial status, nested
failure/deadline propagation, parallel limits, and concurrent runner reuse.

Run the full race/build/vet suite and extension/Python checks before merging.
The isolated Chromium suite uses a separate profile and local fixtures; the live
user browser and account-security flow are not part of this pass.

## Next implementation order

1. Complete protocol correctness and injector/lifecycle safety (v4 phases 2–3).
2. Replace Go workflow/recon stubs with real implementations and tests (phase 4).
3. Fix acquisition defaults/bounds and remaining input-safety tasks (phase 5).
4. Finish connector schema/replay/scheduler/typed-frame contracts from the matrix.
5. Close lint/security/coverage and manual platform/store gates with evidence.

The batch prioritizes confirmed safety defects across overlapping plans. This is
an explicit deviation from the old per-file/strict-phase commit recipe: related
production changes and their regression tests travel together in reviewable
commits. Unverified tasks remain open.

## Follow-up remediation — 2026-12-12

Commit `a2d0e74` introduces default-deny private-host acquisition, connection-time
address validation for the acquisition and platform HTTP transports, an 8 MiB
decompressed response cap, rejection of interrupted reads, minimum TLS 1.2, and
regression tests. Explicit private-host opt-in remains available for authorized
local fixtures. The separate platform detector's existing default is unchanged.
Unrestricted browser rendering in the acquisition component is disabled:
`RenderAlways` fails explicitly and `AutoDetect` can only return static content.
This is containment, not renderer completion; browser egress isolation and
rendered-content limits remain open. Other outbound clients are not certified.

The follow-up CI workflow runs formatting, pinned lint and security tools,
dependency vulnerability checking, and records statement coverage. Manual
release-candidate packaging depends on the reusable CI workflow. The 80%
internal branch-coverage requirement and platform/store acceptance still need
independent evidence. No prior failures are waived. Do not treat the historical
green CI run as verification of this follow-up.

### Integration, scheduler, and dependency follow-up

- `86d6b3f` corrects local-fixture opt-ins, propagates unified acquisition
  failures, fixes the integration timeout, bounds synchronized browser console
  history, and rejects empty keyboard input. Full injector listener lifecycle
  and complete scan error reporting remain open.
- `c6bd554` serializes scheduler dispatch and schedule mutations, persists an
  occurrence lease before execution, rejects duplicate/early alarms, disables
  uncertain interrupted runs, checks storage errors and adds mock regressions.
  Live worker-restart acceptance, one-shot/cron support and UI remain open.
- The new govulncheck gate (run 49008238727) reported 45 reachable vulnerabilities
  in the old Go 1.24.13 standard library and x/net v0.24.0. Upgrade to Go
  1.26.12 and x/net v0.64.0, matching the scanner's highest fixed versions.
  Module checksum entries come from the published k3sm module lockfile and
  must be independently validated by Go's module verification in CI. Update
  wrapper/container/CI tool versions accordingly; no vulnerability closure
  is claimed until the new scan succeeds.

- `fd7c7e7` extends TLS minimums, validates dial-time targets, bounds more
  response bodies and native messages, checks report-directory creation,
  and rejects malformed connector results. Recon no longer invents
  subdomains; verified enumeration is still not implemented.
- Follow-up injector work scopes and joins event listeners, serializes
  operations, and dismisses rather than accepts dialogs. Live browser
  listener lifecycle acceptance is still required. Remaining historical
  lint/security/coverage and platform gates are not waived.

### API, automation, and artifact safety follow-up

- `9e7c37d`: loopback-only API listener, strict bounded request decoding,
  two concurrent crawl slots, rejection of caller-supplied privileged browser
  configuration and active-dump retention leases. Native host runtime state
  reads use confined, bounded, regular-file checks. Configured build, race,
  unit, extension, Python and Chromium integration checks passed in
  run 49009506644. Browser egress containment is not established by these tests.
- `66edfd8`: cancellation now exits the automation action loop, delay is
  cancellable, invalid script durations are rejected before browser launch,
  cleanup failures are propagated, and API concurrency is regression-tested.
  Build job passed in run 49009693573. Quality job still failed: 199 lint
  diagnostics and 18 HIGH-rated source diagnostics; govulncheck passed.
  The linter and security scanner versions differ from the original audit,
  so counts are not directly comparable to the November baseline.
- `316bc34`: bounded, confined artifact IO, exclusive temporary files and
  atomic commits of complete downloads. Regression tests cover oversized
  output and symlink escapes. Run 49009957235 passed module verification,
  build, unit/race tests, vet, formatting, extension/Python tests and package
  checks at the time of recording; final quality and browser integration
  results require review.
- The complete integration scanner now preserves and reports stage failures,
  rejects negative deep-crawl limits, stops admitting new work on cancellation
  and joins cleanup errors. Verification of this follow-up is pending.
- The dependency upgrade's govulncheck step passed in run 49008755522 and
  subsequent checked runs. This does not establish source-level security or
  complete branch coverage. Remaining functional, live platform, store and
  branch-reconciliation gates continue to block release.

### Follow-up validation and container hardening — 2026-12-12

- The complete integration change `bc40bb8` passed its build job in run
  49010179638. Lint reported 191 diagnostics, gosec reported 14 HIGH-rated
  source diagnostics, and govulncheck reported no vulnerabilities.
- `b13f0e9` fixes rate-limit eviction for existing clients, normalizes IP
  keys, moves admission ahead of target resolution, bounds DNS lookup time,
  rejects URL userinfo/invalid ports and special-purpose network ranges,
  and adds an exact-limit native framing test. Build passed in run
  49043461710; source quality gates still failed.
- `c679951` removes unreachable renderer code (rendering remains
  unavailable), eliminates duplicate acquisition HTTP requests, closes
  idle connections and corrects the API contract. Build passed in run
  49043574271; the formatting failure from import ordering is corrected
  in this follow-up. The quality results must be checked again.
- `c13dfcc` uses a matching Debian CGO build/runtime, non-root container
  user, distro Chromium, allowlisted build context and explicit opt-ins
  for host networking and the host container socket. Docker and Podman
  smoke jobs are added to the reusable release gate; their verification
  remains pending. No claim of browser sandbox or full egress isolation
  is made. Mount ownership must be configured for the new runtime user.

None of these commits establishes closure of the remaining source findings,
80% branch coverage, unfinished functionality, divergent branches, or
manual store/platform acceptance.

### Evidence integrity and bridge diagnostics

- Run 49043807320 at `0c328d6` passed formatting, the full build job and
  both Docker and Podman smoke jobs. The quality job reported 184 lint
  diagnostics and 13 HIGH-rated source-security diagnostics; the dependency
  scan reported no vulnerabilities.
- `8ce45d5` removes the legacy simulated vulnerability overlays and hardcoded
  third-party screenshot target. The screenshot command captures an unmodified
  page only, requires an explicit authorized target, rejects root execution,
  and reports capture/write failures. Browser egress isolation is still open.
  API defaults now enforce the 8 MiB response limit, header deadline and header cap.
- `ec42c46` confines bridge HTTP diagnostics to loopback origins, rejects
  redirects, uses bounded private runtime state reads and reports unsuccessful
  health/info requests as errors. Added fixture regressions.
- Follow-up fixture cleanup checks report actual errors rather than suppress
  diagnostics. All new changes require exact-head CI verification.

The earlier browser and container tests are not a substitute for the remaining
source-quality, full functionality, branch-coverage or manual acceptance gates.
No unverified release is approved.

### Connector cancellation and API containment follow-up

- Run 49044273919 passed Docker and Podman smoke tests and dependency
  vulnerability checking. Quality reported 146 lint diagnostics and 13
  HIGH-rated source findings. Its build failed on the connector screenshot
  regression with a spurious context-canceled result.
- `8b94f67` removes response-triggered context cancellation, makes terminal
  result ownership deterministic, rejects already canceled calls and
  releases pending calls on connector close.
- Until the browser egress gate is satisfied, the built-in HTTP crawl runner
  returns 503 rather than launch an unisolated browser. This deliberately
  disables the API crawl functionality outside fixture tests; it is not
  a completed feature. The health endpoint continues to work.
- Add repeated race-test execution of the connector response regression to CI.
  Exact-head verification and all remaining release gates are required.

### Report, bridge, and resource cleanup follow-up

- Run 49075655433 passed the full build including the repeated connector
  regression and live Chromium test, both container jobs, and dependency
  checking; 146 lint and 13 HIGH source diagnostics remained.
- The report output changes at `2c4d327` passed the build and container
  jobs in run 49076280714. The bridge resource limits at `3ce875d` passed
  the build and both container jobs in run 49076342981.
- `12e9b83` rejects unsuccessful, malformed and oversized intelligence
  feeds without replacing cached data and propagates crawler storage cleanup
  errors. Follow-up bounds webhook responses, prevents redirects of incident
  notifications, and signals bridge background workers on shutdown.
- Fresh full verification, source quality, remaining functionality,
  browser isolation, branch coverage, branch reconciliation and manual
  acceptance remain required. No release approval is implied.

### Retention ownership and portable security verification

- Run 49076660694 at `ce89c18` passed build, Chromium integration and both
  container jobs. The quality gate reported 118 lint diagnostics, 13 HIGH
  source findings and no dependency vulnerabilities.
- `0f84ef2` requires explicit ownership markers for automatic dump retention
  and rejects group/world-writable roots. Unmarked legacy directories are not
  pruned automatically. Render-check HTTP acquisition requires certificate
  verification and rejects oversized bodies rather than accepting truncation.
- Add validator tests for invalid limits, non-regular files and interrupted
  writes. Add Linux/macOS/Windows validator race-test jobs to reusable CI.
  This is partial cross-platform verification; full browser, native-host,
  publisher/store acceptance, branch coverage and feature completeness remain open.

### Native-host installer and portable verification

- Run 49077679429 at `74d163f` passed full build and Chromium integration,
  Docker/Podman smoke tests and Linux/macOS/Windows validator race tests.
  Quality reported 117 lint diagnostics, 12 HIGH-rated source diagnostics,
  and no dependency vulnerabilities.
- Replace predictable native installer temporary filenames with exclusive
  files, clean up interrupted writes, and add regression tests preserving
  previous files on failed writes. Run portable installer fixtures on all
  three CI platforms. Actual browser registration and Windows ACL behavior
  remain manual acceptance requirements.
- Check fixture response-write errors instead of silently losing test data.
  Exact-head verification is still required.

### Manual acceptance rehearsal — 2026-12-14

Run 49185372606 at `948d67c` passed the build and container jobs; native
installer fixtures failed on macOS/Windows because manifest paths were
canonicalized while fixture expectations used unresolved path aliases.
Compare resolved paths without relaxing destination identity. Quality
reported 104 lint diagnostics, 12 HIGH source diagnostics and no dependency
vulnerabilities.

Add a three-platform release rehearsal job with a complete checksum inventory,
Chrome and Firefox archive checks, offline permission/document/asset checks,
synthetic-ID installer dry run, and actual packaged native-host local stdio
startup, authentication and shutdown. The JSON report explicitly distinguishes
fixture results from real acceptance. The real store-assigned ID, store
installation, publisher/legal verification, screenshot human review, live
Firefox and real browser registration remain outstanding. No public release is
created and the existing release-candidate quality dependency is unchanged.

### Linux-first acceptance scope — 2026-12-14

Run 49378740718 at `8cc9d4b` passed Go race tests and the broader real
Chromium fixture suite. The unchanged extension started its real native
host and authenticated but timed out on a DOM query: querySelector is
sensitive under the default manual approval policy. The test was polling
without approving the read. Correct the test to explicitly approve the
read through the real popup, verify denied writes leave state unchanged,
and exercise native-host disconnect/reconnect and credential rotation.
Do not change the production approval policy.

Per the project owner's Linux-only initial scope, restrict the mandatory
platform matrices and candidate packaging to Linux. Windows/macOS support
is deferred, not passed. All Linux quality and browser acceptance gates
remain in force. Latest baseline: 104 lint diagnostics, 12 HIGH source
diagnostics, no dependency vulnerabilities. The previous Windows packaging
failure and canceled macOS rehearsal are deferred; no claim of closure.
