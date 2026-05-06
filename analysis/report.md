# SLAID Audit Report

## Executive Summary

The active SLAID runtime is now materially more stable on this branch: startup paths were repaired, parser crashes were removed, dashboard build tooling was fixed, and the rule engine now catches several attack classes that were previously misclassified as normal. The active stack (`central/`, `agent/`, `dashboard/*`) is the healthier side of the repository; the largest remaining risk is not basic runtime failure but operational drift between the active stack and the legacy `backend/` / `frontend/` trees. The most serious unresolved issue is that executable runtime code still contains insecure default secrets and seeded credentials, even though tracked examples and helper scripts were redacted. Test coverage is mixed: `agent/` and legacy `backend/` now pass locally, while parts of `central/` and the legacy `frontend/` test suite are stale or hanging.

## System Overview

- `agent/` tails configured log files, parses lines into structured events, batches them, signs requests, and sends them to `central/`.
- `central/` is the active FastAPI control plane. It validates agents, routes logs through `rule_queue -> ml_queue -> db_queue`, persists logs/alerts to MongoDB or `InMemoryStore`, and pushes updates over WebSocket.
- `executor/` is a localhost Flask service that validates signed response actions before executing approved commands; it defaults to safe mode.
- `dashboard/admin/` and `dashboard/security/` are the active React/Vite dashboards for administrative and analyst workflows.
- `backend/` and `frontend/` remain in-tree as legacy reference implementations. They still contain runnable code and tests, which creates maintenance drift and operator confusion.

## Applied Fixes On This Branch

- `14eedbd analysis: runtime: stabilize active stack startup`
  - repaired broken model paths, SSL mounts, dashboard script resolution, Python interpreter fallback, and degraded ML startup behavior
- `b2e354e analysis: detection: harden parsers and attack rules`
  - fixed auth/syslog parser fragility, encoded-SQLi blind spots, missing syslog failure rules, and noisy WebSocket handshake handling
- `7d1d5a4 analysis: tooling: restore local test and lint execution`
  - added a repo-level pytest harness, made the legacy backend tolerant of missing `scikit-learn`, and repaired frontend test/lint script execution
- `1ca9244 analysis: security: redact tracked demo credentials`
  - removed tracked demo secrets from examples, dashboards, and helper scripts; added `SECURITY-REMOVAL.md` and a root `.env.example`
- `afdccac analysis: infra: tighten container build inputs`
  - switched Node image builds to lockfile-driven installs and added missing Docker ignore files

## Top 5 Critical / High Open Items

1. `F-SECRET-002` — active runtime code still ships insecure default secrets and seeded passwords. Remediation: apply `analysis/patches/0001-require-runtime-secrets.patch`, rotate all known values, and require env/secret injection. ETA: 4-6h.
2. `F-DEPEND-001` — the pinned ML stack is not enforced against a supported Python runtime, so Python 3.13 hosts fall back into degraded mode. Remediation: publish and enforce a supported Python matrix or make the central runtime container-only. ETA: 3-5h.
3. `F-TEST-001` — the `central/` test suite is partially stale and partially hanging. Remediation: update queue-flow assertions and instrument the auto-response/RBAC tests to eliminate deadlocks. ETA: 4-6h.
4. `F-INFRA-001` — the Python service images still run as root. Remediation: apply `analysis/patches/0002-non-root-python-services.patch` after runtime review. ETA: 4-6h.
5. `F-ARCH-001` — active and legacy stacks coexist with overlapping scripts, defaults, and env examples. Remediation: archive or split the legacy stack, or publish a strict support matrix. ETA: 4-8h.

## Verification Results

- `bash scripts/check.sh` — passed
- `pytest -q agent/tests` — `11 passed`
- `pytest -q backend/tests` — `45 passed`
- `pytest -q central/tests/test_rule_engine_regressions.py` — `3 passed`
- `pytest -q central/tests/test_logs_routing_and_worker.py` — `2 failed`
- `timeout 20 pytest -q central/tests/test_auto_response.py -k enabled` — timed out with exit `124`
- `timeout 20 pytest -q central/tests/test_rbac_policy.py` — timed out with exit `124`
- `cd frontend && npm test` — `1` file failed, `9` stale dashboard assertions failed, `10` files passed
- `cd frontend && npm run lint` — `5` errors and `1` warning remain
- `cd dashboard/admin && npm run build` — passed
- `cd dashboard/security && npm run build` — passed

## Full Findings

| id | severity | category | location | evidence | recommended fix | ETA | priority |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `F-SECRET-002` | Critical | Secrets Management | `central/config.py:17,31,49,52`; `agent/config.yaml:7`; `executor/executor.py:21`; `backend/config.py:65,101-102,133,136` | Executable defaults still include `change-me`, `change-this-jwt-secret`, seeded admin/security passwords, and demo agent tokens. Central only blocks some of these outside memory-store mode. | Apply `analysis/patches/0001-require-runtime-secrets.patch`, move secrets to env/secret mounts, and rotate any previously used values. | 4-6h | `P1` |
| `F-DEPEND-001` | High | Dependency Management | `requirements.slaid.txt`; `central/requirements.txt`; `backend/requirements.txt` | On this host (`Python 3.13`), the active stack starts only in degraded ML mode because `tensorflow`/`scikit-learn` are not realistically available under the current local runtime. | Define a supported Python version matrix, enforce it in docs/preflight/CI, or make the central runtime container-only. | 3-5h | `P1` |
| `F-TEST-001` | High | Tests/Coverage | `central/tests/test_logs_routing_and_worker.py:11-62`; `central/tests/test_auto_response.py:27-103`; `central/tests/test_rbac_policy.py` | Direct test execution shows stale queue assumptions in `test_logs_routing_and_worker.py` and 20-second hangs in auto-response and RBAC tests. | Refresh tests to the current `rule -> ml -> db` pipeline, isolate async waits, and debug store/event-loop deadlocks before making central suite gating. | 4-6h | `P1` |
| `F-INFRA-001` | High | Packaging/Deployment | `central/Dockerfile:1-8`; `backend/Dockerfile:1-11` | The active Python service images still run as root and use broad `COPY` patterns. Node images were improved on this branch, but Python images remain privileged. | Review and apply `analysis/patches/0002-non-root-python-services.patch`, then validate mounted-path permissions and health checks. | 4-6h | `P2` |
| `F-ARCH-001` | High | Documentation / Deployment | repository root (`central/`, `dashboard/*`, `backend/`, `frontend/`) | The repo still ships two overlapping architectures. Multiple scripts, env examples, and defaults had drifted enough to break startup and mislead operators. | Archive or split the legacy stack, or add an explicit support matrix and deprecation plan in the root docs. | 4-8h | `P2` |
| `F-FRONTEND-001` | Medium | Tests/Coverage | `frontend/src/pages/Dashboard.test.jsx:137-395` | `npm test` fails because the tests still expect `LIVE` and `Pause Auto Refresh`, while the current UI renders `POLLING` and `Pause Polling`. | Update the test suite to current UI behavior, or restore the older labels if they were intentionally changed by mistake. | 2-4h | `P2` |
| `F-FRONTEND-002` | Medium | Reliability / Frontend Quality | `frontend/src/components/AlertPopup.jsx:7-19`; `frontend/src/components/AuditPanel.jsx:110-124` | `npm run lint` still reports `react-hooks/set-state-in-effect` errors and one dependency warning in effect-driven state resets. | Refactor these components to derive state during render or reset state from event handlers instead of synchronous `useEffect` updates. | 2-3h | `P2` |
| `F-CI-001` | Medium | CI/CD | `.github/` (missing) | No CI workflow files exist. The central test drift and legacy frontend test failures were not being caught automatically. | Add a CI pipeline for `scripts/check.sh`, `pytest` suites, dashboard builds, and legacy frontend tests/lint until the legacy stack is archived. | 3-5h | `P2` |
| `F-OBS-001` | Medium | Observability / Monitoring | `central/main.py`; `central/runtime.py` | Logging is basic `logging.basicConfig`; there is no metrics endpoint, tracing, queue-depth telemetry, or worker latency instrumentation. | Add structured logs plus a metrics endpoint for queue depth, worker failures, alert rate, and ingest latency. | 6-10h | `P2` |
| `F-PERF-001` | Low | Performance | `central/store.py` | `InMemoryStore` keeps logs, raw logs, and alerts in Python lists and uses O(n) filtering. This is acceptable for demo mode but not for long-lived deployments. | Keep `InMemoryStore` as demo-only, cap its retention aggressively, and use MongoDB for any persistent deployment. | 4-8h | `P3` |

## Run-time Issues

- `ruff .` could not be executed because `ruff` is not installed in the current environment (`zsh:1: command not found: ruff`).
- `npm audit --omit=dev` failed in `frontend`, `dashboard/admin`, and `dashboard/security` because network access to `registry.npmjs.org` was unavailable (`getaddrinfo EAI_AGAIN`).
- `python3 -m pip check` reported many conflicts from the host machine's global Python environment. Those results are not repository-isolated and were not treated as SLAID-specific dependency breakage.
- There is no `.github/` directory, so CI/CD posture was assessed from absence rather than from an existing workflow implementation.

## Suggested Roadmap

1. Eliminate executable default secrets by applying the prepared runtime-secret patch, rotating credentials, and requiring injected secrets for every non-demo deployment.
2. Pick one supported runtime contract for the active stack: either document/enforce Python `3.10/3.11` for local installs or declare the central service container-only.
3. Repair the `central/` test suite so queue-flow, auto-response, and RBAC tests become reliable release gates.
4. Harden the Python container images to non-root execution and validate them under compose with mounted certs and model assets.
5. Decide the fate of the legacy `backend/` and `frontend/` trees: archive them, move them out of tree, or maintain them under an explicit compatibility policy.
6. Add CI plus basic metrics/telemetry so regressions in ingestion, queueing, and alert generation become visible before manual testing.
