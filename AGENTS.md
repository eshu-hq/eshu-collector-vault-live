# eshu-collector-vault-live Agent Rules

Standalone HashiCorp Vault metadata-only collector for Eshu. Reads Vault auth
mounts, roles, ACL policies, identity entities/aliases/groups, secrets engine
mounts, and KV v2 metadata over read-only HTTPS (`GET`/`LIST`), returning
redacted facts to the Eshu host over `collector-sdk/v1alpha1` stdio.

## Architecture and boundaries

- **Standalone module:** Never import `github.com/eshu-hq/eshu/go` and never
  add `replace` directives to `go.mod`. `boundary_test.go` and CI enforce the
  import allowlist and zero-`replace` rule.
- **Package map:**
  - Root package (`collector`): Vault client, path guards, HCL policy parser,
    redaction, fact envelope builders, scope cursor planning, handler, and
    bounded OTEL instrumentation (`telemetry.go`).
  - `cmd/collector`: Claim-serving stdio entrypoint, OTEL bootstrap
    (`cmd/collector/telemetry.go`), and `seed` installer (`seed` stays
    untouched by claim telemetry).
  - `document`: Emitted fact-kind vocabulary (`9` kinds at schema `1.0.0`).
  - `runtime`: Non-secret extraction boundary types and SDK fixture-pack pin
    tests.
  - `internal/scopecursor`: Host scope-cursor extraction, validation, and wire
    marshaling.

## Security and secret-safety invariants

- **Metadata-only, read-only:** Never read KV `/data/`, AppRole
  `role-id`/`secret-id`, dynamic `creds`, Transit `export`, `cubbyhole/*`,
  `auth/token/*`, `sys/wrapping/*`, `sys/leases/*`, `sys/raw/*`, or
  `sys/storage/*`, and never follow HTTP redirects (`client_guard.go`).
- **Zero credential/path leakage in telemetry:** Never emit secret values,
  Vault tokens, role IDs, mount paths, namespaces, or Vault URLs in logs,
  metric labels, or span attributes.
- **Strict closed-set allowlists:** Every metric label and span attribute must
  pass through an explicit closed-set `switch` allowlist in `telemetry.go`.
- **Zero raw error or env echoing on `stderr`:** Never log raw `err.Error()`
  from `BootstrapCollector`, protocol checks, HTTP calls, or telemetry
  collect/shutdown; strip userinfo/query/fragment from
  `OTEL_EXPORTER_OTLP_ENDPOINT` before bootstrap; keep `otel.SetErrorHandler`
  no-op and `otel.SetLogger(logr.Discard())` installed.

## Wire and telemetry contract

- `stdout` carries exactly one JSON `collector.Result` (with optional `cursor`
  and `telemetry`) terminated by `\n`. `stderr` carries canonical
  trace-correlated JSON `slog` records only.
- Enforce `maxResultBytes` **after** attaching `Result.Telemetry`; if telemetry
  pushes the payload over budget, drop `result.Telemetry = nil` and log a
  bounded canonical `WARN` (`event=telemetry_dropped`,
  `reason=result_budget_exceeded`) so facts survive.
- Always pass `context.WithoutCancel(ctx)` to `rt.CollectTelemetry` and
  `rt.Shutdown`.
- Always pass `metric.WithExplicitBucketBoundaries(...)` in seconds on
  duration histograms (never OTEL default ms buckets).
- Document all emitted log keys, metrics, spans, and env vars in
  [docs/reference/telemetry.md](docs/reference/telemetry.md).

## Quality and CI gates

- Every `.go` file carries the MIT SPDX header (`// SPDX-License-Identifier: MIT`
  and `// Copyright (c) 2025-2026 eshu-hq`), stays `<= 500` lines, and uses zero
  `//nolint` directives.
- Coverage floor lives in `.github/workflows/ci.yml` (`COVERAGE_FLOOR`) and
  may only rise; never weaken assertions or lower the floor.
- Run `make ci` (`go vet`, `golangci-lint run`, `golangci-lint fmt --diff`,
  `go mod tidy -diff`, `go.mod`/`go.sum` diff check, zero `replace`, 500-line
  cap, build, unit tests, `-race`, and coverage floor) after the final edit.
