# Telemetry Reference

`eshu-collector-vault-live` emits bounded OpenTelemetry metrics (returned to
the host in `Result.Telemetry`), optional OTLP spans parented to host W3C
trace context, and canonical trace-correlated JSON logs on `stderr`.

## Stream contract

| Stream | Content |
|---|---|
| `stdout` | Exactly one compact JSON `collector.Result` (with optional additive `cursor` and `telemetry` fields), followed by `\n`. Never receives logs or OTEL diagnostics. |
| `stderr` | Canonical trace-correlated JSON `slog` records only. |

`seed` subcommand behavior is unchanged and does not bootstrap claim telemetry.

## Environment variables

| Variable | Required | Default | Purpose |
|---|---|---|---|
| `TRACEPARENT` | No | Unset | W3C Trace Context parent header fallback when `Request.TraceContext` is absent (such as on `collector-sdk/v1alpha1`). |
| `TRACESTATE` | No | Unset | W3C Trace Context vendor state fallback paired with `TRACEPARENT`. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | No | Unset (no OTLP export) | Optional OTLP trace collector endpoint (`http://`, `https://`, or bare `host:port`). Userinfo, query strings, and fragments are stripped before export; malformed values disable OTLP export with a bounded `WARN` and never echo the raw value. |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | No | `grpc` | OTLP transport protocol: `grpc` or `http/protobuf` (`http`). Invalid values disable OTLP export with a bounded `WARN`. |
| `OTEL_EXPORTER_OTLP_INSECURE` | No | `false` (`true` for `http://`) | Disables TLS for bare `host:port` OTLP endpoints when `"true"`. |

Secret environment variables (`ESHU_VAULT_LIVE_REDACTION_KEY` and the variable
named by `targets[].token_env`) are never logged, metered, or attached to
spans.

## W3C trace propagation and spans

On each served claim, `cmd/collector` bootstraps telemetry via
`github.com/eshu-hq/eshu-sdk/otel.BootstrapCollector`:

1. Extracts W3C trace context from `Request.TraceContext` when populated,
   falling back to `TRACEPARENT` and `TRACESTATE` environment variables.
2. Emits bracketed spans parented to the extracted host span context.
3. Flushes spans during non-fatal bounded shutdown (`500ms` default) using
   `context.WithoutCancel(ctx)`.

### Emitted spans

| Span name | Parent | Attributes (closed sets / counts only) | Error status (`codes.Error`) |
|---|---|---|---|
| `vault_live.snapshot` | Extracted host trace context | `collector.kind` (`vault_live`), `vault_live.outcome`, `vault_live.fact_count`, `vault_live.coverage_warning_count`, optional `vault_live.cursor_decision`, optional `vault_live.failure_class` | Set with bounded class: `invalid_config`, `unknown_scope`, `auth_denied`, `rate_limited`, `retryable`, `non_retryable`, `invalid_claim`, `canceled`, or `other`. |
| `vault_live.api_request` | `vault_live.snapshot` | `vault_live.operation` (`list`, `read`), `vault_live.status_class` (`2xx`, `3xx`, `401`, `403`, `404`, `429`, `4xx`, `5xx`, `refused`, `malformed`, `too_large`, `transport_error`) | Set with bounded `status_class` on non-200/non-empty-404 outcomes, refused paths, redirects, oversize bodies, malformed JSON, or transport failures. |

No span ever carries a Vault address, URL, mount path, namespace, policy name,
role ID, secret path, or token.

## Metrics (`Result.Telemetry`)

Metrics are recorded in-process via `sdkmetric.ManualReader` and returned to
the host in `Result.Telemetry` (collected with `context.WithoutCancel(ctx)`).
Collector-owned metrics share the `eshu_dp_vault_live_collector_` prefix
declared in [manifest.yaml](../../manifest.yaml); source redactions emit the
shared secrets/IAM counter defined by
`eshu-sdk/runtimecontract/telemetrycontract/thirdparty`.

### Counters

| Metric name | Unit | Labels (strict closed-set allowlists) |
|---|---|---|
| `eshu_dp_vault_live_collector_claims_total` | `{claim}` | `outcome`: `complete`, `unchanged`, `partial`, `retryable`, `terminal`, `error`<br>`failure_class`: `none`, `invalid_config`, `unknown_scope`, `auth_denied`, `rate_limited`, `retryable`, `non_retryable`, `other` |
| `eshu_dp_vault_live_collector_facts_emitted_total` | `{fact}` | `fact_kind`: `vault_auth_mount`, `vault_auth_role`, `vault_acl_policy`, `vault_identity_entity`, `vault_identity_alias`, `vault_identity_group`, `vault_kv_metadata`, `vault_secret_engine_mount`, `secrets_iam_coverage_warning` |
| `eshu_dp_vault_live_collector_coverage_warnings_total` | `{warning}` | `family`: `auth_mounts`, `auth_roles`, `acl_policies`, `identity_entities`, `identity_aliases`, `identity_groups`, `kv_metadata`, `secret_engine_mounts`, `namespaces`<br>`error_class`: `list_failed`, `permission_denied`, `refused_path`, `truncated_response_body`, `truncated_recursion_depth`, `truncated_path_limit`, `truncated_namespace_limit`, `truncated_role_limit`, `namespaces_unavailable`, `policy_parse_failed`, `namespace_not_found` |
| `eshu_dp_vault_live_collector_api_requests_total` | `{request}` | `operation`: `list`, `read`<br>`status_class`: `2xx`, `3xx`, `401`, `403`, `404`, `429`, `4xx`, `5xx`, `refused`, `malformed`, `too_large`, `transport_error` |
| `eshu_dp_vault_live_collector_cursor_decisions_total` | `{decision}` | `decision`: `miss`, `unchanged`, `advanced`, `held`, `ignored_invalid`, `backstop_forced` |
| `eshu_dp_secrets_iam_source_redactions_total` | `{redaction}` | `field_class`: `uri_userinfo`, `uri_query`, `uri_fragment` |

### Histograms (explicit second boundaries)

All duration histograms pass `metric.WithExplicitBucketBoundaries(...)` in
seconds rather than OpenTelemetry default millisecond buckets.

| Metric name | Unit | Labels | Explicit bucket boundaries (`s`) |
|---|---|---|---|
| `eshu_dp_vault_live_collector_claim_duration_seconds` | `s` | `outcome` | `0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60` |
| `eshu_dp_vault_live_collector_api_request_duration_seconds` | `s` | `operation`, `status_class` | `0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30` |

### Post-telemetry byte cap

The claim runner enforces the `32 MiB` (`maxResultBytes`) wire budget **after**
attaching `Result.Telemetry`. If attaching `Result.Telemetry` pushes the
encoded JSON result over budget, the runner drops `Result.Telemetry = nil`,
emits a bounded canonical `WARN` (`event=telemetry_dropped`,
`reason=result_budget_exceeded`) on `stderr`, and re-encodes so collected
facts survive.

## Structured JSON logs (`stderr`)

All logs are emitted through the canonical `telemetrycontract` JSON `slog`
handler (`rt.Logger`).

### Canonical base keys (every record)

| Key | Description |
|---|---|
| `timestamp` | UTC RFC3339Nano timestamp |
| `severity_text` | `INFO` or `WARN` |
| `message` | Bounded human-readable event message |
| `service_name` | `eshu-collector-vault-live` |
| `service_namespace` | `eshu` |
| `component` | `collector` |
| `runtime_role` | `collector` |
| `trace_id` | Active W3C trace ID (present when a span context is active) |
| `span_id` | Active span ID (present when a span context is active) |
| `severity_number` | OTEL severity number (`9` INFO, `13` WARN; present when a span context is active) |

### Emitted domain events and keys

| `event` | Severity | Emitted keys |
|---|---|---|
| `complete` | `INFO` | `event`, `scope`, `generation`, `facts`, `latency_ms`, `freshness` |
| `failure` | `WARN` | `event`, `scope`, `generation`, `class`, `http_status`, `latency_ms`, `result` |
| `config_failure` | `WARN` | `event`, `scope`, `generation`, `class` |
| `unknown_scope` | `WARN` | `event`, `scope`, `generation`, `class` |
| `scope_cursor` | `INFO` | `event`, `cursor_decision`, optional `reason` (`not_object`, `decode_failed`, `bounds_exceeded`, `invalid_timestamp`, `invalid_metadata`) |
| `telemetry_dropped` | `WARN` | `event`, `reason` (`result_budget_exceeded`) |
| `telemetry_error` | `WARN` | `event`, `stage` (`bootstrap`, `collect`, `shutdown`), `reason` (`otlp_endpoint_invalid`, `otlp_protocol_invalid`, `bootstrap_failed`, `instruments_failed`, `collect_failed`, `shutdown_failed`) |

## Redaction and secret-safety guarantees

- **Zero secret or URL leakage:** Vault tokens, secret values, role IDs, mount
  paths, namespaces, and target URLs never appear in logs, metric labels, or
  span attributes.
- **No raw error echoing:** Errors from `BootstrapCollector`, protocol
  admission, HTTP requests, and telemetry collection/shutdown are mapped to
  closed reason codes; raw `err.Error()` is never logged to `stderr`.
- **OTEL SDK silencing:** Global `otel.SetErrorHandler` is installed as a
  no-op and `otel.SetLogger(logr.Discard())` suppresses internal OTEL/logr
  diagnostics on `stderr`.
- **Provenance URI stripping:** Basic-auth userinfo, query parameters, and
  fragments stripped from Vault source URIs are counted via
  `eshu_dp_secrets_iam_source_redactions_total{field_class=...}` without
  recording any URI material.
