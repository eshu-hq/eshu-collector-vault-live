# Operate

## How it gets run

The host runs one claim per process invocation. With no arguments
(or `--sdk-stdio`) the binary reads one `collector-sdk/v1alpha1`
request from stdin and writes one result to stdout.

```bash
go run ./cmd/collector --sdk-stdio < request.json > result.json
```

Installing it first? See [Seed and install](seed-and-install.md).

## What to watch

Each served claim writes one bounded JSON diagnostic line to
stderr with the `event` (`complete`, `failure`, `config_failure`,
or `unknown_scope`), `scope`, `generation`, and `latency_ms`. The
line never carries tokens, Vault addresses, raw Vault paths, or
upstream bodies. The host's process runner keeps only a stderr
byte count, so the line helps local runs and tests more than
production operators.

Exit code `0` means one claim was served, even when the result is
retryable or terminal; non-zero means transport failed (oversize
request, expired deadline, malformed JSON, foreign claim kind, or
usage error). Retryable failures with no upstream `Retry-After`
use a 60-second default backoff. The manifest declares metric
prefix `eshu_dp_vault_live_collector_` as declared only: the
collector emits no metric under this prefix and holds no telemetry
handle.

## Scope cursor (skip unchanged scans)

Vault has no ETag or `304`, so the collector decides "unchanged" from a
content digest. The host injects its stored cursor as
`config.host_scope_cursor`; the collector strips it before parsing the
activation config, and a malformed or oversized value is ignored (a full scan
runs, never a terminal failure).

| Situation | Result | `cursor` object |
|---|---|---|
| No stored cursor, stored unconfirmed sentinel, or any guard mismatch | `complete` with all facts | advance to the new digest, `full_at` set to now |
| Clean scan, digest equals the stored `cursor_value`, guards match, `full_at` under 24 h | `unchanged`, zero facts | same digest, `full_at` kept |
| Stored `full_at` 24 h old or older | `complete` with all facts | advance, `full_at` refreshed (backstop) |
| Partial result or any coverage warning (denied, truncated, or unparsable family) | `partial` or `complete` with all facts (`partial:<sha256>` freshness hint) | `{"cursor_value": "vault-live-unconfirmed"}` (`hold` false/omitted, no metadata), overwriting any prior clean digest |
| `retryable` or `terminal` | failure result | none, ever |

For clean scans, `cursor_value` is the existing share-safe
`complete:<sha256>` content digest, and the guards in `cursor.metadata` are
`config_fingerprint` (a SHA-256 of the effective non-secret target config and
scope id; the token, the token env name, and the redaction key are never
inputs), `digest_version` (`vault-live-cursor-v1`), and `full_at`. For partial
or degraded scans, `cursor_value` is the unconfirmed sentinel
`vault-live-unconfirmed` with `hold` false and no metadata; a stored sentinel
never matches a subsequent claim as `unchanged` (even if the next claim is
also degraded), so recovery to a prior clean Vault state always emits in full.
No URL, host name, secret path, or secret value appears in any cursor field.

Each committed claim (`complete`, `partial`, or `unchanged`) logs one closed
`cursor_decision` line on stderr (`miss`, `advanced`, `unchanged`, `held` for
an unconfirmed sentinel write, or `backstop_forced`). If the injected
`host_scope_cursor` is malformed or oversized, the collector logs an
additional `ignored_invalid` line (with its closed `reason`) first, so a
committed claim with a malformed cursor logs two lines. `retryable` and
`terminal` failures never log a claim-outcome `cursor_decision` line (only
`ignored_invalid` if the injected cursor was malformed before the failure).

## Dependencies

| Dependency | Version or contract | Where it's pinned |
|---|---|---|
| `github.com/eshu-hq/eshu-sdk/collector` | `v0.3.0` | [go.mod](../../go.mod) |
| `github.com/eshu-hq/eshu-sdk/factschema` | `v0.2.0` | [go.mod](../../go.mod) |
| Host protocol | `collector-sdk/v1alpha1`, `process` adapter | [manifest.yaml](../../manifest.yaml) |
| Eshu core compatibility | `>=0.1.1 <0.2.0` | [manifest.yaml](../../manifest.yaml) |
| Producer identity | `dev.eshu.collector.vault-live`, version `0.3.0` | [manifest.yaml](../../manifest.yaml) |
