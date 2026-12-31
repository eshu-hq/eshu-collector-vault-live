# Deployment, Configuration, and Operations

This guide covers running, configuring, installing, operating, troubleshooting,
and releasing `eshu-collector-vault-live`. See [config.example.yaml](../config.example.yaml)
for a complete, sanitized example that passes `ParseSettings` validation.

## Quickstart

The host runs one *claim* per process invocation: one `collector-sdk/v1alpha1`
request on stdin, and one result full of typed *facts* on stdout.

```bash
go run ./cmd/collector --sdk-stdio < request.json > result.json
```

There is no fixture mode: the host request `config` object is the
configuration. Set the environment variable named by `token_env` and
`ESHU_VAULT_LIVE_REDACTION_KEY` before running.

## Seed and install

The binary installs itself (no shell script needed):

```bash
collector seed --dest DIR --image-ref ghcr.io/eshu-hq/eshu-collector-vault-live@sha256:<digest>
```

`seed` writes `DIR/collector` (mode `0755`) and `DIR/manifest.yaml` (embedded).
Without `--image-ref`, `COLLECTOR_IMAGE_REF` supplies the reference. Because an
image cannot embed its own digest, [manifest.yaml](../manifest.yaml) keeps an
all-zero placeholder digest and deployments stamp the real one at seed time.
The image entrypoint is `/usr/local/bin/collector` with default argument
`--sdk-stdio` (see [Dockerfile](../Dockerfile)). Keep image references
digest-pinned (`@sha256:...`).

## Configuration

The host request `config` object is decoded by `ParseSettings` in `config.go`.
Parse errors name config keys only and never quote a configured value.

| Name | Required | Default | What it does |
|---|---|---|---|
| `collector_instance_id` | Yes | None | Instance that owns target policy |
| `targets` | Yes, at least one | None | Vault targets this instance may collect |
| `targets[].vault_cluster_id` | Yes | None | Durable identity of one Vault cluster |
| `targets[].address` | Yes | None | Vault HTTPS address for the target |
| `targets[].token_env` | Yes | None | Name of the env var holding the read-only token |
| `targets[].namespace` | No | Empty (root) | Vault namespace; `root` and `/` also mean root (no `X-Vault-Namespace` header) |
| `targets[].display_name` | No | Empty | Operator-facing target label |
| `targets[].environment` | No | Empty | Operator-declared environment label |
| `targets[].source_uri` | No | Sanitized target address | Credential-free source address recorded on facts |
| `targets[].kubernetes_cluster_id` | No | Empty | Eshu Kubernetes cluster id used to anchor ServiceAccount join keys |
| `targets[].kubernetes_cluster_ids` | No | Empty | Per-mount override mapping a Kubernetes auth mount path to its cluster id |
| `targets[].discover_namespaces` | No | `false` | List child namespaces (`sys/namespaces`) and collect inside each one |
| `ESHU_VAULT_LIVE_REDACTION_KEY` (env) | Yes | None | Key material for name and path fingerprints |

Validation rules:
- Two targets with the same cluster and namespace are rejected.
- Any target key containing `token` other than `token_env`, or naming `secret`,
  `password`, `credential`, `api_key`, or `private_key`, fails closed.
- The environment variable named by `token_env` must be present and non-empty
  at claim time.

### Credentials and least privilege

The read-only Vault token resolves from `token_env` and never appears in claim
config, facts, logs, or metric labels. See the inline HCL policy in
[README.md](../README.md#required-permissions-and-least-privilege-vault-policy).

In code (`client_guard.go`), the client reads only metadata endpoints:
`sys/auth`, `sys/mounts`, `sys/policies/acl` (list/read),
`auth/<mount>/role` (list/read for `kubernetes`, `aws`, `gcp`, `approle`,
`jwt`, `oidc`), `identity/entity/id`, `identity/entity-alias/id`,
`identity/group/id`, KV v2 metadata paths, `<pki>/roles`, `<transit>/keys`,
`<database>/roles` (list only), and `sys/namespaces` (list) when
`discover_namespaces` is true. `sys/auth` and `sys/mounts` are read once per
namespace per claim.

KV `/data/` reads, AppRole `role-id`/`secret-id`, dynamic `creds`, Transit
`export`, `cubbyhole/*`, `auth/token/*`, `sys/wrapping/*`, `sys/leases/*`,
`sys/raw/*`, and `sys/storage/*` are refused in the client, and HTTP redirects
are never followed.

### Claim budget

The transport caps one request at 1 MiB (`1 << 20` bytes) and one result at
32 MiB (`32 << 20` bytes). Each Vault HTTP request times out after 30 seconds.
An expired claim deadline is a transport failure, not a served claim.

## Architecture and trust boundary

- **No direct persistence:** The collector never writes to Eshu's graph,
  Postgres, or any queue, and never imports the Eshu core module.
- **Metadata-only, read-only:** Every Vault API call is `GET` or `LIST`.
- **Per-family resilience:** A 403 or bounded cap on one metadata family emits
  a `secrets_iam_coverage_warning` fact and lets other families complete.
- **No secret leakage:** Never emits secret values, KV data keys,
  custom-metadata values, policy parameter values, bound-claim values, tokens,
  leases, AppRole IDs, private keys, or email-shaped identity names.

## Facts emitted

Mirrors `spec.emittedFacts` in [manifest.yaml](../manifest.yaml) (9 fact kinds,
schema version `1.0.0`, `reported` confidence, `secretsiam/v1` from
`github.com/eshu-hq/eshu-sdk/factschema` `v0.4.0`):

| Fact kind | What you get |
|---|---|
| `vault_auth_mount` | One enabled login method (auth mount) |
| `vault_auth_role` | One role under a login method |
| `vault_acl_policy` | One ACL policy: parsed rules and capabilities |
| `vault_identity_entity` | One Vault identity |
| `vault_identity_alias` | One link from a login identity to a Vault identity |
| `vault_identity_group` | One Vault identity group: policies, members, and external alias |
| `vault_kv_metadata` | Metadata about one KV secret path, never its value |
| `vault_secret_engine_mount` | One enabled secrets engine |
| `secrets_iam_coverage_warning` | Part of the target could not be read fully |

### Plaintext vs. redacted fields

Every fact carries keyed fingerprints and join keys alongside structural names
(mount paths, namespaces, accessors, engine types, role/policy names, ACL path
patterns and capabilities, KV paths and custom-metadata key names, identity
IDs/names, PKI/Transit/database role or key names).

Entity, alias, or group names that look like email addresses are omitted
(fingerprint retained). Mount descriptions that appear to hold credential
material or email addresses are dropped whole, and otherwise capped at 256
characters. GCP bindings retain only `*.gserviceaccount.com` and `*`.

### Kubernetes join keys

`vault_auth_role.bound_service_account_join_keys` uses the same derivation as
the Kubernetes collector (cluster id, namespace, name). Set
`kubernetes_cluster_id` (or `kubernetes_cluster_ids` per mount). Wildcard
selectors emit no join keys.

### Coverage warning classes

| `error_class` | What happened |
|---|---|
| `permission_denied` | Token received HTTP 403 on that family or path |
| `refused_path` | Client refused a forbidden, traversal, malformed, or redirecting path |
| `namespace_not_found` | Vault returned 404 for a child namespace |
| `truncated_response_body` | Response exceeded the 8 MiB limit |
| `truncated_recursion_depth` | KV walk (max depth 32) or namespace walk (max depth 8) hit its cap |
| `truncated_path_limit` | KV walk hit 50,000 paths per mount |
| `truncated_namespace_limit` | Namespace discovery hit 256 namespaces per claim |
| `truncated_role_limit` | Engine listed more than 1,024 role or key names |
| `namespaces_unavailable` | `discover_namespaces` is enabled but Vault has no namespaces |
| `policy_parse_failed` | Policy body failed to parse; emitted with no rules |
| `list_failed` | Any other client-side failure for that family |

HTTP 429, 5xx, timeouts, and transport failures fail the claim as retryable
(60-second default backoff when `Retry-After` is absent). HTTP 401 or a 403 on
the target namespace's `sys/auth` fails terminally as `auth_denied`. A missing
target namespace fails as non-retryable.

## Operations and scope cursor

Each served claim writes canonical trace-correlated JSON `slog` records to
`stderr` only (never `stdout`) with base service fields (`timestamp`,
`severity_text`, `message`, `service_name`, `service_namespace`, `component`,
`runtime_role`, plus `trace_id`, `span_id`, and `severity_number` when a span
is active) and bounded domain keys:

- `event: "complete"`: `scope`, `generation`, `facts`, `latency_ms`, `freshness`
- `event: "failure"`: `scope`, `generation`, `class`, `http_status`, `latency_ms`, `result`
- `event: "config_failure"`: `scope`, `generation`, `class`
- `event: "unknown_scope"`: `scope`, `generation`, `class`
- `event: "scope_cursor"`: `cursor_decision`, optional `reason`
- `event: "telemetry_dropped"`: `reason`
- `event: "telemetry_error"`: `stage`, `reason`

Logs never carry Vault tokens, addresses, namespaces, raw paths, or upstream
bodies.

Exit code `0` means one claim was served (even when the result is retryable or
terminal). Non-zero means transport failure (oversize request, expired
deadline, malformed JSON, foreign claim kind, or usage error). Bounded metrics
under `eshu_dp_vault_live_collector_` and
`eshu_dp_secrets_iam_source_redactions_total` are returned to the host in
`Result.Telemetry` (and dropped with a `telemetry_dropped` warning if attaching
them would exceed the `32 MiB` wire budget). See
[Telemetry reference](reference/telemetry.md) for the complete metric, span,
log-key, and environment-variable contract.

### Scope cursor (`host_scope_cursor`)

Vault has no ETag/`304`, so unchanged detection uses a content digest. The host
injects its stored cursor as `config.host_scope_cursor`; the collector strips
it before decoding config and treats malformed or oversized values as a safe
miss (never terminal).

| Situation | Result | `cursor` object |
|---|---|---|
| No stored cursor, unconfirmed sentinel, or guard mismatch | `complete` with all facts | Advance to new digest, `full_at` set to now |
| Clean scan, digest matches `cursor_value`, guards match, `full_at` < 24 h | `unchanged`, zero facts | Keep digest and `full_at` |
| Stored `full_at` >= 24 h | `complete` with all facts | Advance, `full_at` refreshed (backstop) |
| Partial result or any coverage warning | `partial` or `complete` with all facts | `{"cursor_value": "vault-live-unconfirmed"}` (no metadata) |
| `retryable` or `terminal` failure | Failure result | None |

Clean cursors use `complete:<sha256>` with metadata `config_fingerprint`
(SHA-256 of effective non-secret target config and scope id), `digest_version`
(`vault-live-cursor-v1`), and `full_at`. Each committed claim logs one
`cursor_decision` line on stderr (`miss`, `advanced`, `unchanged`, `held`, or
`backstop_forced`), preceded by `ignored_invalid` if the injected cursor was
malformed.

## Troubleshooting

- `config_failure`: Duplicate cluster+namespace target, forbidden key (such as
  inline `token`), or empty env var behind `token_env`.
- `unknown_scope`: Claim does not match any configured target, collector kind,
  or source system.
- Coverage warning (`permission_denied`): Check that the token can list/read
  the family named by `resource_scope`.
- `auth_denied`: Invalid token or missing read permission on `sys/auth` in the
  target namespace.
- Non-retryable `namespace not found`: Use `root` or empty for root namespace;
  child namespaces are paths like `team-a`, never `root/team-a`.
- Retryable failure: Vault returned 429/5xx or transport failed; host retries
  after `Retry-After` or 60 s.
- Missing `bound_service_account_join_keys`: Set `kubernetes_cluster_id` (or
  `kubernetes_cluster_ids`); wildcard selectors never produce join keys.
- Non-zero exit: Transport failure (oversize request, expired deadline, bad
  JSON, foreign claim kind, or usage error).

## Dependencies

| Dependency | Version or contract | Where pinned |
|---|---|---|
| `github.com/eshu-hq/eshu-sdk/collector` | `v0.6.1-0.20261231031356-9fb3a9305f32` | [go.mod](../go.mod) |
| `github.com/eshu-hq/eshu-sdk/otel` | `v0.1.0` | [go.mod](../go.mod) |
| `github.com/eshu-hq/eshu-sdk/runtimecontract` | `v0.5.0` | [go.mod](../go.mod) |
| `github.com/eshu-hq/eshu-sdk/factschema` | `v0.4.0` | [go.mod](../go.mod) |
| Host protocol | `collector-sdk/v1alpha1` (`process`) | [manifest.yaml](../manifest.yaml), `cmd/collector/runner.go` |
| Eshu core compatibility | `>=0.1.1 <0.2.0` | [manifest.yaml](../manifest.yaml) |
| Producer identity | `dev.eshu.collector.vault-live`, version `0.3.0` | [manifest.yaml](../manifest.yaml) |

## Release

Run `make ci` before tagging (runs `make lint`, `make test`, and `make race`).
Tag `v<manifest version>` on protected `main`. The release workflow publishes
`ghcr.io/eshu-hq/eshu-collector-vault-live` with build-provenance and SBOM
attestations. Use `v<manifest version>-*` for QA prereleases. Committed
`manifest.yaml` keeps the all-zero placeholder digest (never commit a real
digest into `manifest.yaml`); resolve the pushed tag to its immutable digest
with `scripts/pin-digest.sh` and stamp the deployed copy via
`collector seed --image-ref`.
