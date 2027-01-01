# eshu-collector-vault-live

Within Eshu's end-to-end context graph, this collector maps HashiCorp
Vault auth mounts, roles, and ACL policies to the services and
workloads that authenticate to Vault and govern secret access across
your supply chain, without ever reading a secret value. It reads
Vault setup metadata over the HTTPS API and hands typed facts to the
Eshu host; it stores nothing itself and never changes Vault.

```mermaid
flowchart LR
    V[HashiCorp Vault HTTPS API] --> C[This collector]
    C --> H[Eshu host process]
    H --> E[Eshu core]
```

In text: HashiCorp Vault -> this collector -> Eshu host process ->
Eshu core.

## When to use it

Use it when Eshu needs evidence about how a Vault cluster is set
up: its auth mounts and roles, parsed ACL policy rules, identity
entities, aliases, and groups, secrets engine mounts and their
role names, and which KV paths exist.

## When not to use it

- Don't use it to read secret values. That is blocked by design.
- Don't use it to change Vault. It only reads metadata.
- Don't use it as a Vault browser for humans.
  It returns facts to the Eshu host; it has no user interface.
- Don't put a Vault token in config.
  Config with a token key is rejected; use `token_env` instead.

## How Eshu runs it

The host runs one claim per process invocation.
With no arguments (or `--sdk-stdio`) the binary reads one
`collector-sdk/v1alpha1` request from stdin and writes one result to
stdout. The host owns claims and commits; this binary never commits
facts itself.

To install the binary and embedded manifest into a component
directory, run `collector seed --dest DIR --image-ref <ref@sha256:...>`.
`manifest.yaml` carries a digest-pinned GHCR reference (updated to the
published release digest after tagging) and `seed` stamps an override
digest into `DIR/manifest.yaml` when `--image-ref` is supplied.

## Required permissions and least-privilege Vault policy

Provide a short-lived, read-only Vault token via the environment
variable named by `token_env` (never inline in config). The client
issues only `GET` and `LIST` metadata requests and never reads
secret data-plane paths or writes to Vault.

```mermaid
flowchart LR
    Env["token_env"] --> C["Collector"]
    C -->|"GET sys/auth (root probe)"| Auth{"200 OK?"}
    Auth -->|"401/403"| Fail["auth_denied (terminal)"]
    Auth -->|"yes"| Meta["Read metadata families"]
    Meta -->|"403 on family"| Warn["coverage_warning"]
    Meta -->|"ok"| Out["Emit facts"]
```

Minimum policy scoped to the metadata endpoints the client reads
(replace `<mount>` placeholders with the mounts you want to collect):

```hcl
# Auth and secret-engine mount inventory
path "sys/auth"   { capabilities = ["read"] }
path "sys/mounts" { capabilities = ["read"] }

# ACL policies (body is parsed into metadata rules and hashed, never emitted raw)
path "sys/policies/acl"   { capabilities = ["list"] }
path "sys/policies/acl/+" { capabilities = ["read"] }

# Auth roles (kubernetes, aws, gcp, approle, jwt, oidc mounts)
path "auth/<mount>/role"   { capabilities = ["list"] }
path "auth/<mount>/role/+" { capabilities = ["read"] }

# Identity entities, aliases, and groups
path "identity/entity/id"         { capabilities = ["list"] }
path "identity/entity/id/+"       { capabilities = ["read"] }
path "identity/entity-alias/id"   { capabilities = ["list"] }
path "identity/entity-alias/id/+" { capabilities = ["read"] }
path "identity/group/id"          { capabilities = ["list"] }
path "identity/group/id/+"        { capabilities = ["read"] }

# KV v2 metadata only — never grant read on <kv-mount>/data/*
path "<kv-mount>/metadata"   { capabilities = ["list"] }
path "<kv-mount>/metadata/*" { capabilities = ["read", "list"] }

# Engine role and key names only (list-only)
path "<pki-mount>/roles"      { capabilities = ["list"] }
path "<database-mount>/roles" { capabilities = ["list"] }
path "<transit-mount>/keys"   { capabilities = ["list"] }

# Optional: child namespace discovery (only when discover_namespaces is true)
path "sys/namespaces" { capabilities = ["list"] }
```

- **No secret data-plane access:** Never grant `<kv-mount>/data/*` or
  credential-issuing paths. In code (`client_guard.go`), the client
  refuses KV `/data/` paths, AppRole `role-id`/`secret-id`, dynamic
  and static `creds`, Transit `export`, `cubbyhole/*`,
  `auth/token/*`, `sys/wrapping/*`, `sys/leases/*`, `sys/raw/*`, and
  `sys/storage/*`, and never follows HTTP redirects.
- **Scoped degradation:** `sys/auth` in the target namespace is the
  root auth probe (a `401` or `403` fails the claim as `auth_denied`).
  A `403` on any other path records a `secrets_iam_coverage_warning`
  (`permission_denied`) and continues, so you can restrict the policy
  to a subset of mounts or families.

See [Deployment and Configuration](docs/deployment.md#credentials-and-least-privilege)
for token handling, redaction (`ESHU_VAULT_LIVE_REDACTION_KEY`), and
target options.

## Environment variables

| Variable | Required | Default | What it does |
|---|---|---|---|
| `ESHU_VAULT_LIVE_REDACTION_KEY` | Yes | None | Key material for HMAC name and path fingerprints |
| `COLLECTOR_IMAGE_REF` | For `collector seed` without `--image-ref` | Unset | Digest-pinned image reference stamped into the seeded `manifest.yaml` |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | No | Unset (disabled) | OTLP endpoint for bounded non-fatal span export (read by `eshu-sdk/otel`) |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | No | `grpc` | OTLP transport (`grpc` or `http/protobuf`; read by `eshu-sdk/otel`) |
| `OTEL_EXPORTER_OTLP_INSECURE` | No | `false` | Disable TLS on bare `host:port` OTLP endpoints (read by `eshu-sdk/otel`) |
| `TRACEPARENT` | No | Unset | W3C `traceparent` fallback when request `trace_context` is absent (read by `eshu-sdk/otel`) |
| `TRACESTATE` | No | Unset | W3C `tracestate` fallback when request `trace_context` is absent (read by `eshu-sdk/otel`) |

In addition, each target in claim config names a `token_env` variable that
supplies the read-only Vault token at claim time.

## Documentation

Start at [docs/deployment.md](docs/deployment.md) for everything in one
place, or go back to the
[central Eshu documentation](https://github.com/eshu-hq/eshu/blob/main/docs/public/index.md)
for platform architecture, deployment, and query guides.

| Page | What you'll find there |
|---|---|
| [Deployment guide](docs/deployment.md) | Quickstart, install, config, facts, scope cursor, troubleshooting, and release |
| [Telemetry reference](docs/reference/telemetry.md) | Emitted metrics, spans, canonical `stderr` log keys, redaction, and OTEL env vars |
| [Example config](config.example.yaml) | Sanitized activation config matching `ParseSettings` |
| [Contributing](CONTRIBUTING.md) | Local `make ci` checks, CI lanes, and repo rules |

## Related repos

- [eshu](https://github.com/eshu-hq/eshu), Eshu core
- [eshu-sdk](https://github.com/eshu-hq/eshu-sdk), collector and fact-schema contracts
- [eshu-deploy](https://github.com/eshu-hq/eshu-deploy), deployment charts and activations
- [Central Eshu docs](https://github.com/eshu-hq/eshu/blob/main/docs/public/index.md), [Start Here](https://github.com/eshu-hq/eshu/blob/main/docs/public/start-here.md), [Collector and Reducer Readiness](https://github.com/eshu-hq/eshu/blob/main/docs/public/reference/collector-reducer-readiness.md), and the [Repository Map](https://github.com/eshu-hq/eshu/blob/main/REPOSITORIES.md).

## Development

Run `make ci` to check a change the way CI does. To verify the committed
producer contract fixture and digest pin directly against `manifest.yaml` and
the pinned `factschema/fixturepack` JSON Schemas, run:

```bash
go test -v -count=1 -run TestProducerFixtureConformance ./...
```

## Contributing, security, and license

See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a change.
To report a security vulnerability, use [GitHub Private Vulnerability Reporting](https://github.com/eshu-hq/eshu/security/advisories/new) and follow the org [SECURITY.md](https://github.com/eshu-hq/.github/blob/main/SECURITY.md) policy.
Licensed under MIT; see [LICENSE](LICENSE).
