// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package collector is the standalone vault-live collector component
// surface: the claim-serving entrypoint and seed installer plus the
// deployment manifest the Eshu component-extension host consumes, embedded
// for the seed installer.
//
// With no arguments (or --sdk-stdio) cmd/collector serves one claim: it reads
// one collector-sdk/v1alpha1 request from stdin, collects the named Vault
// target over the read-only metadata-only Vault HTTPS API, and writes one
// result to stdout. It dispatches on the claim kind with the in-tree
// go/internal/collector/vaultlive admission rules: foreign collector kinds and
// source systems are rejected, the read-only token resolves from the
// environment (never from the claim config), collection is per-family
// resilient, and a partial scope emits a secrets_iam_coverage_warning fact.
// The claim runner mirrors the SDK command runner and additionally honors the
// host-owned scope cursor (config.host_scope_cursor): a clean scan whose
// content digest matches the stored cursor returns an unchanged result with
// zero facts, while a partial or degraded scan advances the cursor to an
// unconfirmed sentinel so a later clean recovery cannot short-circuit as
// unchanged (see cursor.go).
// With the seed subcommand it writes its own binary and manifest into a
// directory so an init container can install the component without a shell.
//
// Every emitted fact carries Vault metadata only (mounts, roles, policies,
// identity entities, aliases, and groups, KV metadata, engine role names). KV
// secret values are never read: the client refuses KV /data/ reads and every
// credential endpoint (AppRole role-id/secret-id, creds, export, token,
// cubbyhole, wrapping, lease) on the raw and percent-decoded path. It also
// refuses query and fragment delimiters, control characters, empty segments,
// double percent-encoding, and a "metadata" segment not preceded by a real
// KV mount, escapes Vault-returned mount paths, and never follows a
// redirect, so no code path can wire a secret-value read. The root namespace
// (configured as "", "/", or "root") is addressed without an
// X-Vault-Namespace header. Join keys and fingerprints are
// HMAC-keyed with the deployment-scoped redaction key; structural names
// (mount paths, role, policy, and group names, ACL path patterns, KV paths,
// parameter and claim key names) also travel in plaintext per
// factschema/secretsiam/v1 (v0.2.0), with email-shaped identity names
// and credential-shaped descriptions screened out. Metric labels and span
// attributes are closed-set enums only. Claim execution bootstraps
// OpenTelemetry via eshu-sdk/otel (Result.Telemetry metrics, optional OTLP
// spans parented to host W3C trace context, and canonical trace-correlated
// JSON slog on stderr only). The collector gets no Postgres, graph, queue,
// lease, or workflow handle, and it never imports the Eshu core module
// (boundary_test.go enforces this). The host builds the core fact envelope,
// validates the result, and owns claims and commits.
//
// The manifest (manifest.yaml, a ComponentPackage) declares the single
// admitted collector kind (vault_live), the digest-pinned artifact slot, and
// the nine emitted vault fact kinds at their published schema versions.
package collector
