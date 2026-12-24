# Facts

You'll learn which auth methods, policies, identities, and secret
engines a Vault cluster has, without ever reading a secret value.

The table below mirrors `spec.emittedFacts` in
[manifest.yaml](../../manifest.yaml); update this table in the same
change as the manifest. That file declares 9 fact kinds, all at
schema version `1.0.0` with `reported` confidence (Vault reported
it). Payload shapes come from `secretsiam/v1` in
`github.com/eshu-hq/eshu-sdk/factschema` `v0.1.0-rc.27`.

| Fact kind | What you get |
|---|---|
| `vault_auth_mount` | One enabled login method (auth mount) |
| `vault_auth_role` | One role under a login method |
| `vault_acl_policy` | One ACL policy: rules for who may do what |
| `vault_identity_entity` | One Vault identity (a who known to Vault) |
| `vault_identity_alias` | One link from a login identity to a Vault identity |
| `vault_identity_group` | One Vault identity group: its policies, members, and external alias |
| `vault_kv_metadata` | Metadata about one key-value secret path, never its value |
| `vault_secret_engine_mount` | One enabled secrets engine |
| `secrets_iam_coverage_warning` | Part of the target could not be read fully |

## What's plaintext and what isn't

Every fact keeps its keyed fingerprints and join keys. Next to them
it now carries structural names in plaintext, so Eshu can show you
what a mount, role, or policy is called:

- Mounts: mount path, namespace, accessor, engine type and version,
  and the mount description once it passes screening.
- Auth roles: role name, mount path, auth method, policy names, and
  binding selectors (Kubernetes service accounts and namespaces, AWS
  ARNs, GCP service accounts, audiences, and bound-claim *names*).
- ACL policies: policy name, rule count, and each rule's path
  pattern, capabilities, whether `denied_parameters` is set, and the
  `allowed_parameters` key *names*.
- KV metadata: mount path, secret path, version counters, and
  custom-metadata key *names*.
- Identity: entity, alias, and group IDs and names, policy names,
  and group membership by ID.
- PKI, Transit, and database engines: role or key *names* from their
  list endpoints.

These never appear in a fact: secret values, KV data keys,
custom-metadata values, policy parameter values, bound-claim values,
tokens, leases, AppRole role IDs or secret IDs, private keys, and
issued credentials. The client refuses KV `/data/` paths and every
credential endpoint (AppRole `role-id` and `secret-id`, `creds`,
`export`, token, cubbyhole, wrapping, and lease paths) before a
request is made, including percent-encoded spellings.

Two screens apply to plaintext names. An entity, alias, or group
name that looks like an email address is left out (its fingerprint
stays). A mount description is dropped whole if it looks like it
holds credential material or an email address, and is otherwise
capped at 256 characters. GCP bindings keep only
`*.gserviceaccount.com` service accounts and the `*` wildcard.

## Kubernetes join keys

`vault_auth_role.bound_service_account_join_keys` joins a Vault role
to the Kubernetes service accounts it trusts. Each key uses the same
derivation as the Kubernetes collector (cluster id, namespace, and
name), so it only works when you tell the collector which cluster
the auth mount verifies against: set `kubernetes_cluster_id`, or
`kubernetes_cluster_ids` per mount. Without one, or with a wildcard
selector, the role emits no join keys.

## Coverage warnings

A `secrets_iam_coverage_warning` says one family is incomplete.
`resource_scope` names the family and `error_class` says why:

| `error_class` | What happened |
|---|---|
| `permission_denied` | The token got a 403 on that family or path |
| `refused_path` | The client refused a path or response: KV data, a credential endpoint, a traversal, a malformed path (query or fragment delimiter, backslash, control character, empty segment, double percent-encoding), a malformed namespace name, or a redirect, which is never followed |
| `namespace_not_found` | Vault answered a child namespace's request with a 404 saying the namespace doesn't exist |
| `truncated_response_body` | A response was over the 8 MiB limit |
| `truncated_recursion_depth` | The KV walk (max depth 32) or namespace walk (max depth 8) hit its depth cap |
| `truncated_path_limit` | The KV walk hit its path cap (50,000 per mount) |
| `truncated_namespace_limit` | Namespace discovery hit its cap (256 per claim) |
| `truncated_role_limit` | An engine listed more than 1,024 role or key names |
| `namespaces_unavailable` | `discover_namespaces` is on but the server has no namespaces |
| `policy_parse_failed` | A policy body didn't parse; it's emitted with no rules |
| `list_failed` | Any other client-side failure for that family |

Throttling (429), server errors (5xx), timeouts, and transport
failures don't produce a warning: they fail the claim as retryable,
so a generation missing data is never reported complete. A 401, or a
403 on the target namespace's `sys/auth` read, fails the claim
terminally as `auth_denied`. A target namespace Vault reports as not
found fails the claim as non-retryable: it's a config error, and an
empty generation would hide it.

New to the words *fact* and *claim*? [Architecture](../architecture/README.md) defines them in plain language.
