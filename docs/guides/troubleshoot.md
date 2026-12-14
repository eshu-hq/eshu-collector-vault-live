# Troubleshoot

Start with the symptom you have. Most of these end at a config
value, so keep [Configuration](../reference/configuration.md) open
in another tab.

- `config_failure` events? Check for the usual suspects: a
  duplicate cluster-plus-namespace target, a forbidden key such as
  a literal `token`, or an empty env var behind `token_env`.
- `unknown_scope` events? The claim doesn't match any configured
  target. Claims for any other collector kind or source system
  are rejected too.
- Coverage warnings in the facts? One metadata family couldn't be
  read fully. The rest still emitted; `error_class` says why (see
  [Facts](../reference/facts.md#coverage-warnings)). For
  `permission_denied`, check that the token can list and read the
  family named by `resource_scope`.
- `auth_denied` failures? The token is invalid, or it can't read
  `sys/auth` in the target namespace. Fix the token or its policy;
  the claim won't retry on its own.
- Non-retryable failure naming `namespace not found`? The target's
  `namespace` doesn't exist on that Vault. Use `root` or leave it
  empty for the root namespace; child namespaces are paths like
  `team-a`, never `root/team-a`.
- Retryable failures? Vault throttled (429) or errored (5xx), or the
  connection failed. The host retries after `Retry-After` or the
  60-second default.
- Roles with no `bound_service_account_join_keys`? Set
  `kubernetes_cluster_id` (or `kubernetes_cluster_ids` per mount) on
  the target. Wildcard selectors never produce join keys.
- Non-zero exit with no claim served? That's transport, not
  collection: oversize request, expired deadline, malformed JSON,
  foreign claim kind, or a usage error.

## Still stuck?

Re-read the failure flow in
[Diagrams](../diagrams/README.md#3-when-something-goes-wrong) and
check which branch your run took. If the result looks complete but
wrong, compare it against [Facts](../reference/facts.md) before
suspecting the source.
