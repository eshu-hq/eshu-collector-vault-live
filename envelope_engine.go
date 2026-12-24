// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"fmt"
	"strings"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	sdkidentity "github.com/eshu-hq/eshu-sdk/factschema/identity"

	"github.com/eshu-hq/eshu-collector-vault-live/document"
)

// NewACLPolicyFact builds a vault_acl_policy source fact: the policy name,
// the content-hash fingerprint, and the parsed rule summaries. The raw policy
// body and every parameter value stay out of the payload.
func NewACLPolicyFact(ctx EnvelopeContext, p ACLPolicy, sourceURI string) (sdk.Fact, error) {
	if err := validateEnvelopeContext(ctx); err != nil {
		return sdk.Fact{}, err
	}
	policyKey, err := ctx.policyJoinKey(p.PolicyName)
	if err != nil {
		return sdk.Fact{}, err
	}
	stableKey := sdkidentity.StableID(document.KindACLPolicy, map[string]any{
		"policy_join_key":  policyKey,
		"vault_cluster_id": strings.TrimSpace(ctx.VaultClusterID),
	})
	payload := vaultBasePayload(ctx)
	payload["policy_join_key"] = policyKey
	payload["policy_name_fingerprint"] = ctx.fingerprintValue("policy_name", p.PolicyName)
	payload["policy_hash_fingerprint"] = ctx.fingerprintValue("policy_hash", p.PolicyHash)
	payload["rules"] = ctx.policyRulePayloads(p.Rules)
	payload["rule_count"] = len(p.Rules)
	payload["policy_name"] = strings.TrimSpace(p.PolicyName)
	ctx.setNamespace(payload)
	return vaultFact(ctx, document.KindACLPolicy, stableKey, sourceURI, payload), nil
}

// NewKVMetadataFact builds a vault_kv_metadata source fact from KV v2
// metadata. It carries the plaintext mount and secret path plus version
// counters and custom-metadata key NAMES; secret data and custom-metadata
// values are never read.
func NewKVMetadataFact(ctx EnvelopeContext, m KVMetadata, sourceURI string) (sdk.Fact, error) {
	if err := validateEnvelopeContext(ctx); err != nil {
		return sdk.Fact{}, err
	}
	mountKey, err := ctx.mountJoinKey(m.MountPath)
	if err != nil {
		return sdk.Fact{}, err
	}
	pathFingerprint := ctx.fingerprintPath(m.Path)
	if pathFingerprint == "" {
		return sdk.Fact{}, fmt.Errorf("vault kv metadata observation requires path")
	}
	stableKey := sdkidentity.StableID(document.KindKVMetadata, map[string]any{
		"kv_path_fingerprint": pathFingerprint,
		"mount_join_key":      mountKey,
		"vault_cluster_id":    strings.TrimSpace(ctx.VaultClusterID),
	})
	payload := vaultBasePayload(ctx)
	payload["mount_join_key"] = mountKey
	payload["mount_path_fingerprint"] = ctx.fingerprintMountPath(m.MountPath)
	payload["kv_path_fingerprint"] = pathFingerprint
	payload["path_depth"] = vaultPathDepth(m.Path)
	payload["current_version"] = m.CurrentVersion
	payload["oldest_version"] = m.OldestVersion
	payload["max_versions"] = m.MaxVersions
	payload["cas_required"] = m.CASRequired
	payload["delete_version_after_seconds"] = m.DeleteVersionAfterSecs
	payload["custom_metadata_key_count"] = len(normalizeKeyList(m.CustomMetadataKeys))
	payload["custom_metadata_key_fingerprints"] = ctx.fingerprintValues("custom_metadata_key", m.CustomMetadataKeys)
	payload["mount_path"] = strings.TrimSpace(m.MountPath)
	payload["kv_path"] = strings.TrimSpace(m.Path)
	ctx.setNamespace(payload)
	setStrings(payload, "custom_metadata_keys", m.CustomMetadataKeys)
	return vaultFact(ctx, document.KindKVMetadata, stableKey, sourceURI, payload), nil
}

// NewSecretEngineMountFact builds a vault_secret_engine_mount source fact. It
// carries the plaintext mount path, engine type and version, accessor, the
// screened description, and configured role or key NAMES.
func NewSecretEngineMountFact(ctx EnvelopeContext, m SecretEngineMount, sourceURI string) (sdk.Fact, error) {
	if err := validateEnvelopeContext(ctx); err != nil {
		return sdk.Fact{}, err
	}
	mountKey, err := ctx.mountJoinKey(m.MountPath)
	if err != nil {
		return sdk.Fact{}, err
	}
	mountType := strings.TrimSpace(m.MountType)
	if mountType == "" {
		return sdk.Fact{}, fmt.Errorf("vault secret engine mount observation requires mount_type")
	}
	stableKey := sdkidentity.StableID(document.KindSecretEngineMount, map[string]any{
		"mount_join_key":   mountKey,
		"vault_cluster_id": strings.TrimSpace(ctx.VaultClusterID),
	})
	payload := vaultBasePayload(ctx)
	payload["mount_join_key"] = mountKey
	payload["mount_path_fingerprint"] = ctx.fingerprintMountPath(m.MountPath)
	payload["mount_path_depth"] = vaultPathDepth(m.MountPath)
	payload["mount_accessor_fingerprint"] = ctx.fingerprintValue("mount_accessor", m.MountAccessor)
	payload["mount_type"] = mountType
	payload["kv_version"] = strings.TrimSpace(m.KVVersion)
	payload["local"] = m.Local
	payload["default_lease_ttl_seconds"] = m.DefaultLeaseTTLSeconds
	payload["max_lease_ttl_seconds"] = m.MaxLeaseTTLSeconds
	payload["mount_path"] = strings.TrimSpace(m.MountPath)
	payload["engine_type"] = mountType
	setString(payload, "engine_version", m.EngineVersion)
	ctx.setNamespace(payload)
	setString(payload, "accessor", m.MountAccessor)
	if description, ok := screenDescription(m.Description); ok {
		payload["description"] = description
	}
	setStrings(payload, "configured_roles", m.ConfiguredRoles)
	return vaultFact(ctx, document.KindSecretEngineMount, stableKey, sourceURI, payload), nil
}

// NewCoverageWarningFact builds a secrets_iam_coverage_warning fact for a
// partial family read with the generic list_failed class.
func NewCoverageWarningFact(ctx EnvelopeContext, resourceScope string, sourceURI string) (sdk.Fact, error) {
	return NewCoverageGapFact(ctx, resourceScope, gapListFailed, sourceURI)
}

// NewCoverageGapFact builds a secrets_iam_coverage_warning fact for one
// coverage gap: a family (resource_scope) and a bounded error class such as
// permission_denied or truncated_recursion_depth. The raw Vault error never
// reaches the payload: only the bounded labels are recorded.
func NewCoverageGapFact(ctx EnvelopeContext, resourceScope, errorClass, sourceURI string) (sdk.Fact, error) {
	if err := validateEnvelopeContext(ctx); err != nil {
		return sdk.Fact{}, err
	}
	resourceScope = strings.TrimSpace(resourceScope)
	if resourceScope == "" {
		return sdk.Fact{}, fmt.Errorf("vault coverage warning requires resource_scope")
	}
	errorClass = firstNonBlank(errorClass, gapListFailed)
	identity := map[string]any{
		"generation":       strings.TrimSpace(ctx.GenerationID),
		"resource_scope":   resourceScope,
		"source_state":     "partial",
		"vault_cluster_id": strings.TrimSpace(ctx.VaultClusterID),
		"warning_kind":     "partial_family",
	}
	// A root-namespace list_failed gap keeps the original identity
	// byte-identical. Other classes and non-root namespaces add their own
	// identity fields so two gaps in one generation never share a stable key.
	if errorClass != gapListFailed {
		identity["error_class"] = errorClass
	}
	if namespace := ctx.namespace(); namespace != "" {
		identity["namespace_fingerprint"] = ctx.fingerprintValue("namespace", namespace)
	}
	stableKey := sdkidentity.StableID(document.KindCoverageWarning, identity)
	payload := vaultBasePayload(ctx)
	payload["warning_kind"] = "partial_family"
	payload["source_state"] = "partial"
	payload["resource_scope"] = resourceScope
	payload["error_class"] = errorClass
	payload["message_present"] = false
	payload["message_fingerprint"] = ctx.fingerprintValue("warning_message", "")
	payload["attribute_count"] = 0
	payload["attribute_key_fingerprints"] = ctx.fingerprintValues("attribute_key", nil)
	return vaultFact(ctx, document.KindCoverageWarning, stableKey, sourceURI, payload), nil
}
