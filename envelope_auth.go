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

// NewAuthMountFact builds a vault_auth_mount source fact from metadata. The
// plaintext mount path, namespace, and accessor are structural identifiers;
// the description is emitted only after screenDescription clears it.
func NewAuthMountFact(ctx EnvelopeContext, m AuthMount, sourceURI string) (sdk.Fact, error) {
	if err := validateEnvelopeContext(ctx); err != nil {
		return sdk.Fact{}, err
	}
	mountKey, err := ctx.mountJoinKey(m.Path)
	if err != nil {
		return sdk.Fact{}, err
	}
	authMethod := strings.TrimSpace(m.Method)
	if authMethod == "" {
		return sdk.Fact{}, fmt.Errorf("vault auth mount observation requires auth_method")
	}
	stableKey := sdkidentity.StableID(document.KindAuthMount, map[string]any{
		"mount_join_key":   mountKey,
		"vault_cluster_id": strings.TrimSpace(ctx.VaultClusterID),
	})
	payload := vaultBasePayload(ctx)
	payload["auth_method"] = authMethod
	payload["mount_join_key"] = mountKey
	payload["mount_path_fingerprint"] = ctx.fingerprintMountPath(m.Path)
	payload["mount_path_depth"] = vaultPathDepth(m.Path)
	payload["mount_accessor_fingerprint"] = ctx.fingerprintValue("mount_accessor", m.Accessor)
	payload["local"] = m.Local
	payload["default_lease_ttl_seconds"] = m.DefaultLeaseTTLSeconds
	payload["max_lease_ttl_seconds"] = m.MaxLeaseTTLSeconds
	payload["mount_path"] = strings.TrimSpace(m.Path)
	ctx.setNamespace(payload)
	setString(payload, "accessor", m.Accessor)
	if description, ok := screenDescription(m.Description); ok {
		payload["description"] = description
	}
	return vaultFact(ctx, document.KindAuthMount, stableKey, sourceURI, payload), nil
}

// NewAuthRoleFact builds a vault_auth_role source fact from metadata. It
// carries plaintext role, mount, policy, and binding-selector names next to
// the join keys and fingerprints; it never carries an AppRole role ID or
// secret ID, a token, or a bound-claim value.
func NewAuthRoleFact(ctx EnvelopeContext, r AuthRole, sourceURI string) (sdk.Fact, error) {
	if err := validateEnvelopeContext(ctx); err != nil {
		return sdk.Fact{}, err
	}
	authMethod := strings.TrimSpace(r.Method)
	if authMethod == "" {
		return sdk.Fact{}, fmt.Errorf("vault auth role observation requires auth_method")
	}
	roleKey, err := ctx.roleJoinKey(r.MountPath, r.RoleName)
	if err != nil {
		return sdk.Fact{}, err
	}
	mountKey, err := ctx.mountJoinKey(r.MountPath)
	if err != nil {
		return sdk.Fact{}, err
	}
	policyKeys := ctx.policyJoinKeys(r.TokenPolicyNames)
	joinKeys := ctx.boundServiceAccountJoinKeys(
		r.KubernetesClusterID,
		r.BoundServiceAccountNamespaces,
		r.BoundServiceAccountNames,
	)
	selectorWildcard := hasWildcard(r.BoundServiceAccountNames) ||
		hasWildcard(r.BoundServiceAccountNamespaces)
	stableKey := sdkidentity.StableID(document.KindAuthRole, map[string]any{
		"role_join_key":    roleKey,
		"vault_cluster_id": strings.TrimSpace(ctx.VaultClusterID),
	})
	payload := vaultBasePayload(ctx)
	payload["auth_method"] = authMethod
	payload["mount_join_key"] = mountKey
	payload["role_join_key"] = roleKey
	payload["role_name_fingerprint"] = ctx.fingerprintValue("auth_role", r.RoleName)
	payload["bound_service_account_name_count"] = len(normalizeKeyList(r.BoundServiceAccountNames))
	payload["bound_service_account_namespace_count"] = len(normalizeKeyList(r.BoundServiceAccountNamespaces))
	payload["bound_service_account_name_fingerprints"] = ctx.fingerprintValues("service_account", r.BoundServiceAccountNames)
	payload["bound_service_account_namespace_fingerprints"] = ctx.fingerprintValues("namespace", r.BoundServiceAccountNamespaces)
	if len(joinKeys) > 0 {
		payload["bound_service_account_join_keys"] = joinKeys
	}
	payload["bound_service_account_selector_wildcard"] = selectorWildcard
	payload["token_policy_count"] = len(policyKeys)
	payload["token_policy_join_keys"] = policyKeys
	payload["token_policy_name_fingerprints"] = ctx.fingerprintValues("policy_name", r.TokenPolicyNames)
	payload["token_ttl_seconds"] = r.TokenTTLSeconds
	payload["mount_path"] = strings.TrimSpace(r.MountPath)
	payload["role_name"] = strings.TrimSpace(r.RoleName)
	ctx.setNamespace(payload)
	// policy_names pairs index-for-index with token_policy_join_keys: both
	// are the normalized (trimmed, deduped, sorted) policy name list.
	setStrings(payload, "policy_names", r.TokenPolicyNames)
	setStrings(payload, "bound_service_accounts", r.BoundServiceAccountNames)
	setStrings(payload, "bound_namespaces", r.BoundServiceAccountNamespaces)
	setStrings(payload, "bound_aws_arns", r.BoundAWSARNs)
	setStrings(payload, "bound_gcp_service_accounts", gcpWorkloadIdentities(r.BoundGCPServiceAccounts))
	setStrings(payload, "bound_audiences", r.BoundAudiences)
	setStrings(payload, "bound_claims_keys", r.BoundClaimsKeys)
	setString(payload, "alias_name_source", r.AliasNameSource)
	return vaultFact(ctx, document.KindAuthRole, stableKey, sourceURI, payload), nil
}
