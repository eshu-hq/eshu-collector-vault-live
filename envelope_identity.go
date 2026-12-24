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

// NewIdentityEntityFact builds a vault_identity_entity source fact. The entity
// name is emitted in plaintext only when it is not email-shaped; entity
// metadata values are never carried.
func NewIdentityEntityFact(ctx EnvelopeContext, e IdentityEntity, sourceURI string) (sdk.Fact, error) {
	if err := validateEnvelopeContext(ctx); err != nil {
		return sdk.Fact{}, err
	}
	entityKey, err := ctx.entityJoinKey(e.EntityID)
	if err != nil {
		return sdk.Fact{}, err
	}
	stableKey := sdkidentity.StableID(document.KindIdentityEntity, map[string]any{
		"entity_join_key":  entityKey,
		"vault_cluster_id": strings.TrimSpace(ctx.VaultClusterID),
	})
	payload := vaultBasePayload(ctx)
	payload["entity_join_key"] = entityKey
	payload["entity_id_fingerprint"] = ctx.fingerprintValue("entity_id", e.EntityID)
	payload["entity_name_fingerprint"] = ctx.fingerprintValue("entity_name", e.EntityName)
	payload["alias_count"] = e.AliasCount
	payload["group_count"] = e.GroupCount
	payload["disabled"] = e.Disabled
	payload["entity_id"] = strings.TrimSpace(e.EntityID)
	if name, ok := plaintextIdentityName(e.EntityName); ok {
		payload["entity_name"] = name
	}
	ctx.setNamespace(payload)
	setStrings(payload, "policy_names", e.PolicyNames)
	setStrings(payload, "group_ids", e.GroupIDs)
	return vaultFact(ctx, document.KindIdentityEntity, stableKey, sourceURI, payload), nil
}

// NewIdentityAliasFact builds a vault_identity_alias source fact. The alias
// name is emitted in plaintext only when it is not email-shaped.
func NewIdentityAliasFact(ctx EnvelopeContext, a IdentityAlias, sourceURI string) (sdk.Fact, error) {
	if err := validateEnvelopeContext(ctx); err != nil {
		return sdk.Fact{}, err
	}
	aliasID := strings.TrimSpace(a.AliasID)
	if aliasID == "" {
		return sdk.Fact{}, fmt.Errorf("vault identity alias observation requires alias_id")
	}
	mountKey, err := ctx.mountJoinKey(a.MountPath)
	if err != nil {
		return sdk.Fact{}, err
	}
	entityKey, err := ctx.entityJoinKey(a.EntityID)
	if err != nil {
		return sdk.Fact{}, err
	}
	stableKey := sdkidentity.StableID(document.KindIdentityAlias, map[string]any{
		"alias_id":         ctx.fingerprintValue("alias_id", aliasID),
		"vault_cluster_id": strings.TrimSpace(ctx.VaultClusterID),
	})
	payload := vaultBasePayload(ctx)
	payload["alias_id_fingerprint"] = ctx.fingerprintValue("alias_id", aliasID)
	payload["alias_name_fingerprint"] = ctx.fingerprintValue("alias_name", a.AliasName)
	payload["entity_join_key"] = entityKey
	payload["mount_join_key"] = mountKey
	payload["mount_accessor_fingerprint"] = ctx.fingerprintValue("mount_accessor", a.MountAccessor)
	if name, ok := plaintextIdentityName(a.AliasName); ok {
		payload["alias_name"] = name
	}
	setString(payload, "mount_accessor", a.MountAccessor)
	payload["mount_path"] = strings.TrimSpace(a.MountPath)
	ctx.setNamespace(payload)
	return vaultFact(ctx, document.KindIdentityAlias, stableKey, sourceURI, payload), nil
}

// NewIdentityGroupFact builds a vault_identity_group source fact: the group's
// policies, direct members, and external alias. group_join_key is always
// non-blank (a blank group ID is rejected). Group and alias names that are
// email-shaped are not emitted in plaintext.
func NewIdentityGroupFact(ctx EnvelopeContext, g IdentityGroup, sourceURI string) (sdk.Fact, error) {
	if err := validateEnvelopeContext(ctx); err != nil {
		return sdk.Fact{}, err
	}
	groupKey, err := ctx.groupJoinKey(g.GroupID)
	if err != nil {
		return sdk.Fact{}, err
	}
	stableKey := sdkidentity.StableID(document.KindIdentityGroup, map[string]any{
		"group_join_key":   groupKey,
		"vault_cluster_id": strings.TrimSpace(ctx.VaultClusterID),
	})
	payload := vaultBasePayload(ctx)
	payload["group_join_key"] = groupKey
	payload["group_id"] = strings.TrimSpace(g.GroupID)
	if name, ok := plaintextIdentityName(g.GroupName); ok {
		payload["group_name"] = name
	}
	setString(payload, "group_type", strings.ToLower(g.GroupType))
	ctx.setNamespace(payload)
	setStrings(payload, "policy_names", g.PolicyNames)
	if keys := ctx.policyJoinKeys(g.PolicyNames); len(keys) > 0 {
		payload["policy_join_keys"] = keys
	}
	setStrings(payload, "member_entity_ids", g.MemberEntityIDs)
	setStrings(payload, "member_group_ids", g.MemberGroupIDs)
	if name, ok := plaintextIdentityName(g.AliasName); ok {
		payload["alias_name"] = name
	}
	setString(payload, "alias_mount_accessor", g.AliasMountAccessor)
	return vaultFact(ctx, document.KindIdentityGroup, stableKey, sourceURI, payload), nil
}
