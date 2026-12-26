// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"fmt"
	"strings"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	sdkredact "github.com/eshu-hq/eshu-sdk/collector/redact"
	sdkidentity "github.com/eshu-hq/eshu-sdk/factschema/identity"

	"github.com/eshu-hq/eshu-collector-vault-live/document"
)

const (
	// providerVault identifies Vault metadata source evidence.
	providerVault = "vault"
	// redactionPolicyVersion identifies the redaction contract for emitted
	// fingerprints.
	redactionPolicyVersion = "secrets_iam_posture_v1"
	// policyMaxEmittedRules bounds the rules array of one vault_acl_policy
	// fact; rule_count still reports every parsed rule.
	policyMaxEmittedRules = 512
)

// EnvelopeContext carries source scope, generation, and claim fields for one
// Vault observation. The redaction key is command-local and never serialized.
type EnvelopeContext struct {
	VaultClusterID      string
	Namespace           string
	ScopeID             string
	GenerationID        string
	CollectorInstanceID string
	FencingToken        int64
	ObservedAt          time.Time
	SourceURI           string
	SourceSystem        string
	Key                 redactionKey
}

func validateEnvelopeContext(ctx EnvelopeContext) error {
	switch {
	case strings.TrimSpace(ctx.VaultClusterID) == "":
		return fmt.Errorf("vault observation requires vault_cluster_id")
	case strings.TrimSpace(ctx.ScopeID) == "":
		return fmt.Errorf("vault observation requires scope_id")
	case strings.TrimSpace(ctx.GenerationID) == "":
		return fmt.Errorf("vault observation requires generation_id")
	case strings.TrimSpace(ctx.CollectorInstanceID) == "":
		return fmt.Errorf("vault observation requires collector_instance_id")
	case ctx.FencingToken <= 0:
		return fmt.Errorf("vault observation fencing_token must be positive")
	case ctx.Key.IsZero():
		return fmt.Errorf("vault observation requires redaction key")
	default:
		return nil
	}
}

func vaultBasePayload(ctx EnvelopeContext) map[string]any {
	return map[string]any{
		"vault_cluster_id":         strings.TrimSpace(ctx.VaultClusterID),
		"namespace_fingerprint":    ctx.fingerprintValue("namespace", ctx.namespace()),
		"namespace_depth":          vaultPathDepth(ctx.namespace()),
		"provider":                 providerVault,
		"collector_instance_id":    strings.TrimSpace(ctx.CollectorInstanceID),
		"redaction_policy_version": redactionPolicyVersion,
	}
}

// fingerprintValue returns the keyed HMAC fingerprint for one raw value, or ""
// when the value is blank.
func (ctx EnvelopeContext) fingerprintValue(kind, value string) string {
	if strings.TrimSpace(value) == "" {
		return ""
	}
	return ctx.fingerprintParts(kind, value)
}

// fingerprintParts fingerprints the trimmed parts under a keyed "vault_metadata"
// reason, byte-identical to the in-tree lane for the same key and inputs.
func (ctx EnvelopeContext) fingerprintParts(kind string, parts ...string) string {
	normalized := make([]string, 0, len(parts))
	for _, part := range parts {
		normalized = append(normalized, strings.TrimSpace(part))
	}
	rawIdentity := sdkidentity.StableID("SecretsIAMVaultFingerprint", map[string]any{
		"kind":  strings.TrimSpace(kind),
		"parts": normalized,
	})
	return sdkredact.String(rawIdentity, "vault_metadata", strings.TrimSpace(kind), ctx.Key).Marker
}

func (ctx EnvelopeContext) fingerprintPath(path string) string {
	return ctx.fingerprintValue("path", canonicalVaultPath(path))
}

func (ctx EnvelopeContext) fingerprintMountPath(path string) string {
	return ctx.fingerprintValue("mount_path", canonicalVaultPath(path))
}

func (ctx EnvelopeContext) fingerprintValues(kind string, values []string) []string {
	values = normalizeKeyList(values)
	output := make([]string, 0, len(values))
	for _, value := range values {
		output = append(output, ctx.fingerprintValue(kind, value))
	}
	return output
}

func (ctx EnvelopeContext) mountJoinKey(mountPath string) (string, error) {
	mountPath = canonicalVaultPath(mountPath)
	if mountPath == "" {
		return "", fmt.Errorf("vault mount join requires mount_path")
	}
	return ctx.fingerprintParts("mount_join", ctx.VaultClusterID, ctx.namespace(), mountPath), nil
}

func (ctx EnvelopeContext) roleJoinKey(mountPath, roleName string) (string, error) {
	mountKey, err := ctx.mountJoinKey(mountPath)
	if err != nil {
		return "", err
	}
	roleName = strings.TrimSpace(roleName)
	if roleName == "" {
		return "", fmt.Errorf("vault role join requires role_name")
	}
	return ctx.fingerprintParts("auth_role_join", mountKey, roleName), nil
}

func (ctx EnvelopeContext) policyJoinKey(policyName string) (string, error) {
	policyName = strings.TrimSpace(policyName)
	if policyName == "" {
		return "", fmt.Errorf("vault policy join requires policy_name")
	}
	return ctx.fingerprintParts("policy_join", ctx.VaultClusterID, ctx.namespace(), policyName), nil
}

func (ctx EnvelopeContext) policyJoinKeys(policyNames []string) []string {
	policyNames = normalizeKeyList(policyNames)
	output := make([]string, 0, len(policyNames))
	for _, policyName := range policyNames {
		key, err := ctx.policyJoinKey(policyName)
		if err == nil {
			output = append(output, key)
		}
	}
	return output
}

func (ctx EnvelopeContext) groupJoinKey(groupID string) (string, error) {
	groupID = strings.TrimSpace(groupID)
	if groupID == "" {
		return "", fmt.Errorf("vault identity group join requires group_id")
	}
	return ctx.fingerprintParts("group_join", ctx.VaultClusterID, ctx.namespace(), groupID), nil
}

func (ctx EnvelopeContext) entityJoinKey(entityID string) (string, error) {
	entityID = strings.TrimSpace(entityID)
	if entityID == "" {
		return "", fmt.Errorf("vault identity entity join requires entity_id")
	}
	return ctx.fingerprintParts("entity_join", ctx.VaultClusterID, ctx.namespace(), entityID), nil
}

// boundServiceAccountJoinKeys returns the cross-lane IAM-Vault join anchors
// for exact (non-wildcard) selectors, or nil when no anchor applies.
func (ctx EnvelopeContext) boundServiceAccountJoinKeys(kubernetesClusterID string, namespaces, names []string) []string {
	kubernetesClusterID = strings.TrimSpace(kubernetesClusterID)
	if hasWildcard(namespaces) || hasWildcard(names) {
		return nil
	}
	namespaces = exactSelectorValues(namespaces)
	names = exactSelectorValues(names)
	if kubernetesClusterID == "" || len(namespaces) == 0 || len(names) == 0 {
		return nil
	}
	joinKeys := make([]string, 0, len(namespaces)*len(names))
	for _, namespace := range namespaces {
		for _, name := range names {
			joinKeys = append(joinKeys, k8sJoinKey(kubernetesClusterID, namespace, name))
		}
	}
	return normalizeKeyList(joinKeys)
}

// policyRulePayloads maps parsed ACL rules to payload entries, keeping at
// most policyMaxEmittedRules (rule_count still reports the full count). Each
// entry carries the plaintext path pattern next to its fingerprint, the
// capabilities, whether denied_parameters is set, and the allowed parameter
// NAMES; parameter values never reach a payload.
func (ctx EnvelopeContext) policyRulePayloads(rules []ACLRule) []map[string]any {
	if len(rules) == 0 {
		return []map[string]any{}
	}
	if len(rules) > policyMaxEmittedRules {
		rules = rules[:policyMaxEmittedRules]
	}
	output := make([]map[string]any, 0, len(rules))
	for _, rule := range rules {
		entry := map[string]any{
			"path_fingerprint":          ctx.fingerprintPath(rule.Path),
			"path_depth":                vaultPathDepth(rule.Path),
			"capabilities":              normalizeActionList(rule.Capabilities),
			"denied_parameters_present": rule.DeniedParametersPresent,
		}
		if path := strings.TrimSpace(rule.Path); path != "" {
			entry["path"] = path
		}
		if keys := normalizeKeyList(rule.AllowedParameterKeys); len(keys) > 0 {
			entry["allowed_parameters_keys"] = keys
		}
		output = append(output, entry)
	}
	return output
}

// setString sets payload[key] to the trimmed value when it is non-blank, so
// optional plaintext fields are omitted rather than emitted empty.
func setString(payload map[string]any, key, value string) {
	if trimmed := strings.TrimSpace(value); trimmed != "" {
		payload[key] = trimmed
	}
}

// setStrings sets payload[key] to the normalized list when it is non-empty.
func setStrings(payload map[string]any, key string, values []string) {
	if normalized := normalizeKeyList(values); len(normalized) > 0 {
		payload[key] = normalized
	}
}

// setNamespace records the plaintext Vault namespace path; every spelling of
// the root namespace is the empty string.
func (ctx EnvelopeContext) setNamespace(payload map[string]any) {
	payload["namespace"] = ctx.namespace()
}

// namespace returns the canonical namespace path used by every namespace
// field and join key, so "root", "/", and "" share root semantics.
func (ctx EnvelopeContext) namespace() string {
	return canonicalNamespace(ctx.Namespace)
}

func vaultFact(
	ctx EnvelopeContext,
	factKind string,
	stableKey string,
	sourceURI string,
	payload map[string]any,
) sdk.Fact {
	sourceSystem := strings.TrimSpace(ctx.SourceSystem)
	if sourceSystem == "" {
		sourceSystem = CollectorKind
	}
	observedAt := ctx.ObservedAt
	if observedAt.IsZero() {
		observedAt = time.Now().UTC()
	}
	return sdk.Fact{
		Kind:             factKind,
		SchemaVersion:    document.VaultLiveSchemaVersionV1,
		StableKey:        stableKey,
		SourceConfidence: sdk.SourceConfidenceReported,
		ObservedAt:       observedAt.UTC(),
		Payload:          payload,
		SourceRef: sdk.SourceRef{
			SourceSystem: sourceSystem,
			ScopeID:      ctx.ScopeID,
			GenerationID: ctx.GenerationID,
			FactKey:      stableKey,
			URI:          sanitizeVaultSourceURI(firstNonBlank(sourceURI, ctx.SourceURI)),
			RecordID:     stableKey,
		},
	}
}

func firstNonBlank(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
