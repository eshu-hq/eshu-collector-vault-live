// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"fmt"
	"reflect"
	"testing"

	sdkidentity "github.com/eshu-hq/eshu-sdk/factschema/identity"
)

// TestFactBuildersEmitPlaintextStructure pins the rc.25 plaintext fields next
// to the existing join keys and fingerprints.
func TestFactBuildersEmitPlaintextStructure(t *testing.T) {
	t.Parallel()

	ctx := parityContext(mustTestKey(t))
	role, err := NewAuthRoleFact(ctx, AuthRole{
		MountPath: "kubernetes/", RoleName: " app ", Method: "kubernetes",
		TokenPolicyNames: []string{"b", "a", "a"},
	}, "")
	if err != nil {
		t.Fatal(err)
	}
	if role.Payload["role_name"] != "app" || role.Payload["mount_path"] != "kubernetes/" ||
		role.Payload["namespace"] != "admin" || role.Payload["vault_cluster_id"] != "vault-a" {
		t.Errorf("role plaintext = %v", role.Payload)
	}
	names, _ := role.Payload["policy_names"].([]string)
	keys, _ := role.Payload["token_policy_join_keys"].([]string)
	if !reflect.DeepEqual(names, []string{"a", "b"}) || len(keys) != 2 {
		t.Fatalf("policy_names %v / join keys %v must pair index-for-index", names, keys)
	}
	for i, name := range names {
		if want, _ := ctx.policyJoinKey(name); keys[i] != want {
			t.Errorf("join key %d does not pair with policy %q", i, name)
		}
	}
	if _, ok := role.Payload["bound_service_account_join_keys"]; ok {
		t.Error("join keys emitted without a kubernetes cluster id")
	}

	group, err := NewIdentityGroupFact(ctx, IdentityGroup{GroupID: "g1", GroupName: "ops@example.com", GroupType: "External"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := group.Payload["group_name"]; ok || group.Payload["group_type"] != "external" {
		t.Errorf("group payload = %v", group.Payload)
	}
	if _, ok := group.Payload["policy_join_keys"]; ok {
		t.Error("policy_join_keys emitted for a group with no policies")
	}
	if _, err := NewIdentityGroupFact(ctx, IdentityGroup{GroupName: "x"}, ""); err == nil {
		t.Error("group without id accepted; group_join_key must never be blank")
	}
	bad := ctx
	bad.Key = redactionKey{}
	if _, err := NewIdentityGroupFact(bad, IdentityGroup{GroupID: "g"}, ""); err == nil {
		t.Error("group built without a redaction key")
	}

	root := ctx
	root.Namespace = "/"
	policy, err := NewACLPolicyFact(root, ACLPolicy{PolicyName: "p"}, "")
	if err != nil || policy.Payload["namespace"] != "" || policy.Payload["policy_name"] != "p" {
		t.Errorf("root-namespace policy = %v, %v", policy.Payload, err)
	}
}

// TestACLPolicyFactBoundsRulesButCountsAll proves the rules array is capped
// while rule_count reports every parsed rule.
func TestACLPolicyFactBoundsRulesButCountsAll(t *testing.T) {
	t.Parallel()

	rules := make([]ACLRule, policyMaxEmittedRules+5)
	for i := range rules {
		rules[i] = ACLRule{Path: fmt.Sprintf("p/%d", i), Capabilities: []string{"read"}}
	}
	fact, err := NewACLPolicyFact(parityContext(mustTestKey(t)), ACLPolicy{PolicyName: "big", Rules: rules}, "")
	if err != nil {
		t.Fatal(err)
	}
	emitted, _ := fact.Payload["rules"].([]map[string]any)
	if len(emitted) != policyMaxEmittedRules || fact.Payload["rule_count"] != len(rules) {
		t.Fatalf("rules = %d rule_count = %v", len(emitted), fact.Payload["rule_count"])
	}
}

// TestCoverageGapFactStableKeys proves distinct gaps in one generation get
// distinct stable keys, while the root list_failed key is unchanged.
func TestCoverageGapFactStableKeys(t *testing.T) {
	t.Parallel()

	ctx := parityContext(mustTestKey(t))
	root := ctx
	root.Namespace = ""
	legacy, err := NewCoverageWarningFact(root, "kv_metadata", "")
	if err != nil {
		t.Fatal(err)
	}
	if want := sdkidentity.StableID("secrets_iam_coverage_warning", map[string]any{
		"generation": root.GenerationID, "resource_scope": "kv_metadata", "source_state": "partial",
		"vault_cluster_id": "vault-a", "warning_kind": "partial_family",
	}); legacy.StableKey != want {
		t.Errorf("root list_failed stable key changed: %q vs %q", legacy.StableKey, want)
	}
	seen := map[string]string{legacy.StableKey: "legacy"}
	for _, tc := range []struct{ ns, class string }{
		{"", gapPermissionDenied}, {"", gapTruncatedPathLimit}, {"admin", gapListFailed}, {"admin/team", gapListFailed},
	} {
		c := ctx
		c.Namespace = tc.ns
		fact, err := NewCoverageGapFact(c, "kv_metadata", tc.class, "")
		if err != nil {
			t.Fatal(err)
		}
		if fact.Payload["error_class"] != tc.class {
			t.Errorf("error_class = %v, want %s", fact.Payload["error_class"], tc.class)
		}
		label := tc.ns + "/" + tc.class
		if prev, dup := seen[fact.StableKey]; dup {
			t.Errorf("%s shares a stable key with %s", label, prev)
		}
		seen[fact.StableKey] = label
	}
	if fact, _ := NewCoverageGapFact(ctx, "kv_metadata", "", ""); fact.Payload["error_class"] != gapListFailed {
		t.Errorf("blank class = %v, want list_failed", fact.Payload["error_class"])
	}
}
