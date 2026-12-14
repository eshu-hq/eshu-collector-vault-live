// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"reflect"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-vault-live/document"
)

// TestCollectHTTPSecretEngines pins engine plaintext fields and the PKI,
// Transit, and database configured role/key names.
func TestCollectHTTPSecretEngines(t *testing.T) {
	t.Parallel()

	stub := newVaultStub(t)
	seedFullVault(stub)
	facts := runFullVaultHandler(t, stub).Facts
	for mount, want := range map[string][]string{
		"pki/":      {"web-server"},
		"transit/":  {"app-key"},
		"database/": {"readonly"},
	} {
		fact := factWith(t, facts, document.KindSecretEngineMount, "mount_path", mount)
		if got := fact.Payload["configured_roles"]; !reflect.DeepEqual(got, want) {
			t.Errorf("%s configured_roles = %v, want %v", mount, got, want)
		}
		if fact.Payload["engine_type"] != fact.Payload["mount_type"] {
			t.Errorf("%s engine_type %v != mount_type %v", mount, fact.Payload["engine_type"], fact.Payload["mount_type"])
		}
	}
	kv := factWith(t, facts, document.KindSecretEngineMount, "mount_path", "secret/")
	if kv.Payload["description"] != "App secrets" || kv.Payload["engine_version"] != "v0.20.0+builtin" ||
		kv.Payload["accessor"] != "kv_1" || kv.Payload["namespace"] != "admin" {
		t.Errorf("kv engine plaintext = %v", kv.Payload)
	}
	if _, ok := kv.Payload["configured_roles"]; ok {
		t.Error("kv engine must not list configured roles")
	}
	meta := factWith(t, facts, document.KindKVMetadata, "kv_path", "app/db")
	if meta.Payload["mount_path"] != "secret/" || !reflect.DeepEqual(meta.Payload["custom_metadata_keys"], []string{"owner"}) ||
		meta.Payload["current_version"] != 2 || meta.Payload["cas_required"] != true {
		t.Errorf("kv metadata plaintext = %v", meta.Payload)
	}
}

// TestCollectHTTPAuthMountDescriptionScreening proves a credential-shaped
// description is dropped while a plain one is kept.
func TestCollectHTTPAuthMountDescriptionScreening(t *testing.T) {
	t.Parallel()

	stub := newVaultStub(t)
	seedFullVault(stub)
	facts := runFullVaultHandler(t, stub).Facts
	primary := factWith(t, facts, document.KindAuthMount, "mount_path", "kubernetes/")
	if primary.Payload["description"] != "Primary cluster" || primary.Payload["accessor"] != "auth_kubernetes_1" {
		t.Errorf("primary mount plaintext = %v", primary.Payload)
	}
	east := factWith(t, facts, document.KindAuthMount, "mount_path", "k8s-east/")
	if _, ok := east.Payload["description"]; ok {
		t.Errorf("credential-shaped description emitted: %v", east.Payload["description"])
	}
}

// TestCollectHTTPPolicies proves parsed rules carry plaintext paths and key
// names, and a malformed policy is emitted without rules plus an explicit
// policy_parse_failed coverage warning.
func TestCollectHTTPPolicies(t *testing.T) {
	t.Parallel()

	stub := newVaultStub(t)
	seedFullVault(stub)
	facts := runFullVaultHandler(t, stub).Facts
	app := factWith(t, facts, document.KindACLPolicy, "policy_name", "app-read")
	rules, ok := app.Payload["rules"].([]map[string]any)
	if !ok || len(rules) != 1 || app.Payload["rule_count"] != 1 {
		t.Fatalf("app-read rules = %#v rule_count = %v", app.Payload["rules"], app.Payload["rule_count"])
	}
	rule := rules[0]
	if rule["path"] != "secret/data/app/*" || !reflect.DeepEqual(rule["capabilities"], []string{"list", "read"}) ||
		!reflect.DeepEqual(rule["allowed_parameters_keys"], []string{"version"}) || rule["denied_parameters_present"] != false {
		t.Errorf("rule = %#v", rule)
	}
	broken := factWith(t, facts, document.KindACLPolicy, "policy_name", "broken")
	if broken.Payload["rule_count"] != 0 {
		t.Errorf("broken policy rule_count = %v", broken.Payload["rule_count"])
	}
	assertGap(t, facts, vaultFamilyACLPolicies, gapPolicyParseFailed)
}

// TestCollectHTTPIdentity proves entity, alias, and group plaintext fields,
// email screening, and a non-blank group_join_key.
func TestCollectHTTPIdentity(t *testing.T) {
	t.Parallel()

	stub := newVaultStub(t)
	seedFullVault(stub)
	facts := runFullVaultHandler(t, stub).Facts
	e1 := factWith(t, facts, document.KindIdentityEntity, "entity_id", "e1")
	if e1.Payload["entity_name"] != "payments-svc" || !reflect.DeepEqual(e1.Payload["policy_names"], []string{"app-read"}) ||
		!reflect.DeepEqual(e1.Payload["group_ids"], []string{"g1"}) {
		t.Errorf("e1 = %v", e1.Payload)
	}
	e2 := factWith(t, facts, document.KindIdentityEntity, "entity_id", "e2")
	if _, ok := e2.Payload["entity_name"]; ok || e2.Payload["entity_name_fingerprint"] == "" {
		t.Errorf("email entity name handling = %v", e2.Payload)
	}
	a2 := factWith(t, facts, document.KindIdentityAlias, "alias_name", "7d1f-sa-uid")
	if a2.Payload["mount_accessor"] != "auth_kubernetes_1" || a2.Payload["mount_path"] != "auth/kubernetes/" {
		t.Errorf("alias plaintext = %v", a2.Payload)
	}
	for _, alias := range factsOfKind(facts, document.KindIdentityAlias) {
		if _, ok := alias.Payload["alias_name"]; !ok && alias.Payload["mount_accessor"] != "auth_oidc_1" {
			t.Errorf("alias name dropped unexpectedly: %v", alias.Payload)
		}
	}
	groups := factsOfKind(facts, document.KindIdentityGroup)
	if len(groups) != 2 {
		t.Fatalf("groups = %d, want 2", len(groups))
	}
	for _, group := range groups {
		if key, _ := group.Payload["group_join_key"].(string); key == "" {
			t.Errorf("blank group_join_key: %v", group.Payload)
		}
	}
	g1 := factWith(t, facts, document.KindIdentityGroup, "group_id", "g1")
	if g1.Payload["group_name"] != "payments-team" || g1.Payload["group_type"] != "internal" ||
		!reflect.DeepEqual(g1.Payload["member_entity_ids"], []string{"e1"}) ||
		!reflect.DeepEqual(g1.Payload["member_group_ids"], []string{"g2"}) {
		t.Errorf("g1 = %v", g1.Payload)
	}
	if keys, _ := g1.Payload["policy_join_keys"].([]string); len(keys) != 1 {
		t.Errorf("g1 policy_join_keys = %v", g1.Payload["policy_join_keys"])
	}
	g2 := factWith(t, facts, document.KindIdentityGroup, "group_id", "g2")
	if g2.Payload["alias_name"] != "Okta Admins" || g2.Payload["alias_mount_accessor"] != "auth_oidc_1" {
		t.Errorf("g2 = %v", g2.Payload)
	}
}

// assertGap fails unless a coverage warning names family and class.
func assertGap(t *testing.T, facts []sdk.Fact, family, class string) {
	t.Helper()
	for _, fact := range factsOfKind(facts, document.KindCoverageWarning) {
		if fact.Payload["resource_scope"] == family && fact.Payload["error_class"] == class {
			return
		}
	}
	t.Fatalf("no coverage warning for %s/%s in %d facts", family, class, len(facts))
}
