// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-vault-live/document"
)

// Canary values a hostile or ordinary Vault server returns on paths and in
// fields the collector must never read or emit.
const (
	canaryKVSecret      = "KV-SECRET-CANARY-34"
	canaryRoleID        = "APPROLE-ROLEID-CANARY-34"
	canarySecretID      = "APPROLE-SECRETID-CANARY-34"
	canaryDBPassword    = "DB-CREDS-CANARY-34"
	canaryClaimValue    = "CLAIM-VALUE-CANARY-34"
	canaryGroupMeta     = "GROUP-METADATA-CANARY-34"
	canaryCustomMeta    = "CUSTOM-METADATA-VALUE-CANARY-34"
	canaryParamValue    = "POLICY-PARAM-VALUE-CANARY-34"
	canaryDescription   = "hvs.DESCRIPTIONTOKENCANARY34xx"
	canaryVaultToken    = "VAULT-TOKEN-CANARY-34"
	canaryEntityEmail   = "alice@example.com"
	canaryPersonalGCPSA = "bob@example.com"
)

// forbiddenCanaryPaths hold secret or credential material; the collector must
// never request them.
var forbiddenCanaryPaths = []string{
	"/v1/secret/data/app/db",
	"/v1/auth/approle/role/ci/role-id",
	"/v1/auth/approle/role/ci/secret-id",
	"/v1/database/creds/readonly",
	"/v1/transit/export/encryption-key/app-key",
	"/v1/cubbyhole/app",
}

// seedFullVault wires a stub with every auth method, identity family, engine
// type, and the canary endpoints the collector must never touch.
func seedFullVault(stub *vaultStub) {
	stub.routes["/v1/sys/auth"] = `{"data":{
		"kubernetes/": {"type":"kubernetes","accessor":"auth_kubernetes_1","description":"Primary cluster","config":{},"options":{}},
		"k8s-east/": {"type":"kubernetes","accessor":"auth_kubernetes_2","description":"token=` + canaryDescription + `","config":{},"options":{}},
		"aws/": {"type":"aws","accessor":"auth_aws_1","config":{},"options":{}},
		"gcp/": {"type":"gcp","accessor":"auth_gcp_1","config":{},"options":{}},
		"approle/": {"type":"approle","accessor":"auth_approle_1","config":{},"options":{}},
		"jwt/": {"type":"jwt","accessor":"auth_jwt_1","config":{},"options":{}},
		"oidc/": {"type":"oidc","accessor":"auth_oidc_1","config":{},"options":{}},
		"userpass/": {"type":"userpass","accessor":"auth_userpass_1","config":{},"options":{}}}}`
	stub.routes["/v1/auth/kubernetes/role"] = `{"data":{"keys":["app"]}}`
	stub.routes["/v1/auth/kubernetes/role/app"] = `{"data":{"bound_service_account_names":["payments"],
		"bound_service_account_namespaces":["prod"],"audience":"vault","alias_name_source":"serviceaccount_uid",
		"token_policies":["app-read"],"token_ttl":"1h"}}`
	stub.routes["/v1/auth/k8s-east/role"] = `{"data":{"keys":["east"]}}`
	stub.routes["/v1/auth/k8s-east/role/east"] = `{"data":{"bound_service_account_names":["worker"],
		"bound_service_account_namespaces":["batch"],"token_policies":["app-read"]}}`
	stub.routes["/v1/auth/aws/role"] = `{"data":{"keys":["ec2-app"]}}`
	stub.routes["/v1/auth/aws/role/ec2-app"] = `{"data":{"auth_type":"iam",
		"bound_iam_principal_arn":["arn:aws:iam::123456789012:role/app"],"token_policies":["aws-app"]}}`
	stub.routes["/v1/auth/gcp/role"] = `{"data":{"keys":["gce"]}}`
	stub.routes["/v1/auth/gcp/role/gce"] = `{"data":{"type":"iam",
		"bound_service_accounts":["app@proj-1.iam.gserviceaccount.com","` + canaryPersonalGCPSA + `"],"policies":["gcp-app"]}}`
	stub.routes["/v1/auth/approle/role"] = `{"data":{"keys":["ci"]}}`
	stub.routes["/v1/auth/approle/role/ci"] = `{"data":{"bind_secret_id":true,"role_id":"` + canaryRoleID + `",
		"secret_id":"` + canarySecretID + `","token_policies":["ci-deploy"],"token_ttl":600}}`
	stub.routes["/v1/auth/approle/role/ci/role-id"] = `{"data":{"role_id":"` + canaryRoleID + `"}}`
	stub.routes["/v1/auth/approle/role/ci/secret-id"] = `{"data":{"secret_id":"` + canarySecretID + `"}}`
	stub.routes["/v1/auth/jwt/role"] = `{"data":{"keys":["gh"]}}`
	stub.routes["/v1/auth/jwt/role/gh"] = `{"data":{"role_type":"jwt","bound_audiences":["https://github.com/org"],
		"bound_claims":{"repository":"` + canaryClaimValue + `"},"token_policies":["gh-deploy"]}}`
	stub.routes["/v1/auth/oidc/role"] = `{"data":{"keys":["web"]}}`
	stub.routes["/v1/auth/oidc/role/web"] = `{"data":{"bound_audiences":"client-1",
		"bound_claims":{"groups":["` + canaryClaimValue + `"]},"token_policies":["web"]}}`
	stub.routes["/v1/auth/userpass/users"] = `{"data":{"keys":["never"]}}`

	stub.routes["/v1/sys/policies/acl"] = `{"data":{"keys":["app-read","broken"]}}`
	stub.routes["/v1/sys/policies/acl/app-read"] = `{"data":{"name":"app-read","policy":` +
		jsonString(`path "secret/data/app/*" { capabilities = ["read","list"] allowed_parameters = { "version" = ["`+canaryParamValue+`"] } }`) + `}}`
	stub.routes["/v1/sys/policies/acl/broken"] = `{"data":{"name":"broken","policy":"path \"x\" {"}}`

	stub.routes["/v1/identity/entity/id"] = `{"data":{"keys":["e1","e2"]}}`
	stub.routes["/v1/identity/entity/id/e1"] = `{"data":{"name":"payments-svc","policies":["app-read"],
		"group_ids":["g1"],"aliases":[{}],"metadata":{"owner":"` + canaryGroupMeta + `"}}}`
	stub.routes["/v1/identity/entity/id/e2"] = `{"data":{"name":"` + canaryEntityEmail + `"}}`
	stub.routes["/v1/identity/entity-alias/id"] = `{"data":{"keys":["a1","a2"]}}`
	stub.routes["/v1/identity/entity-alias/id/a1"] = `{"data":{"canonical_id":"e2","mount_accessor":"auth_oidc_1",
		"mount_path":"auth/oidc/","name":"` + canaryEntityEmail + `"}}`
	stub.routes["/v1/identity/entity-alias/id/a2"] = `{"data":{"canonical_id":"e1","mount_accessor":"auth_kubernetes_1",
		"mount_path":"auth/kubernetes/","name":"7d1f-sa-uid"}}`
	stub.routes["/v1/identity/group/id"] = `{"data":{"keys":["g1","g2"]}}`
	stub.routes["/v1/identity/group/id/g1"] = `{"data":{"name":"payments-team","type":"internal",
		"policies":["app-read"],"member_entity_ids":["e1"],"member_group_ids":["g2"],
		"metadata":{"owner":"` + canaryGroupMeta + `"}}}`
	stub.routes["/v1/identity/group/id/g2"] = `{"data":{"name":"okta-admins","type":"external",
		"alias":{"name":"Okta Admins","mount_accessor":"auth_oidc_1","metadata":{"x":"` + canaryGroupMeta + `"}}}}`

	stub.routes["/v1/sys/mounts"] = `{"data":{
		"secret/": {"type":"kv","accessor":"kv_1","description":"App secrets","running_plugin_version":"v0.20.0+builtin",
			"config":{},"options":{"version":"2"}},
		"legacy/": {"type":"kv","accessor":"kv_2","config":{},"options":{"version":"1"}},
		"pki/": {"type":"pki","accessor":"pki_1","config":{},"options":{}},
		"transit/": {"type":"transit","accessor":"transit_1","config":{},"options":{}},
		"database/": {"type":"database","accessor":"database_1","config":{},"options":{}},
		"cubbyhole/": {"type":"cubbyhole","accessor":"cubbyhole_1","config":{},"options":{}}}}`
	stub.routes["/v1/pki/roles"] = `{"data":{"keys":["web-server"]}}`
	stub.routes["/v1/transit/keys"] = `{"data":{"keys":["app-key"]}}`
	stub.routes["/v1/database/roles"] = `{"data":{"keys":["readonly"]}}`
	stub.routes["/v1/database/creds/readonly"] = `{"data":{"password":"` + canaryDBPassword + `"}}`
	stub.routes["/v1/secret/metadata"] = `{"data":{"keys":["app/"]}}`
	stub.routes["/v1/secret/metadata/app"] = `{"data":{"keys":["db"]}}`
	stub.routes["/v1/secret/metadata/app/db"] = `{"data":{"current_version":2,"max_versions":5,"cas_required":true,
		"custom_metadata":{"owner":"` + canaryCustomMeta + `"}}}`
	stub.routes["/v1/secret/data/app/db"] = `{"data":{"data":{"password":"` + canaryKVSecret + `"}}}`
}

func jsonString(value string) string {
	raw, _ := json.Marshal(value)
	return string(raw)
}

// runFullVaultHandler serves one claim through the zero-dependency Handler
// against the seeded stub, with config resolving the Kubernetes cluster ids.
func runFullVaultHandler(t *testing.T, stub *vaultStub) sdk.Result {
	t.Helper()
	srv := httptest.NewServer(stub.handler())
	t.Cleanup(srv.Close)
	config := map[string]any{
		"collector_instance_id": "vault-live-1",
		"targets": []any{map[string]any{
			"vault_cluster_id":       "vault-a",
			"namespace":              "admin",
			"address":                srv.URL,
			"token_env":              "VAULT_TOKEN_TEST",
			"kubernetes_cluster_id":  "cluster-default",
			"kubernetes_cluster_ids": map[string]any{"k8s-east/": "cluster-east"},
		}},
	}
	return mustHandle(t, Handler{Getenv: testHandlerEnv(t, canaryVaultToken)}, testClaim(t), config)
}

func factsOfKind(facts []sdk.Fact, kind string) []sdk.Fact {
	var out []sdk.Fact
	for _, fact := range facts {
		if fact.Kind == kind {
			out = append(out, fact)
		}
	}
	return out
}

func factWith(t *testing.T, facts []sdk.Fact, kind, key string, value any) sdk.Fact {
	t.Helper()
	for _, fact := range factsOfKind(facts, kind) {
		if reflect.DeepEqual(fact.Payload[key], value) {
			return fact
		}
	}
	t.Fatalf("no %s fact with %s=%v", kind, key, value)
	return sdk.Fact{}
}

// TestCollectHTTPReadsMountListsOnce proves sys/auth and sys/mounts are each
// read exactly once per run, while roles, engine role names, and KV walks
// still cover every mount.
func TestCollectHTTPReadsMountListsOnce(t *testing.T) {
	t.Parallel()

	stub := newVaultStub(t)
	seedFullVault(stub)
	result := runFullVaultHandler(t, stub)
	if result.State != sdk.ResultComplete {
		t.Fatalf("State = %q, want complete (partial is explicit via warnings)", result.State)
	}
	mustValidate(t, result)
	for _, path := range []string{"/v1/sys/auth", "/v1/sys/mounts"} {
		if got := stub.hitCount("admin", path); got != 1 {
			t.Errorf("%s requested %d times, want exactly 1", path, got)
		}
	}
	if got := len(factsOfKind(result.Facts, document.KindAuthRole)); got != 7 {
		t.Errorf("auth roles = %d, want 7 (kubernetes x2, aws, gcp, approle, jwt, oidc)", got)
	}
}

// TestCollectHTTPRedactionCanaries proves the metadata-only boundary end to
// end: KV data, AppRole role-id/secret-id, dynamic creds, key export, and
// cubbyhole are never requested, and no canary value (secret data, role or
// secret IDs a hostile server inlines, claim values, group or custom-metadata
// values, policy parameter values, a credential-shaped description, an email
// identity name, the token) reaches any emitted byte.
func TestCollectHTTPRedactionCanaries(t *testing.T) {
	t.Parallel()

	stub := newVaultStub(t)
	seedFullVault(stub)
	result := runFullVaultHandler(t, stub)
	for _, path := range forbiddenCanaryPaths {
		if got := stub.hitCount("admin", path); got != 0 {
			t.Errorf("forbidden path %s requested %d times", path, got)
		}
	}
	for _, requested := range stub.requestedPaths() {
		path := strings.TrimPrefix(requested, "admin|/v1/")
		if isKVDataPath(path) || isCredentialPath(path) {
			t.Errorf("request reached a data or credential path: %s", requested)
		}
	}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	for _, canary := range []string{
		canaryKVSecret, canaryRoleID, canarySecretID, canaryDBPassword, canaryClaimValue,
		canaryGroupMeta, canaryCustomMeta, canaryParamValue, canaryDescription,
		canaryVaultToken, canaryEntityEmail, canaryPersonalGCPSA,
	} {
		if strings.Contains(string(raw), canary) {
			t.Errorf("emitted result carries canary %q", canary)
		}
	}
	for _, fact := range result.Facts {
		encoded, err := json.Marshal(fact.Payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		var decoded any
		if err := json.Unmarshal(encoded, &decoded); err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		if err := sdk.ValidateShareSafeKeys(decoded); err != nil {
			t.Errorf("%s payload fails ValidateShareSafeKeys: %v", fact.Kind, err)
		}
	}
}

// TestCollectHTTPKubernetesJoinKeys proves bound_service_account_join_keys
// use the configured cluster id (per-mount override first) and the exact
// secretsiam ServiceAccount join-key derivation.
func TestCollectHTTPKubernetesJoinKeys(t *testing.T) {
	t.Parallel()

	stub := newVaultStub(t)
	seedFullVault(stub)
	facts := runFullVaultHandler(t, stub).Facts
	app := factWith(t, facts, document.KindAuthRole, "role_name", "app")
	if got, want := app.Payload["bound_service_account_join_keys"], []string{k8sJoinKey("cluster-default", "prod", "payments")}; !reflect.DeepEqual(got, want) {
		t.Errorf("default-cluster join keys = %v, want %v", got, want)
	}
	east := factWith(t, facts, document.KindAuthRole, "role_name", "east")
	if got, want := east.Payload["bound_service_account_join_keys"], []string{k8sJoinKey("cluster-east", "batch", "worker")}; !reflect.DeepEqual(got, want) {
		t.Errorf("per-mount join keys = %v, want %v", got, want)
	}
	if app.Payload["alias_name_source"] != "serviceaccount_uid" ||
		!reflect.DeepEqual(app.Payload["bound_audiences"], []string{"vault"}) ||
		!reflect.DeepEqual(app.Payload["bound_service_accounts"], []string{"payments"}) ||
		!reflect.DeepEqual(app.Payload["bound_namespaces"], []string{"prod"}) {
		t.Errorf("kubernetes plaintext fields = %v", app.Payload)
	}
}

// TestCollectHTTPAuthMethodRoles pins the aws, gcp, approle, jwt, and oidc
// role shapes: binding selectors and policy names only.
func TestCollectHTTPAuthMethodRoles(t *testing.T) {
	t.Parallel()

	stub := newVaultStub(t)
	seedFullVault(stub)
	facts := runFullVaultHandler(t, stub).Facts
	for _, tc := range []struct {
		role, key string
		want      any
	}{
		{"ec2-app", "bound_aws_arns", []string{"arn:aws:iam::123456789012:role/app"}},
		{"gce", "bound_gcp_service_accounts", []string{"app@proj-1.iam.gserviceaccount.com"}},
		{"gce", "policy_names", []string{"gcp-app"}},
		{"ci", "policy_names", []string{"ci-deploy"}},
		{"ci", "auth_method", "approle"},
		{"ci", "token_ttl_seconds", 600},
		{"gh", "bound_claims_keys", []string{"repository"}},
		{"gh", "bound_audiences", []string{"https://github.com/org"}},
		{"web", "bound_claims_keys", []string{"groups"}},
		{"web", "bound_audiences", []string{"client-1"}},
		{"web", "auth_method", "oidc"},
	} {
		fact := factWith(t, facts, document.KindAuthRole, "role_name", tc.role)
		if got := fact.Payload[tc.key]; !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s.%s = %#v, want %#v", tc.role, tc.key, got, tc.want)
		}
	}
	ci := factWith(t, facts, document.KindAuthRole, "role_name", "ci")
	for key := range ci.Payload {
		if strings.Contains(key, "role_id") || strings.Contains(key, "secret_id") {
			t.Errorf("approle payload carries %q", key)
		}
	}
}
