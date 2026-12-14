// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"net/http"
	"strings"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-vault-live/document"
)

// TestCollectHTTPRootProbeDeniedIsTerminal proves a 401 or 403 on the target
// namespace's sys/auth fails the claim terminally as auth_denied instead of
// committing an empty generation.
func TestCollectHTTPRootProbeDeniedIsTerminal(t *testing.T) {
	t.Parallel()

	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		stub := newVaultStub(t)
		seedFullVault(stub)
		stub.codes["/v1/sys/auth"] = code
		result := runFullVaultHandler(t, stub)
		if result.State != sdk.ResultTerminal || len(result.Facts) != 0 {
			t.Fatalf("%d: state = %q facts = %d, want terminal with no facts", code, result.State, len(result.Facts))
		}
		if got := result.Statuses[0].FailureClass; got != errorClassAuthDenied {
			t.Fatalf("%d: failure class = %q, want %q", code, got, errorClassAuthDenied)
		}
		mustValidate(t, result)
	}
}

// TestCollectHTTPRetryableFamilyErrorsFailTheClaim proves 429 and 5xx on any
// family are retryable claim failures, never a complete generation.
func TestCollectHTTPRetryableFamilyErrorsFailTheClaim(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		path  string
		code  int
		class string
	}{
		{"/v1/sys/policies/acl", http.StatusTooManyRequests, errorClassRateLimited},
		{"/v1/identity/group/id", http.StatusServiceUnavailable, errorClassRetryable},
		{"/v1/auth/aws/role", http.StatusInternalServerError, errorClassRetryable},
		{"/v1/secret/metadata/app", http.StatusBadGateway, errorClassRetryable},
		{"/v1/sys/mounts", http.StatusInternalServerError, errorClassRetryable},
		{"/v1/sys/auth", http.StatusTooManyRequests, errorClassRateLimited},
	} {
		stub := newVaultStub(t)
		seedFullVault(stub)
		stub.codes[tc.path] = tc.code
		result := runFullVaultHandler(t, stub)
		if result.State != sdk.ResultRetryable || len(result.Facts) != 0 {
			t.Fatalf("%s %d: state = %q facts = %d, want retryable with no facts", tc.path, tc.code, result.State, len(result.Facts))
		}
		if got := result.Statuses[0].FailureClass; got != tc.class {
			t.Fatalf("%s %d: failure class = %q, want %q", tc.path, tc.code, got, tc.class)
		}
		mustValidate(t, result)
	}
}

// TestCollectHTTPOptionalFamilyDeniedDegrades proves a per-family 403 keeps
// the claim complete but explicitly partial, with a permission_denied
// warning for exactly the denied family and every other family collected.
func TestCollectHTTPOptionalFamilyDeniedDegrades(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		path   string
		family string
		lost   string
	}{
		{"/v1/identity/group/id", vaultFamilyIdentityGroups, document.KindIdentityGroup},
		{"/v1/sys/policies/acl", vaultFamilyACLPolicies, document.KindACLPolicy},
		{"/v1/auth/jwt/role", vaultFamilyAuthRoles, ""},
		{"/v1/transit/keys", vaultFamilySecretEngineMounts, ""},
		{"/v1/sys/mounts", vaultFamilySecretEngineMounts, document.KindSecretEngineMount},
	} {
		stub := newVaultStub(t)
		seedFullVault(stub)
		stub.codes[tc.path] = http.StatusForbidden
		result := runFullVaultHandler(t, stub)
		if result.State != sdk.ResultComplete || !strings.HasPrefix(result.Generation.FreshnessHint, "partial:") {
			t.Fatalf("%s: state = %q hint = %q, want complete+partial", tc.path, result.State, result.Generation.FreshnessHint)
		}
		assertGap(t, result.Facts, tc.family, gapPermissionDenied)
		if tc.lost != "" && len(factsOfKind(result.Facts, tc.lost)) != 0 {
			t.Fatalf("%s: denied family %s still emitted facts", tc.path, tc.lost)
		}
		if len(factsOfKind(result.Facts, document.KindAuthMount)) == 0 {
			t.Fatalf("%s: other families were not collected", tc.path)
		}
		mustValidate(t, result)
	}
}

// TestCollectHTTPMountListDeniedMarksDependents proves a denied sys/mounts
// also marks the KV walk, which depends on it, as partial.
func TestCollectHTTPMountListDeniedMarksDependents(t *testing.T) {
	t.Parallel()

	stub := newVaultStub(t)
	seedFullVault(stub)
	stub.codes["/v1/sys/mounts"] = http.StatusForbidden
	facts := runFullVaultHandler(t, stub).Facts
	assertGap(t, facts, vaultFamilyKVMetadata, gapPermissionDenied)
}

// TestCollectHTTPTruncatedBodyWarns proves a response over the 8 MiB limit
// is reported as truncated_response_body instead of silently dropped.
func TestCollectHTTPTruncatedBodyWarns(t *testing.T) {
	t.Parallel()

	stub := newVaultStub(t)
	seedFullVault(stub)
	stub.routes["/v1/identity/entity/id"] = `{"data":{"keys":["` + strings.Repeat("x", vaultMaxResponseBytes) + `"]}}`
	result := runFullVaultHandler(t, stub)
	if result.State != sdk.ResultComplete {
		t.Fatalf("state = %q, want complete+partial", result.State)
	}
	assertGap(t, result.Facts, vaultFamilyIdentityEntities, gapTruncatedResponseBody)
}

// TestCollectHTTPInvalidTokenOnFamilyIsTerminal proves a 401 below the root
// probe (the token was revoked mid-run) fails the claim terminally.
func TestCollectHTTPInvalidTokenOnFamilyIsTerminal(t *testing.T) {
	t.Parallel()

	stub := newVaultStub(t)
	seedFullVault(stub)
	stub.codes["/v1/identity/entity/id"] = http.StatusUnauthorized
	result := runFullVaultHandler(t, stub)
	if result.State != sdk.ResultTerminal || result.Statuses[0].FailureClass != errorClassAuthDenied {
		t.Fatalf("state = %q statuses = %+v, want terminal auth_denied", result.State, result.Statuses)
	}
}
