// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

func assertFreshnessDigestFormat(t *testing.T, hint, wantPrefix string) {
	t.Helper()
	digest, ok := strings.CutPrefix(hint, wantPrefix)
	if !ok {
		t.Fatalf("FreshnessHint = %q, want prefix %q", hint, wantPrefix)
	}
	if len(digest) != 64 {
		t.Fatalf("FreshnessHint digest len = %d (%q), want 64 lowercase hex chars", len(digest), hint)
	}
	for _, r := range digest {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			t.Fatalf("FreshnessHint digest %q contains non-lowercase-hex char %q", digest, r)
		}
	}
}

func fullFakeVaultClient() *fakeVaultClient {
	return &fakeVaultClient{
		authMounts: []AuthMount{
			{Path: "kubernetes/", Accessor: "auth_k8s_a", Method: "kubernetes", DefaultLeaseTTLSeconds: 3600, MaxLeaseTTLSeconds: 7200},
			{Path: "approle/", Accessor: "auth_approle_a", Method: "approle", Local: true},
		},
		authRoles: []AuthRole{
			{
				MountPath: "kubernetes/", RoleName: "payments-api", Method: "kubernetes",
				KubernetesClusterID:           "cluster-prod",
				BoundServiceAccountNames:      []string{"payments", "worker"},
				BoundServiceAccountNamespaces: []string{"prod", "staging"},
				TokenPolicyNames:              []string{"payments-read", "shared-base"},
				TokenTTLSeconds:               1800,
			},
			{
				MountPath: "kubernetes/", RoleName: "billing-api", Method: "kubernetes",
				KubernetesClusterID:           "cluster-prod",
				BoundServiceAccountNames:      []string{"billing"},
				BoundServiceAccountNamespaces: []string{"prod"},
				TokenPolicyNames:              []string{"billing-read"},
				TokenTTLSeconds:               900,
			},
		},
		aclPolicies: []ACLPolicy{
			{
				PolicyName: "payments-read", PolicyHash: "sha256:pol-payments",
				Rules: []ACLRule{{Path: "secret/metadata/payments", Capabilities: []string{"read", "list"}}},
			},
			{
				PolicyName: "billing-read", PolicyHash: "sha256:pol-billing",
				Rules: []ACLRule{{Path: "secret/metadata/billing", Capabilities: []string{"read"}}},
			},
		},
		entities: []IdentityEntity{
			{EntityID: "ent-1", EntityName: "payments", AliasCount: 1, GroupCount: 2},
			{EntityID: "ent-2", EntityName: "billing", AliasCount: 1, GroupCount: 1},
		},
		aliases: []IdentityAlias{
			{AliasID: "alias-1", EntityID: "ent-1", MountPath: "kubernetes/", MountAccessor: "auth_k8s_a", AliasName: "payments"},
			{AliasID: "alias-2", EntityID: "ent-2", MountPath: "kubernetes/", MountAccessor: "auth_k8s_a", AliasName: "billing"},
		},
		kvMetadata: []KVMetadata{
			{MountPath: "secret/", Path: "payments/db", CurrentVersion: 3, OldestVersion: 1, MaxVersions: 10, CustomMetadataKeys: []string{"owner", "tier"}},
			{MountPath: "secret/", Path: "billing/stripe", CurrentVersion: 2, OldestVersion: 1, MaxVersions: 5, CASRequired: true, CustomMetadataKeys: []string{"owner"}},
		},
		engineMounts: []SecretEngineMount{
			{MountPath: "secret/", MountAccessor: "kv_a", MountType: "kv", KVVersion: "2"},
			{MountPath: "transit/", MountAccessor: "transit_a", MountType: "transit"},
		},
	}
}

// kvFailClient errors only on ListKVMetadata to contrast partial scopes across
// different failed families.
type kvFailClient struct{ *fakeVaultClient }

func (c kvFailClient) ListKVMetadata(context.Context, SecretEngineMount) (KVListing, error) {
	return KVListing{}, errors.New("permission denied listing kv metadata")
}

func TestHandleFreshnessHintStableAcrossTimeAndGeneration(t *testing.T) {
	t.Parallel()

	firstTime := time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC)
	secondTime := firstTime.Add(2 * time.Hour)

	runOnce := func(client Client, now time.Time, genID, runID, workID, fence string) string {
		handler := Handler{
			Getenv:       testHandlerEnv(t, "s.test-token"),
			Now:          func() time.Time { return now },
			NewCollector: fakeCollectClient(client),
		}
		claim := testClaim(t)
		claim.GenerationID = genID
		claim.SourceRunID = runID
		claim.WorkItemID = workID
		claim.FencingToken = fence
		result := mustHandle(t, handler, claim, testHandlerSettings())
		mustValidate(t, result)
		return result.Generation.FreshnessHint
	}

	completeA := runOnce(fullFakeVaultClient(), firstTime, "vault_live:gen-1", "run-1", "work-1", "7")
	completeB := runOnce(fullFakeVaultClient(), secondTime, "vault_live:gen-2", "run-2", "work-2", "8")
	assertFreshnessDigestFormat(t, completeA, "complete:")
	if completeA != completeB {
		t.Fatalf("identical complete Vault state yielded different hints across runs: %q vs %q", completeA, completeB)
	}

	partialA := runOnce(aclFailClient{fullFakeVaultClient()}, firstTime, "vault_live:gen-3", "run-3", "work-3", "9")
	partialB := runOnce(aclFailClient{fullFakeVaultClient()}, secondTime, "vault_live:gen-4", "run-4", "work-4", "10")
	assertFreshnessDigestFormat(t, partialA, "partial:")
	if partialA != partialB {
		t.Fatalf("identical partial Vault state yielded different hints across runs: %q vs %q", partialA, partialB)
	}
	if completeA == partialA {
		t.Fatalf("complete and partial hints must differ: %q", completeA)
	}
}

func TestHandleFreshnessHintOrderIndependent(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC)
	ordered := fullFakeVaultClient()
	reordered := &fakeVaultClient{
		authMounts: []AuthMount{ordered.authMounts[1], ordered.authMounts[0]},
		authRoles: []AuthRole{
			ordered.authRoles[1],
			{
				MountPath: "kubernetes/", RoleName: "payments-api", Method: "kubernetes",
				KubernetesClusterID:           "cluster-prod",
				BoundServiceAccountNames:      []string{"worker", "payments"},
				BoundServiceAccountNamespaces: []string{"staging", "prod"},
				TokenPolicyNames:              []string{"shared-base", "payments-read"},
				TokenTTLSeconds:               1800,
			},
		},
		aclPolicies: []ACLPolicy{
			ordered.aclPolicies[1],
			{
				PolicyName: "payments-read", PolicyHash: "sha256:pol-payments",
				Rules: []ACLRule{{Path: "secret/metadata/payments", Capabilities: []string{"list", "read"}}},
			},
		},
		entities: []IdentityEntity{ordered.entities[1], ordered.entities[0]},
		aliases:  []IdentityAlias{ordered.aliases[1], ordered.aliases[0]},
		kvMetadata: []KVMetadata{
			ordered.kvMetadata[1],
			{MountPath: "secret/", Path: "payments/db", CurrentVersion: 3, OldestVersion: 1, MaxVersions: 10, CustomMetadataKeys: []string{"tier", "owner"}},
		},
		engineMounts: []SecretEngineMount{ordered.engineMounts[1], ordered.engineMounts[0]},
	}

	run := func(client Client) string {
		handler := Handler{
			Getenv:       testHandlerEnv(t, "s.test-token"),
			Now:          func() time.Time { return now },
			NewCollector: fakeCollectClient(client),
		}
		result := mustHandle(t, handler, testClaim(t), testHandlerSettings())
		mustValidate(t, result)
		return result.Generation.FreshnessHint
	}

	hintOrdered := run(ordered)
	hintReordered := run(reordered)
	assertFreshnessDigestFormat(t, hintOrdered, "complete:")
	if hintOrdered != hintReordered {
		t.Fatalf("reordered Vault state yielded different hints: %q vs %q", hintOrdered, hintReordered)
	}
}

func TestHandleFreshnessHintChangesOnVaultStateChange(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 5, 16, 11, 0, 0, 0, time.UTC)
	run := func(client Client) string {
		handler := Handler{
			Getenv:       testHandlerEnv(t, "s.test-token"),
			Now:          func() time.Time { return now },
			NewCollector: fakeCollectClient(client),
		}
		result := mustHandle(t, handler, testClaim(t), testHandlerSettings())
		mustValidate(t, result)
		return result.Generation.FreshnessHint
	}

	baseline := run(fullFakeVaultClient())
	assertFreshnessDigestFormat(t, baseline, "complete:")

	cases := []struct {
		name       string
		wantPrefix string
		build      func() Client
	}{
		{
			name:       "policy hash updated",
			wantPrefix: "complete:",
			build: func() Client {
				c := fullFakeVaultClient()
				c.aclPolicies[0].PolicyHash = "sha256:pol-payments-v2"
				return c
			},
		},
		{
			name:       "policy rule capability changed",
			wantPrefix: "complete:",
			build: func() Client {
				c := fullFakeVaultClient()
				c.aclPolicies[0].Rules[0].Capabilities = []string{"read", "list", "update"}
				return c
			},
		},
		{
			name:       "policy added",
			wantPrefix: "complete:",
			build: func() Client {
				c := fullFakeVaultClient()
				c.aclPolicies = append(c.aclPolicies, ACLPolicy{PolicyName: "ops-admin", PolicyHash: "sha256:ops"})
				return c
			},
		},
		{
			name:       "role policy binding changed",
			wantPrefix: "complete:",
			build: func() Client {
				c := fullFakeVaultClient()
				c.authRoles[0].TokenPolicyNames = []string{"payments-read"}
				return c
			},
		},
		{
			name:       "role ttl changed",
			wantPrefix: "complete:",
			build: func() Client {
				c := fullFakeVaultClient()
				c.authRoles[0].TokenTTLSeconds = 3600
				return c
			},
		},
		{
			name:       "secret path added",
			wantPrefix: "complete:",
			build: func() Client {
				c := fullFakeVaultClient()
				c.kvMetadata = append(c.kvMetadata, KVMetadata{MountPath: "secret/", Path: "payments/webhook", CurrentVersion: 1})
				return c
			},
		},
		{
			name:       "secret path version bumped",
			wantPrefix: "complete:",
			build: func() Client {
				c := fullFakeVaultClient()
				c.kvMetadata[0].CurrentVersion = 4
				return c
			},
		},
		{
			name:       "auth mount ttl changed",
			wantPrefix: "complete:",
			build: func() Client {
				c := fullFakeVaultClient()
				c.authMounts[0].MaxLeaseTTLSeconds = 14400
				return c
			},
		},
		{
			name:       "secret engine mount removed",
			wantPrefix: "complete:",
			build: func() Client {
				c := fullFakeVaultClient()
				c.engineMounts = c.engineMounts[:1]
				return c
			},
		},
		{
			name:       "identity entity disabled",
			wantPrefix: "complete:",
			build: func() Client {
				c := fullFakeVaultClient()
				c.entities[0].Disabled = true
				return c
			},
		},
		{
			name:       "identity alias renamed",
			wantPrefix: "complete:",
			build: func() Client {
				c := fullFakeVaultClient()
				c.aliases[0].AliasName = "payments-v2"
				return c
			},
		},
		{
			name:       "partial acl failure",
			wantPrefix: "partial:",
			build: func() Client {
				return aclFailClient{fullFakeVaultClient()}
			},
		},
		{
			name:       "partial kv failure",
			wantPrefix: "partial:",
			build: func() Client {
				return kvFailClient{fullFakeVaultClient()}
			},
		},
	}

	seen := map[string]string{baseline: "baseline"}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := run(tc.build())
			assertFreshnessDigestFormat(t, got, tc.wantPrefix)
			if got == baseline {
				t.Fatalf("%s: FreshnessHint matched baseline %q, want distinct digest", tc.name, baseline)
			}
		})
	}
	// Also verify distinct mutations produce pairwise distinct digests (especially
	// partial ACL failure vs partial KV failure).
	for _, tc := range cases {
		got := run(tc.build())
		if prev, dup := seen[got]; dup {
			t.Fatalf("%s produced the same FreshnessHint %q as %s", tc.name, got, prev)
		}
		seen[got] = tc.name
	}
}

func TestContentFreshnessHintDirectEdgeCases(t *testing.T) {
	t.Parallel()

	emptyNil := contentFreshnessHint(nil)
	emptySlice := contentFreshnessHint([]sdk.Fact{})
	assertFreshnessDigestFormat(t, emptyNil, "complete:")
	if emptyNil != emptySlice {
		t.Fatalf("nil vs empty facts differed: %q vs %q", emptyNil, emptySlice)
	}

	nilPayload := contentFreshnessHint([]sdk.Fact{{
		Kind:             "vault_auth_mount",
		SchemaVersion:    "1.0.0",
		StableKey:        "k1",
		SourceConfidence: sdk.SourceConfidenceReported,
		Payload:          nil,
	}})
	emptyPayload := contentFreshnessHint([]sdk.Fact{{
		Kind:             "vault_auth_mount",
		SchemaVersion:    "1.0.0",
		StableKey:        "k1",
		SourceConfidence: sdk.SourceConfidenceReported,
		Payload:          map[string]any{},
	}})
	if nilPayload != emptyPayload {
		t.Fatalf("nil vs empty payload differed: %q vs %q", nilPayload, emptyPayload)
	}
	if nilPayload == emptyNil {
		t.Fatalf("non-empty fact slice matched empty slice digest %q", emptyNil)
	}

	// Permuted facts (exercising every comparator tie-breaker: kind, schema
	// version, stable key, confidence, tombstone, payload) must produce the
	// same digest and leave the caller's slice order intact.
	facts := []sdk.Fact{
		{Kind: "b", SchemaVersion: "1.0.0", StableKey: "k1", SourceConfidence: sdk.SourceConfidenceReported, Payload: map[string]any{"x": 1}},
		{Kind: "a", SchemaVersion: "2.0.0", StableKey: "k1", SourceConfidence: sdk.SourceConfidenceReported, Payload: map[string]any{"x": 1}},
		{Kind: "a", SchemaVersion: "1.0.0", StableKey: "k2", SourceConfidence: sdk.SourceConfidenceReported, Payload: map[string]any{"x": 1}},
		{Kind: "a", SchemaVersion: "1.0.0", StableKey: "k1", SourceConfidence: sdk.SourceConfidenceDerived, Payload: map[string]any{"x": 1}},
		{Kind: "a", SchemaVersion: "1.0.0", StableKey: "k1", SourceConfidence: sdk.SourceConfidenceReported, Tombstone: true, Payload: map[string]any{"x": 1}},
		{Kind: "a", SchemaVersion: "1.0.0", StableKey: "k1", SourceConfidence: sdk.SourceConfidenceReported, Tombstone: false, Payload: map[string]any{"x": 2}},
		{Kind: "a", SchemaVersion: "1.0.0", StableKey: "k1", SourceConfidence: sdk.SourceConfidenceReported, Tombstone: false, Payload: map[string]any{"x": 1}},
	}
	reversed := make([]sdk.Fact, len(facts))
	for i := range facts {
		reversed[len(facts)-1-i] = facts[i]
	}

	hintForward := contentFreshnessHint(facts)
	hintReverse := contentFreshnessHint(reversed)
	assertFreshnessDigestFormat(t, hintForward, "complete:")
	if hintForward != hintReverse {
		t.Fatalf("permuted facts yielded different digests: %q vs %q", hintForward, hintReverse)
	}
	if facts[0].Kind != "b" || facts[len(facts)-1].Kind != "a" {
		t.Fatalf("contentFreshnessHint mutated caller slice order: first=%q last=%q", facts[0].Kind, facts[len(facts)-1].Kind)
	}

	// Unmarshalable payload falls back cleanly without panicking.
	unmarshalable := contentFreshnessHint([]sdk.Fact{{
		Kind:             "vault_auth_mount",
		SchemaVersion:    "1.0.0",
		StableKey:        "k1",
		SourceConfidence: sdk.SourceConfidenceReported,
		Payload:          map[string]any{"fn": func() {}},
	}})
	assertFreshnessDigestFormat(t, unmarshalable, "complete:")
}
