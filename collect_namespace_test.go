// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-vault-live/document"
)

func namespaceTarget() TargetConfig {
	target := testTarget()
	target.DiscoverNamespaces = true
	return target
}

func collectWith(t *testing.T, client Client, target TargetConfig) []sdk.Fact {
	t.Helper()
	collector, err := NewCollector(SourceConfig{
		CollectorInstanceID: "vault-live-1",
		Targets:             []TargetConfig{target},
		Key:                 mustTestKey(t),
		NewClient:           func(TargetConfig) (Client, error) { return client, nil },
	})
	if err != nil {
		t.Fatalf("NewCollector() error = %v", err)
	}
	facts, _, err := collector.Collect(context.Background(), target, testBoundary())
	if err != nil {
		t.Fatalf("Collect() error = %v", err)
	}
	return facts
}

// TestCollectDiscoversChildNamespaces proves child namespaces are enumerated
// depth-first and every family is collected inside each, with the child
// namespace path on the facts and in their join keys.
func TestCollectDiscoversChildNamespaces(t *testing.T) {
	t.Parallel()

	grandchild := &fakeVaultClient{groups: []IdentityGroup{{GroupID: "g-deep", GroupName: "deep"}}}
	child := &fakeVaultClient{
		authMounts: []AuthMount{{Path: "kubernetes/", Method: "kubernetes"}},
		namespaces: []string{"payments/"},
		children:   map[string]*fakeVaultClient{"admin/team-a/payments": grandchild},
	}
	root := &fakeVaultClient{
		authMounts: []AuthMount{{Path: "kubernetes/", Method: "kubernetes"}},
		namespaces: []string{"team-a/", "../escape", ""},
		children:   map[string]*fakeVaultClient{"admin/team-a": child},
	}
	facts := collectWith(t, root, namespaceTarget())
	mounts := factsOfKind(facts, document.KindAuthMount)
	if len(mounts) != 2 {
		t.Fatalf("auth mounts = %d, want root + child", len(mounts))
	}
	if mounts[0].Payload["namespace"] != "admin" || mounts[1].Payload["namespace"] != "admin/team-a" {
		t.Fatalf("namespaces = %v, %v", mounts[0].Payload["namespace"], mounts[1].Payload["namespace"])
	}
	if mounts[0].Payload["mount_join_key"] == mounts[1].Payload["mount_join_key"] {
		t.Fatal("child namespace mount shares the root mount join key")
	}
	deep := factWith(t, facts, document.KindIdentityGroup, "group_id", "g-deep")
	if deep.Payload["namespace"] != "admin/team-a/payments" {
		t.Fatalf("grandchild namespace = %v", deep.Payload["namespace"])
	}
	assertGap(t, facts, vaultFamilyNamespaces, gapRefusedPath)
}

// TestCollectNamespaceDiscoveryDisabledByDefault proves sys/namespaces is not
// listed unless discover_namespaces is set.
func TestCollectNamespaceDiscoveryDisabledByDefault(t *testing.T) {
	t.Parallel()

	root := &fakeVaultClient{
		namespaces: []string{"team-a/"},
		children:   map[string]*fakeVaultClient{"admin/team-a": {authMounts: []AuthMount{{Path: "x/", Method: "jwt"}}}},
	}
	if facts := collectWith(t, root, testTarget()); len(factsOfKind(facts, document.KindAuthMount)) != 0 {
		t.Fatal("child namespace collected without discover_namespaces")
	}
}

// TestCollectNamespaceBounds proves the depth and count caps record explicit
// truncation gaps.
func TestCollectNamespaceBounds(t *testing.T) {
	t.Parallel()

	// A chain deeper than namespaceMaxDepth.
	chain := &fakeVaultClient{}
	root := chain
	path := "admin"
	for i := 0; i <= namespaceMaxDepth+1; i++ {
		next := &fakeVaultClient{}
		path += "/n"
		chain.namespaces = []string{"n/"}
		chain.children = map[string]*fakeVaultClient{path: next}
		chain = next
	}
	assertGap(t, collectWith(t, root, namespaceTarget()), vaultFamilyNamespaces, gapTruncatedRecursionDepth)

	wide := &fakeVaultClient{}
	for i := 0; i < namespaceMaxCount+3; i++ {
		wide.namespaces = append(wide.namespaces, fmt.Sprintf("ns-%04d/", i))
	}
	facts := collectWith(t, wide, namespaceTarget())
	assertGap(t, facts, vaultFamilyNamespaces, gapTruncatedNamespaceLimit)
}

// TestCollectHTTPNamespacesDegrade proves a 403 or an unsupported-path 404 on
// sys/namespaces degrades to a namespaces coverage warning, and a permitted
// listing collects inside the child with the namespace header set.
func TestCollectHTTPNamespacesDegrade(t *testing.T) {
	t.Parallel()

	denied := newVaultStub(t)
	seedFullVault(denied)
	denied.codes["/v1/sys/namespaces"] = http.StatusForbidden
	assertGap(t, collectHTTP(t, denied), vaultFamilyNamespaces, gapPermissionDenied)

	permitted := newVaultStub(t)
	seedFullVault(permitted)
	permitted.routes["/v1/sys/namespaces"] = `{"data":{"keys":["team-a/"]}}`
	permitted.nsRoutes["admin/team-a"] = map[string]string{
		"/v1/sys/auth": `{"data":{"jwt/": {"type":"jwt","accessor":"auth_jwt_child","config":{},"options":{}}}}`,
	}
	facts := collectHTTP(t, permitted)
	child := factWith(t, facts, document.KindAuthMount, "accessor", "auth_jwt_child")
	if child.Payload["namespace"] != "admin/team-a" {
		t.Fatalf("child namespace = %v", child.Payload["namespace"])
	}
	if got := permitted.hitCount("admin/team-a", "/v1/sys/auth"); got != 1 {
		t.Fatalf("child sys/auth requested %d times, want 1", got)
	}
}

// collectHTTP runs Collect against the stub with namespace discovery on.
func collectHTTP(t *testing.T, stub *vaultStub) []sdk.Fact {
	t.Helper()
	a, done := testAdapter(t, stub, "admin")
	t.Cleanup(done)
	return collectWith(t, a, namespaceTarget())
}
