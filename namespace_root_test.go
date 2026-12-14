// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/eshu-hq/eshu-collector-vault-live/document"
)

// TestCanonicalNamespaceRoot proves every spelling of the root namespace
// normalizes to "" and child paths drop a leading "root" segment, which Vault
// and OpenBao reserve and never accept as part of X-Vault-Namespace.
func TestCanonicalNamespaceRoot(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"": "", "/": "", "root": "", "/root/": "", " root ": "", "Root": "Root",
		"admin": "admin", "/admin/team-a/": "admin/team-a",
		"root/team-a": "team-a", "rooted": "rooted",
	} {
		if got := canonicalNamespace(in); got != want {
			t.Errorf("canonicalNamespace(%q) = %q, want %q", in, got, want)
		}
	}
	for _, tc := range []struct{ parent, child, want string }{
		{"root", "team-a", "team-a"},
		{"/root/", "team-a", "team-a"},
		{"", "team-a", "team-a"},
		{"admin", "team-a", "admin/team-a"},
	} {
		if got := joinNamespace(tc.parent, tc.child); got != tc.want {
			t.Errorf("joinNamespace(%q, %q) = %q, want %q", tc.parent, tc.child, got, tc.want)
		}
	}
}

// TestRootNamespaceSendsNoHeader proves a "root" target sends no
// X-Vault-Namespace header, on the adapter and on a WithNamespace copy.
func TestRootNamespaceSendsNoHeader(t *testing.T) {
	t.Parallel()

	for _, ns := range []string{"root", "/root/", "/"} {
		stub := newVaultStub(t)
		stub.routes["/v1/sys/auth"] = `{"data":{}}`
		a, done := testAdapter(t, stub, ns)
		if _, err := a.ListAuthMounts(context.Background()); err != nil {
			t.Fatalf("ListAuthMounts(%q) error = %v", ns, err)
		}
		if _, err := a.WithNamespace(ns).ListAuthMounts(context.Background()); err != nil {
			t.Fatalf("WithNamespace(%q).ListAuthMounts error = %v", ns, err)
		}
		done()
		if got := stub.hitCount("", "/v1/sys/auth"); got != 2 {
			t.Fatalf("namespace %q: %d header-less sys/auth hits, want 2 (paths %v)", ns, got, stub.requestedPaths())
		}
	}
}

// TestRootNamespaceEmitsRootSemantics proves a "root" envelope context emits
// the same namespace fields and join keys as the canonical empty namespace.
func TestRootNamespaceEmitsRootSemantics(t *testing.T) {
	t.Parallel()

	rootCtx := parityContext(mustTestKey(t))
	rootCtx.Namespace = "root"
	emptyCtx := rootCtx
	emptyCtx.Namespace = ""
	mount := AuthMount{Path: "kubernetes/", Method: "kubernetes", Accessor: "auth_k8s"}
	got, err := NewAuthMountFact(rootCtx, mount, "")
	if err != nil {
		t.Fatalf("NewAuthMountFact(root) error = %v", err)
	}
	want, err := NewAuthMountFact(emptyCtx, mount, "")
	if err != nil {
		t.Fatalf("NewAuthMountFact(empty) error = %v", err)
	}
	for _, field := range []string{"namespace", "namespace_depth", "namespace_fingerprint", "mount_join_key"} {
		if got.Payload[field] != want.Payload[field] {
			t.Errorf("%s = %v, want %v", field, got.Payload[field], want.Payload[field])
		}
	}
	if got.Payload["namespace"] != "" || got.Payload["namespace_depth"] != 0 {
		t.Errorf("root namespace = %q depth %v, want root semantics", got.Payload["namespace"], got.Payload["namespace_depth"])
	}
	if got.StableKey != want.StableKey {
		t.Errorf("stable key differs for root spelling")
	}
}

// TestNamespaceNotFoundIsSurfaced proves a 404 naming "namespace not found"
// is never read as an empty listing: a child namespace degrades to an
// explicit coverage warning, and the target namespace fails the claim as a
// non-retryable configuration error. A "root" target sends no header and its
// child is addressed as "team-a", not "root/team-a".
func TestNamespaceNotFoundIsSurfaced(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	seen := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ns := r.Header.Get("X-Vault-Namespace")
		mu.Lock()
		seen[ns]++
		mu.Unlock()
		if ns != "" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errors":["namespace not found"]}`))
			return
		}
		switch r.URL.Path {
		case "/v1/sys/namespaces":
			_, _ = w.Write([]byte(`{"data":{"keys":["team-a/"]}}`))
		case "/v1/sys/auth", "/v1/sys/mounts":
			_, _ = w.Write([]byte(`{"data":{}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	a, err := newHTTPAdapter(srv.URL, "test-token", "root", srv.Client())
	if err != nil {
		t.Fatalf("newHTTPAdapter: %v", err)
	}
	target := namespaceTarget()
	target.Namespace = "root"
	facts := collectWith(t, a, target)
	assertGap(t, facts, vaultFamilyAuthMounts, gapNamespaceNotFound)
	assertGap(t, facts, vaultFamilySecretEngineMounts, gapNamespaceNotFound)
	mu.Lock()
	if seen["root/team-a"] != 0 || seen["root"] != 0 || seen["team-a"] == 0 {
		t.Errorf("namespace headers = %v, want only \"\" and \"team-a\"", seen)
	}
	mu.Unlock()
	for _, fact := range factsOfKind(facts, document.KindCoverageWarning) {
		if fact.SourceRef.ScopeID != testBoundary().ScopeID {
			t.Fatalf("scope id changed: %q", fact.SourceRef.ScopeID)
		}
	}

	missing, err := newHTTPAdapter(srv.URL, "test-token", "gone", srv.Client())
	if err != nil {
		t.Fatalf("newHTTPAdapter: %v", err)
	}
	if _, err := missing.ListAuthMounts(context.Background()); !errors.Is(err, errNamespaceNotFound) {
		t.Fatalf("ListAuthMounts() err = %v, want errNamespaceNotFound", err)
	}
	collector := testCollector(t, missing)
	gone := testTarget()
	gone.Namespace = "gone"
	_, _, err = collector.Collect(context.Background(), gone, testBoundary())
	if !errors.Is(err, errNamespaceNotFound) || sourceErrorClass(err) != errorClassNonRetryable {
		t.Fatalf("Collect() err = %v class %q, want non-retryable namespace not found", err, sourceErrorClass(err))
	}
	if strings.Contains(err.Error(), srv.URL) {
		t.Fatalf("error leaks the Vault address: %v", err)
	}
}
