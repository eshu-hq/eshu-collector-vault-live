// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// TestGuardRequestPathRefusesBypassReproducers proves every adversarial-review
// bypass reproducer is refused before a request is built: URL query and
// fragment injection, leading or internal empty segments, double
// percent-encoding, and a "metadata" segment that is not preceded by a real
// KV mount.
func TestGuardRequestPathRefusesBypassReproducers(t *testing.T) {
	t.Parallel()

	for _, path := range []string{
		"approle/role/ci/role-id#",
		"auth/approle/role/ci/role-id?x=/role",
		"secret/data?x=/roles",
		"%2Fcubbyhole/app",
		"sys//raw/core",
		"auth//token/accessors",
		"auth/token/accessors",
		"metadata/data/prod/db",
		"auth/metadata/role/ci/secret-id",
		"metadata/creds/readonly",
		"metadata/export/encryption-key/k1",
		"secret%252Fdata/app",
		"secret/metadata/a\\..\\b",
		"secret/metadata/a\x00b",
		"secret/metadata/a\x7fb",
		"secret/metadata/a%0Ab",
		"secret/metadata/a%3Fb",
		"secret/data/metadata/x",
		"database/creds/metadata/x",
		"team/data/metadata/x",
		"sys/metadata/creds",
		"cubbyhole/metadata/x",
		"identity/metadata/data",
		"data/app",
		"metadata/x/data",
		"secret/metadata/x//y",
	} {
		err := guardRequestPath(path)
		if err == nil {
			t.Errorf("guardRequestPath(%q) = nil, want refusal", path)
			continue
		}
		if class, fatal := familyErrorClass(err); fatal || class != gapRefusedPath {
			t.Errorf("guardRequestPath(%q) class = %q fatal=%v, want %q", path, class, fatal, gapRefusedPath)
		}
	}
}

// TestGuardRequestPathAllowsKVMetadataUnderRealMount proves arbitrary key
// names stay allowed strictly after a KV metadata prefix whose mount is a
// real, non-reserved mount, including a mount literally named "data".
func TestGuardRequestPathAllowsKVMetadataUnderRealMount(t *testing.T) {
	t.Parallel()

	for _, path := range []string{
		"secret/metadata",
		"secret/metadata/app/data",
		"secret/metadata/app/creds",
		"secret/metadata/team/role-id",
		"secret/metadata/metadata/data",
		"data/metadata",
		"data/metadata/app",
		"data/metadata/data/x",
		"team/kv/metadata/a/data",
		"creds/metadata/x",
		"secret/metadata/50%25off",
		"sys/policies/acl/metadata",
	} {
		if err := guardRequestPath(path); err != nil {
			t.Errorf("guardRequestPath(%q) = %v, want allowed metadata path", path, err)
		}
	}
}

// TestAdapterEscapesMountPaths proves a hostile mount path from sys/mounts or
// sys/auth cannot inject a query or fragment into an auth-role, engine-role,
// or KV metadata request: the path is escaped and the guard refuses it before
// any request is sent.
func TestAdapterEscapesMountPaths(t *testing.T) {
	t.Parallel()

	stub := newVaultStub(t)
	a, done := testAdapter(t, stub, "")
	defer done()
	ctx := context.Background()
	if _, err := a.ListAuthRoles(ctx, AuthMount{Path: "approle/role/ci/role-id#", Method: "approle"}); err == nil {
		t.Error("ListAuthRoles accepted a fragment-bearing mount path")
	}
	if _, err := a.ListEngineRoleNames(ctx, SecretEngineMount{MountPath: "database/creds/x?y=", MountType: "database"}); err == nil {
		t.Error("ListEngineRoleNames accepted a query-bearing mount path")
	}
	listing, err := a.ListKVMetadata(ctx, SecretEngineMount{MountPath: "secret/data?x=", MountType: "kv", KVVersion: "2"})
	if err != nil {
		t.Fatalf("ListKVMetadata() error = %v", err)
	}
	if len(listing.Gaps) != 1 || listing.Gaps[0] != gapRefusedPath {
		t.Errorf("ListKVMetadata gaps = %v, want [%s]", listing.Gaps, gapRefusedPath)
	}
	empty, err := a.ListKVMetadata(ctx, SecretEngineMount{MountPath: "/", MountType: "kv", KVVersion: "2"})
	if err != nil || len(empty.Items) != 0 || len(empty.Gaps) != 0 {
		t.Errorf("ListKVMetadata(blank mount) = %+v, %v, want empty listing", empty, err)
	}
	if paths := stub.requestedPaths(); len(paths) != 0 {
		t.Fatalf("refused mount paths reached the server: %v", paths)
	}
	if got := pathEscapePath("a?b/c#d"); got != "a%3Fb/c%23d" {
		t.Fatalf("pathEscapePath = %q", got)
	}
}

// TestDoRequestRefusesRedirects proves the adapter never follows a redirect:
// the token header would otherwise be replayed to the Location target, and
// the target path would bypass the request guard.
func TestDoRequestRefusesRedirects(t *testing.T) {
	t.Parallel()

	var redirected atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/sys/auth" {
			http.Redirect(w, r, "/v1/cubbyhole/app", http.StatusTemporaryRedirect)
			return
		}
		redirected.Add(1)
		_, _ = w.Write([]byte(`{"data":{}}`))
	}))
	defer srv.Close()
	a, err := newHTTPAdapter(srv.URL, "test-token", "", srv.Client())
	if err != nil {
		t.Fatalf("newHTTPAdapter: %v", err)
	}
	_, err = a.ListAuthMounts(context.Background())
	if !errors.Is(err, errRedirectRefused) {
		t.Fatalf("ListAuthMounts() err = %v, want errRedirectRefused", err)
	}
	if class, fatal := familyErrorClass(err); fatal || class != gapRefusedPath {
		t.Fatalf("redirect class = %q fatal=%v, want %q", class, fatal, gapRefusedPath)
	}
	if redirected.Load() != 0 {
		t.Fatalf("adapter followed a redirect %d times", redirected.Load())
	}
	if srv.Client().CheckRedirect != nil {
		t.Fatal("newHTTPAdapter mutated the caller's http.Client")
	}
}
