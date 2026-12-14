// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	sdktransport "github.com/eshu-hq/eshu-sdk/collector/transport"
)

// TestGuardRequestPathRefusesCredentialAndEncodedPaths proves the request
// guard refuses credential endpoints and catches percent-encoded data,
// credential, and traversal segments a hostile LIST key could smuggle in.
func TestGuardRequestPathRefusesCredentialAndEncodedPaths(t *testing.T) {
	t.Parallel()

	for path, want := range map[string]error{
		"auth/approle/role/ci/role-id":            errForbiddenCredentialPath,
		"auth/approle/role/ci/secret-id":          errForbiddenCredentialPath,
		"auth/approle/role/ci/secret-id-accessor": errForbiddenCredentialPath,
		"auth/approle/role/ci%2Frole-id":          errForbiddenCredentialPath,
		"database/creds/readonly":                 errForbiddenCredentialPath,
		"database/static-creds/app":               errForbiddenCredentialPath,
		"transit/export/encryption-key/app":       errForbiddenCredentialPath,
		"sys/wrapping/unwrap":                     errForbiddenCredentialPath,
		"auth/token/lookup-self":                  errForbiddenCredentialPath,
		"cubbyhole/app":                           errForbiddenCredentialPath,
		"sys/leases/lookup":                       errForbiddenCredentialPath,
		"sys/raw/core":                            errForbiddenCredentialPath,
		"secret%2Fdata/app":                       errForbiddenDataPath,
		"secret/metadata/%2E%2E/data/x":           errForbiddenPathTraversal,
		"secret/metadata/%zz":                     errForbiddenPathTraversal,
	} {
		if err := guardRequestPath(path); !errors.Is(err, want) {
			t.Errorf("guardRequestPath(%q) = %v, want %v", path, err, want)
		}
	}
	for _, path := range []string{
		"sys/auth", "sys/mounts", "sys/namespaces", "sys/policies/acl/app",
		"auth/approle/role/ci", "auth/kubernetes/role/app", "identity/group/id/g1",
		"pki/roles", "transit/keys", "database/roles",
		"secret/metadata/app/creds", "secret/metadata/team/role-id",
	} {
		if err := guardRequestPath(path); err != nil {
			t.Errorf("guardRequestPath(%q) = %v, want allowed metadata path", path, err)
		}
	}
}

// TestDoRequestRefusesBeforeSending proves a refused path never reaches the
// server.
func TestDoRequestRefusesBeforeSending(t *testing.T) {
	t.Parallel()

	stub := newVaultStub(t)
	a, done := testAdapter(t, stub, "")
	defer done()
	if _, err := a.doRequest(context.Background(), "auth/approle/role/ci/secret-id", false, nil); !errors.Is(err, errForbiddenCredentialPath) {
		t.Fatalf("err = %v", err)
	}
	if len(stub.requestedPaths()) != 0 {
		t.Fatalf("refused path reached the server: %v", stub.requestedPaths())
	}
}

func TestDoRequestUnauthorizedAndMalformed(t *testing.T) {
	t.Parallel()

	stub := newVaultStub(t)
	stub.codes["/v1/sys/auth"] = http.StatusUnauthorized
	stub.routes["/v1/sys/mounts"] = `[1,2]`
	a, done := testAdapter(t, stub, "")
	defer done()
	var authErr vaultAuthError
	if _, err := a.ListAuthMounts(context.Background()); !errors.As(err, &authErr) || authErr.statusCode != http.StatusUnauthorized {
		t.Fatalf("401 err = %v", err)
	}
	if _, err := a.ListSecretEngineMounts(context.Background()); !errors.Is(err, errMalformedResponse) {
		t.Fatalf("malformed err = %v", err)
	}
}

func TestListNamespacesDistinguishesUnsupportedFromEmpty(t *testing.T) {
	t.Parallel()

	stub := newVaultStub(t)
	stub.routes["/v1/sys/namespaces"] = `{"data":{"keys":["team-a/","team-b/"]}}`
	a, done := testAdapter(t, stub, "admin")
	defer done()
	keys, err := a.ListNamespaces(context.Background())
	if err != nil || len(keys) != 2 || !stub.lastList["/v1/sys/namespaces"] {
		t.Fatalf("keys = %v err = %v", keys, err)
	}

	empty := newVaultStub(t)
	b, doneEmpty := testAdapter(t, empty, "")
	defer doneEmpty()
	if keys, err := b.ListNamespaces(context.Background()); err != nil || keys != nil {
		t.Fatalf("bare 404 = %v, %v; want no children", keys, err)
	}

	ossServer := ossNamespaceServer(t)
	c, err := newHTTPAdapter(ossServer, "tok", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ListNamespaces(context.Background()); !errors.Is(err, errNamespacesUnsupported) {
		t.Fatalf("unsupported 404 err = %v", err)
	}
}

func TestWithNamespaceScopesHeader(t *testing.T) {
	t.Parallel()

	stub := newVaultStub(t)
	stub.routes["/v1/sys/auth"] = `{"data":{}}`
	a, done := testAdapter(t, stub, "admin")
	defer done()
	child := a.WithNamespace("/admin/team-a/")
	if _, err := child.ListAuthMounts(context.Background()); err != nil {
		t.Fatal(err)
	}
	if stub.lastNS != "admin/team-a" {
		t.Fatalf("namespace header = %q", stub.lastNS)
	}
	if a.namespace != "admin" {
		t.Fatal("WithNamespace mutated the parent adapter")
	}
}

func TestFamilyErrorClassMatrix(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		err   error
		class string
		fatal bool
	}{
		{"forbidden", vaultAuthError{statusCode: 403}, gapPermissionDenied, false},
		{"unauthorized", vaultAuthError{statusCode: 401}, "", true},
		{"too large", errResponseTooLarge, gapTruncatedResponseBody, false},
		{"unsupported namespaces", errNamespacesUnsupported, gapNamespacesUnavailable, false},
		{"data path", errForbiddenDataPath, gapRefusedPath, false},
		{"credential path", errForbiddenCredentialPath, gapRefusedPath, false},
		{"traversal", errForbiddenPathTraversal, gapRefusedPath, false},
		{"malformed", errMalformedResponse, gapListFailed, false},
		{"bad request", sdktransport.HTTPError{StatusCode: 400}, gapListFailed, false},
		{"throttled", sdktransport.HTTPError{StatusCode: 429}, "", true},
		{"timeout", sdktransport.HTTPError{StatusCode: 408}, "", true},
		{"server", sdktransport.HTTPError{StatusCode: 502}, "", true},
		{"transport", sdktransport.HTTPError{Message: "request failed"}, "", true},
		{"unknown", errors.New("x"), gapListFailed, false},
	} {
		class, fatal := familyErrorClass(tc.err)
		if class != tc.class || fatal != tc.fatal {
			t.Errorf("%s: (%q, %v), want (%q, %v)", tc.name, class, fatal, tc.class, tc.fatal)
		}
	}
}

// ossNamespaceServer answers sys/namespaces the way Vault without namespace
// support does: a 404 naming an "unsupported path" error.
func ossNamespaceServer(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"errors":["1 error occurred:\n\t* unsupported path\n\n"]}`))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}
