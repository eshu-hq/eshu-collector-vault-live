// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package runtime

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

// boundarySourceFamilies are the package directories that own the collector
// runtime boundary and fact vocabulary.
var boundarySourceFamilies = []string{
	"runtime",
	"document",
}

func repoRootForBoundary(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	// file is runtime/extraction_census_test.go.
	root := filepath.Dir(filepath.Dir(file))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("repo root %s holds no go.mod: %v", root, err)
	}
	return root
}

func TestExtractionCensusPackagesExist(t *testing.T) {
	root := repoRootForBoundary(t)
	for _, family := range boundarySourceFamilies {
		info, err := os.Stat(filepath.Join(root, family))
		if err != nil {
			t.Errorf("package family %s missing from tree: %v", family, err)
			continue
		}
		if !info.IsDir() {
			t.Errorf("package family %s is not a directory", family)
		}
	}
}

func TestExtractionScopeIdentityAgrees(t *testing.T) {
	if CollectorKind != "vault_live" {
		t.Errorf("scope identity %q != vault_live", CollectorKind)
	}
}

// TestExtractionBoundaryConfigCarriesNoToken guards the cutover contract: the
// config that crosses from the command into the collector package (and later
// into this extracted repository) must carry non-secret identity only. Tokens
// stay in the command-local client factory, resolved from the environment.
func TestExtractionBoundaryConfigCarriesNoToken(t *testing.T) {
	banned := []string{"token", "secret", "password", "credential"}
	for _, typ := range []reflect.Type{
		reflect.TypeOf(ClusterTarget{}),
		reflect.TypeOf(Config{}),
	} {
		for i := 0; i < typ.NumField(); i++ {
			field := typ.Field(i)
			// FencingToken is a monotonic int64 claim-generation counter, not
			// secret material; lock the type so a future string-typed token
			// under this name cannot slip through.
			if field.Name == "FencingToken" {
				if field.Type.Kind() != reflect.Int64 {
					t.Errorf("cross-boundary %s.FencingToken must stay an int64 generation counter, got %s",
						typ.Name(), field.Type)
				}
				continue
			}
			name := strings.ToLower(field.Name)
			for _, word := range banned {
				if strings.Contains(name, word) {
					t.Errorf("cross-boundary %s.%s carries %q material; tokens must stay in the command-local factory",
						typ.Name(), field.Name, word)
				}
			}
		}
	}
}

// TestExtractionBoundaryKeyMaterialIsExplicit names the single permitted
// exception to the no-secret boundary: the deployment-scoped HMAC redaction
// key. Key is secret material by this package's own definition; it crosses
// the boundary by design because the snapshot source redacts with it. Any
// other key-material field, or the same type under a different name, fails.
func TestExtractionBoundaryKeyMaterialIsExplicit(t *testing.T) {
	keyType := reflect.TypeOf(Key{})
	structs := []struct {
		name string
		typ  reflect.Type
	}{
		{"ClusterTarget", reflect.TypeOf(ClusterTarget{})},
		{"Config", reflect.TypeOf(Config{})},
	}
	found := false
	for _, tc := range structs {
		for i := 0; i < tc.typ.NumField(); i++ {
			field := tc.typ.Field(i)
			if field.Type != keyType {
				continue
			}
			if tc.name != "Config" || field.Name != "RedactionKey" {
				t.Errorf("cross-boundary %s.%s carries key material outside the documented RedactionKey exception", tc.name, field.Name)
				continue
			}
			found = true
		}
	}
	// The exception must exist: if Config stops carrying the redaction key,
	// this boundary exception is stale.
	if !found {
		t.Errorf("Config.RedactionKey of type Key not found; update the boundary exception test")
	}
}

func TestExtractionAuthKeyScopesByClusterAndNamespace(t *testing.T) {
	sameCluster := authKey("cluster-a", "ns-1")
	if sameCluster == authKey("cluster-a", "ns-2") {
		t.Error("authKey must distinguish namespaces within one cluster")
	}
	if sameCluster == authKey("cluster-b", "ns-1") {
		t.Error("authKey must distinguish clusters for one namespace")
	}
}
