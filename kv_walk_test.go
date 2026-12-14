// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"sort"
	"strings"
	"testing"
)

func seedKVMounts(stub *vaultStub) {
	stub.routes["/v1/sys/mounts"] = `{"data":{
		"secret/": {"type":"kv","accessor":"kv_1","local":false,
			"config":{},"options":{"version":"2"}},
		"legacy/": {"type":"kv","accessor":"kv_2","local":false,
			"config":{},"options":{"version":"1"}},
		"transit/": {"type":"transit","accessor":"t_1","local":false,
			"config":{},"options":{}}}}`
}

func TestListKVMetadataWalk(t *testing.T) {
	t.Parallel()
	stub := newVaultStub(t)
	seedKVMounts(stub)
	stub.routes["/v1/secret/metadata"] = `{"data":{"keys":["app/","gone","top"]}}`
	stub.routes["/v1/secret/metadata/app"] = `{"data":{"keys":["db"]}}`
	stub.routes["/v1/secret/metadata/top"] = `{"data":{
		"current_version":3,"oldest_version":1,"max_versions":5,
		"cas_required":true,"delete_version_after":"1h",
		"custom_metadata":{"team":"sre","owner":"sre"}}}`
	stub.routes["/v1/secret/metadata/app/db"] = `{"data":{
		"current_version":1,"oldest_version":1,"max_versions":0,
		"cas_required":false,"delete_version_after":60,"custom_metadata":{}}}`
	a, done := testAdapter(t, stub, "")
	defer done()

	listing, err := a.ListKVMetadata(context.Background(), kvV2Mount)
	meta := listing.Items
	if err != nil || len(meta) != 2 || len(listing.Gaps) != 0 {
		t.Fatalf("metadata: %v %v", listing, err)
	}
	if meta[0].Path != "app/db" || meta[1].Path != "top" {
		t.Fatalf("sorted = %+v", meta)
	}
	top := meta[1]
	if top.MountPath != "secret/" || top.CurrentVersion != 3 || !top.CASRequired {
		t.Fatalf("top = %+v", top)
	}
	if top.DeleteVersionAfterSecs != 3600 {
		t.Fatalf("delete-after = %+v", top)
	}
	if len(top.CustomMetadataKeys) != 2 || !sort.StringsAreSorted(top.CustomMetadataKeys) {
		t.Fatalf("custom keys = %+v", top.CustomMetadataKeys)
	}
	if meta[0].DeleteVersionAfterSecs != 60 || meta[0].CustomMetadataKeys != nil {
		t.Fatalf("db = %+v", meta[0])
	}
}

var kvV2Mount = SecretEngineMount{MountPath: "secret/", MountType: "kv", KVVersion: "2"}

func TestListKVMetadataSkipsNonKVv2Mounts(t *testing.T) {
	t.Parallel()
	stub := newVaultStub(t)
	a, done := testAdapter(t, stub, "")
	defer done()
	for _, mount := range []SecretEngineMount{
		{MountPath: "legacy/", MountType: "kv", KVVersion: "1"},
		{MountPath: "transit/", MountType: "transit"},
	} {
		listing, err := a.ListKVMetadata(context.Background(), mount)
		if err != nil || len(listing.Items) != 0 || len(listing.Gaps) != 0 {
			t.Fatalf("%+v: listing=%+v err=%v", mount, listing, err)
		}
	}
	if len(stub.lastList) != 0 {
		t.Fatalf("non-kv-v2 mounts issued requests: %v", stub.lastList)
	}
}

func TestListKVMetadataRetryableListErrorIsFatal(t *testing.T) {
	t.Parallel()
	for _, code := range []int{429, 500, 503} {
		stub := newVaultStub(t)
		stub.codes["/v1/secret/metadata"] = code
		a, done := testAdapter(t, stub, "")
		if _, err := a.ListKVMetadata(context.Background(), kvV2Mount); err == nil {
			t.Fatalf("%d LIST failure should propagate", code)
		}
		done()
	}
}

func TestListKVMetadataReadErrorIsFatal(t *testing.T) {
	t.Parallel()
	stub := newVaultStub(t)
	stub.routes["/v1/secret/metadata"] = `{"data":{"keys":["top"]}}`
	stub.codes["/v1/secret/metadata/top"] = 500
	a, done := testAdapter(t, stub, "")
	defer done()
	if _, err := a.ListKVMetadata(context.Background(), kvV2Mount); err == nil {
		t.Fatal("read failure should propagate")
	}
}

// TestListKVMetadataDeniedSubtreeDegrades proves a 403 on one subtree or leaf
// records a permission_denied gap and the walk keeps the rest.
func TestListKVMetadataDeniedSubtreeDegrades(t *testing.T) {
	t.Parallel()
	stub := newVaultStub(t)
	stub.routes["/v1/secret/metadata"] = `{"data":{"keys":["denied/","hidden","ok"]}}`
	stub.codes["/v1/secret/metadata/denied"] = 403
	stub.codes["/v1/secret/metadata/hidden"] = 403
	stub.routes["/v1/secret/metadata/ok"] = `{"data":{"current_version":1}}`
	a, done := testAdapter(t, stub, "")
	defer done()
	listing, err := a.ListKVMetadata(context.Background(), kvV2Mount)
	if err != nil {
		t.Fatalf("ListKVMetadata() error = %v, want degraded listing", err)
	}
	if len(listing.Items) != 1 || listing.Items[0].Path != "ok" {
		t.Fatalf("items = %+v", listing.Items)
	}
	if strings.Join(listing.Gaps, ",") != gapPermissionDenied {
		t.Fatalf("gaps = %v, want [%s]", listing.Gaps, gapPermissionDenied)
	}
}

// TestListKVMetadataTruncationGaps proves the recursion and path caps record
// explicit truncation gaps instead of silently stopping.
func TestListKVMetadataTruncationGaps(t *testing.T) {
	t.Parallel()
	stub := newVaultStub(t)
	stub.routes["/v1/secret/metadata"] = `{"data":{"keys":["a/","b","c","d"]}}`
	stub.routes["/v1/secret/metadata/a"] = `{"data":{"keys":["deeper/"]}}`
	for _, leaf := range []string{"b", "c", "d"} {
		stub.routes["/v1/secret/metadata/"+leaf] = `{"data":{"current_version":1}}`
	}
	a, done := testAdapter(t, stub, "")
	defer done()

	depthLimited := *a
	depthLimited.kvMaxDepth = 2
	listing, err := depthLimited.ListKVMetadata(context.Background(), kvV2Mount)
	if err != nil || strings.Join(listing.Gaps, ",") != gapTruncatedRecursionDepth || len(listing.Items) != 3 {
		t.Fatalf("depth-limited listing = %+v err = %v", listing, err)
	}

	pathLimited := *a
	pathLimited.kvMaxPaths = 2
	listing, err = pathLimited.ListKVMetadata(context.Background(), kvV2Mount)
	if err != nil || strings.Join(listing.Gaps, ",") != gapTruncatedPathLimit {
		t.Fatalf("path-limited listing = %+v err = %v", listing, err)
	}
}

func TestKVHelpers(t *testing.T) {
	t.Parallel()
	if positiveOr(0, 7) != 7 || positiveOr(3, 7) != 3 {
		t.Fatal("positiveOr fallback broken")
	}
	if !isKVV2(SecretEngineMount{MountType: "KV", KVVersion: "2"}) {
		t.Fatal("kv type match should be case-insensitive")
	}
	for _, m := range []SecretEngineMount{
		{MountType: "kv", KVVersion: "1"},
		{MountType: "transit", KVVersion: "2"},
		{MountType: "kv", KVVersion: ""},
	} {
		if isKVV2(m) {
			t.Fatalf("should not be kv-v2: %+v", m)
		}
	}
	if got := pathEscapePath("a b/c"); got != "a%20b/c" {
		t.Fatalf("pathEscapePath = %q", got)
	}
	if boundedMapKeys(nil) != nil || boundedMapKeys(map[string]any{}) != nil {
		t.Fatal("empty custom metadata should yield nil keys")
	}
	big := map[string]any{}
	for i := 0; i < 300; i++ {
		big[string(rune('a'+i%26))+strings.Repeat("x", i/26)] = i
	}
	keys := boundedMapKeys(big)
	if len(keys) != customMetaLimit || !sort.StringsAreSorted(keys) {
		t.Fatalf("capped keys = %d sorted=%v", len(keys), sort.StringsAreSorted(keys))
	}
}
