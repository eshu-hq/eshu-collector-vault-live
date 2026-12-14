// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
)

const (
	kvV2Type = "kv"
	// kvMaxRecursion and kvMaxPathsScan bound one mount's metadata walk.
	kvMaxRecursion  = 32
	kvMaxPathsScan  = 50000
	customMetaLimit = 256
)

// ListKVMetadata walks the metadata tree of one KV v2 mount (from the
// caller's single sys/mounts read) and returns its metadata entries plus the
// coverage-gap classes the walk hit. It never reads a KV data value (do also
// rejects any /data/ path defensively). Non-kv-v2 mounts return an empty
// listing.
//
// A denied or oversized subtree degrades to a gap and the walk continues; a
// retryable failure (429, 5xx, transport) aborts the walk with the error.
func (a *httpAdapter) ListKVMetadata(ctx context.Context, mount SecretEngineMount) (KVListing, error) {
	if !isKVV2(mount) {
		return KVListing{}, nil
	}
	mountPath := strings.Trim(mount.MountPath, "/")
	if mountPath == "" {
		// A blank mount would make the walk request "metadata/<key>", which
		// addresses whatever is mounted at "metadata/", not a metadata tree.
		return KVListing{}, nil
	}
	// The mount path comes from sys/mounts; escape it like a key path so a
	// hostile name cannot inject a query or fragment.
	walk := kvWalk{
		adapter:   a,
		mountPath: mount.MountPath,
		metaRoot:  pathEscapePath(mountPath) + "/metadata",
		maxDepth:  positiveOr(a.kvMaxDepth, kvMaxRecursion),
		maxPaths:  positiveOr(a.kvMaxPaths, kvMaxPathsScan),
		gaps:      map[string]struct{}{},
	}
	if err := walk.list(ctx, "", 0); err != nil {
		return KVListing{}, err
	}
	sort.Slice(walk.out, func(i, j int) bool { return walk.out[i].Path < walk.out[j].Path })
	listing := KVListing{Items: walk.out}
	for gap := range walk.gaps {
		listing.Gaps = append(listing.Gaps, gap)
	}
	sort.Strings(listing.Gaps)
	return listing, nil
}

func isKVV2(mount SecretEngineMount) bool {
	return strings.EqualFold(mount.MountType, kvV2Type) && mount.KVVersion == "2"
}

// kvWalk carries one mount's bounded metadata walk.
type kvWalk struct {
	adapter   *httpAdapter
	mountPath string
	metaRoot  string
	maxDepth  int
	maxPaths  int
	scanned   int
	out       []KVMetadata
	gaps      map[string]struct{}
}

// absorb records a degradable walk error as a gap, or returns it when it is
// fatal for the run.
func (w *kvWalk) absorb(err error) error {
	class, fatal := familyErrorClass(err)
	if fatal {
		return err
	}
	w.gaps[class] = struct{}{}
	return nil
}

// list lists KV v2 metadata under prefix. Directory keys end with "/"; leaf
// keys are read for their metadata. Recursion depth and scanned paths are
// bounded, and hitting either bound records an explicit truncation gap.
func (w *kvWalk) list(ctx context.Context, prefix string, depth int) error {
	listPath := w.metaRoot
	if prefix != "" {
		// Escape the accumulated prefix the same way the read path is escaped,
		// so a Vault-returned key name cannot inject query params or special
		// characters into the LIST request. Traversal segments are rejected by
		// the request guard.
		listPath = w.metaRoot + "/" + pathEscapePath(strings.TrimRight(prefix, "/"))
	}
	keys, err := w.adapter.listKeys(ctx, listPath)
	if err != nil {
		return w.absorb(err)
	}
	for _, key := range keys {
		if w.scanned >= w.maxPaths {
			w.gaps[gapTruncatedPathLimit] = struct{}{}
			return nil
		}
		w.scanned++
		child := prefix + key
		if strings.HasSuffix(key, "/") {
			if depth+1 >= w.maxDepth {
				w.gaps[gapTruncatedRecursionDepth] = struct{}{}
				continue
			}
			if err := w.list(ctx, child, depth+1); err != nil {
				return err
			}
			continue
		}
		meta, ok, err := w.adapter.readKVMetadata(ctx, w.mountPath, w.metaRoot, child)
		if err != nil {
			if aerr := w.absorb(err); aerr != nil {
				return aerr
			}
			continue
		}
		if ok {
			w.out = append(w.out, meta)
		}
	}
	return nil
}

func (a *httpAdapter) readKVMetadata(
	ctx context.Context,
	mountPath, metaRoot, path string,
) (KVMetadata, bool, error) {
	var payload struct {
		Data struct {
			CurrentVersion     int             `json:"current_version"`
			OldestVersion      int             `json:"oldest_version"`
			MaxVersions        int             `json:"max_versions"`
			CASRequired        bool            `json:"cas_required"`
			DeleteVersionAfter json.RawMessage `json:"delete_version_after"`
			CustomMetadata     map[string]any  `json:"custom_metadata"`
		} `json:"data"`
	}
	ok, err := a.doRequest(ctx, metaRoot+"/"+pathEscapePath(path), false, &payload)
	if err != nil || !ok {
		return KVMetadata{}, false, err
	}
	return KVMetadata{
		MountPath:              mountPath,
		Path:                   path,
		CurrentVersion:         payload.Data.CurrentVersion,
		OldestVersion:          payload.Data.OldestVersion,
		MaxVersions:            payload.Data.MaxVersions,
		CASRequired:            payload.Data.CASRequired,
		DeleteVersionAfterSecs: durationSeconds(payload.Data.DeleteVersionAfter),
		CustomMetadataKeys:     boundedMapKeys(payload.Data.CustomMetadata),
	}, true, nil
}

// boundedMapKeys returns the sorted keys of m, capped so a pathological
// custom-metadata map cannot blow up the fact.
func boundedMapKeys(m map[string]any) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > customMetaLimit {
		keys = keys[:customMetaLimit]
	}
	return keys
}

// positiveOr returns value when positive, else fallback.
func positiveOr(value, fallback int) int {
	if value > 0 {
		return value
	}
	return fallback
}
