// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"slices"
	"strconv"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-vault-live/document"
)

const freshnessHashDomain = "vault_live.freshness.v1"

type freshnessFactEntry struct {
	kind             string
	schemaVersion    string
	stableKey        string
	sourceConfidence string
	tombstone        bool
	payload          []byte
}

// contentFreshnessHint returns a deterministic content-digest freshness hint
// ("complete:<sha256>" or "partial:<sha256>") over the sorted emitted facts.
//
// Per-run volatile metadata (ObservedAt, SourceRef.GenerationID, and the
// generation-bound StableKey on secrets_iam_coverage_warning facts) is omitted
// so identical Vault state produces the same digest across scheduled runs,
// while any change in coverage or emitted fact content produces a new digest.
func contentFreshnessHint(facts []sdk.Fact) string {
	status := "complete"
	if hasCoverageWarning(facts) {
		status = "partial"
	}

	entries := make([]freshnessFactEntry, len(facts))
	for i, fact := range facts {
		stableKey := fact.StableKey
		if fact.Kind == document.KindCoverageWarning {
			// Coverage warnings embed GenerationID into StableKey; hash their
			// redacted payload (resource_scope, warning_kind, etc.) without
			// StableKey so identical persistent partial scopes deduplicate.
			stableKey = ""
		}
		entries[i] = freshnessFactEntry{
			kind:             fact.Kind,
			schemaVersion:    fact.SchemaVersion,
			stableKey:        stableKey,
			sourceConfidence: string(fact.SourceConfidence),
			tombstone:        fact.Tombstone,
			payload:          canonicalFactPayload(fact.Payload),
		}
	}
	slices.SortFunc(entries, compareFreshnessFactEntry)

	hasher := sha256.New()
	writeFreshnessString(hasher, freshnessHashDomain)
	writeFreshnessString(hasher, status)
	writeFreshnessString(hasher, strconv.Itoa(len(entries)))
	for _, entry := range entries {
		writeFreshnessString(hasher, entry.kind)
		writeFreshnessString(hasher, entry.schemaVersion)
		writeFreshnessString(hasher, entry.stableKey)
		writeFreshnessString(hasher, entry.sourceConfidence)
		if entry.tombstone {
			writeFreshnessString(hasher, "1")
		} else {
			writeFreshnessString(hasher, "0")
		}
		writeFreshnessBytes(hasher, entry.payload)
	}
	return status + ":" + hex.EncodeToString(hasher.Sum(nil))
}

func compareFreshnessFactEntry(a, b freshnessFactEntry) int {
	if c := cmp.Compare(a.kind, b.kind); c != 0 {
		return c
	}
	if c := cmp.Compare(a.schemaVersion, b.schemaVersion); c != 0 {
		return c
	}
	if c := cmp.Compare(a.stableKey, b.stableKey); c != 0 {
		return c
	}
	if c := cmp.Compare(a.sourceConfidence, b.sourceConfidence); c != 0 {
		return c
	}
	if a.tombstone != b.tombstone {
		if !a.tombstone {
			return -1
		}
		return 1
	}
	return bytes.Compare(a.payload, b.payload)
}

func canonicalFactPayload(payload map[string]any) []byte {
	if len(payload) == 0 {
		return []byte("{}")
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return fmt.Appendf(nil, "%#v", payload)
	}
	return encoded
}

func writeFreshnessString(hasher hash.Hash, value string) {
	writeFreshnessBytes(hasher, []byte(value))
}

func writeFreshnessBytes(hasher hash.Hash, value []byte) {
	var lenBuf [20]byte
	_, _ = hasher.Write(strconv.AppendInt(lenBuf[:0], int64(len(value)), 10))
	_, _ = hasher.Write([]byte{':'})
	_, _ = hasher.Write(value)
	_, _ = hasher.Write([]byte{'\n'})
}
