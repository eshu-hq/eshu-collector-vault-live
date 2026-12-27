// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	"github.com/eshu-hq/eshu-collector-vault-live/internal/scopecursor"
)

const (
	// CursorDigestVersion names the digest algorithm the cursor value comes
	// from. Bump it whenever contentFreshnessHint changes shape: a stored
	// cursor with another version is a guard mismatch and forces a full emit.
	CursorDigestVersion = "vault-live-cursor-v1"
	// CursorBackstopMaxAge caps how long a stored cursor may suppress a full
	// emit. Vault exposes no ETag or 304, so the unchanged decision rests on
	// the content digest alone; the age cap bounds any digest blind spot.
	CursorBackstopMaxAge = 24 * time.Hour

	configFingerprintDomain = "vault_live.config_fingerprint.v1"
)

// cursorPlan carries the per-claim inputs planCursor needs besides the
// stored host state.
type cursorPlan struct {
	fingerprint string
	now         time.Time
}

// planCursor turns a handler result into its final shape plus the optional
// top-level cursor update and the closed diagnostic decision.
//
// A retryable or terminal result never carries a cursor. A partial or
// degraded scan (a coverage-warning fact marks a denied, truncated, or
// unparsable family) holds the stored cursor: the facts still emit in full,
// but the cursor must not advance past an incomplete view. A clean complete
// scan advances the cursor to its content digest, or collapses to an
// unchanged result with zero facts when the stored cursor still matches the
// digest, the config guards, and the age cap.
func planCursor(
	result sdk.Result,
	state scopecursor.State,
	found bool,
	plan cursorPlan,
) (sdk.Result, *scopecursor.Update, scopecursor.Decision) {
	switch result.State {
	case sdk.ResultRetryable, sdk.ResultTerminal:
		return result, nil, ""
	case sdk.ResultPartial:
		return result, scopecursor.Hold(), scopecursor.DecisionHeld
	}
	if hasCoverageWarning(result.Facts) {
		return result, scopecursor.Hold(), scopecursor.DecisionHeld
	}

	hint := result.Generation.FreshnessHint
	decision := scopecursor.DecisionMiss
	if found {
		decision = scopecursor.DecisionAdvanced
		if scopecursor.GuardMatch(state, plan.fingerprint, CursorDigestVersion) {
			switch {
			case scopecursor.BackstopDue(state, plan.now, CursorBackstopMaxAge):
				decision = scopecursor.DecisionBackstopForced
			case state.CursorValue == hint:
				return unchangedResult(result), &scopecursor.Update{
					CursorValue: hint,
					Metadata: scopecursor.NewMetadata(
						plan.fingerprint, CursorDigestVersion, storedFullAt(state), nil),
				}, scopecursor.DecisionUnchanged
			}
		}
	}
	return result, &scopecursor.Update{
		CursorValue: hint,
		Metadata:    scopecursor.NewMetadata(plan.fingerprint, CursorDigestVersion, plan.now, nil),
	}, decision
}

// storedFullAt returns the full_at stamp of the stored cursor so an unchanged
// claim preserves the last full emit time. It is only called after
// BackstopDue reported false, which already proves full_at parses.
func storedFullAt(state scopecursor.State) time.Time {
	fullAt, _ := time.Parse(time.RFC3339Nano, strings.TrimSpace(state.Metadata[scopecursor.MetaFullAt]))
	return fullAt
}

// unchangedResult collapses a complete result to the unchanged shape: zero
// facts, one progress status, and the same generation freshness hint.
func unchangedResult(result sdk.Result) sdk.Result {
	latency := 0
	if len(result.Statuses) > 0 {
		latency = result.Statuses[0].SourceLatencyMS
	}
	result.State = sdk.ResultUnchanged
	result.Facts = nil
	result.Statuses = []sdk.Status{{Class: sdk.StatusProgress, FactCount: 0, SourceLatencyMS: latency}}
	return result
}

// configFingerprint hashes the effective non-secret target config and the
// scope id into the cursor's config guard. It reads only fields that shape
// emitted facts or their provenance; the token, the token env name, the
// redaction key, and any userinfo, query, or fragment of the Vault address
// are never inputs. The result is a bare SHA-256 hex digest, so
// no URL, host name, or path can be recovered from it.
func configFingerprint(target TargetConfig, collectorInstanceID, sourceSystem string) string {
	hasher := sha256.New()
	writeFreshnessString(hasher, configFingerprintDomain)
	for _, field := range []string{
		target.ScopeID,
		target.VaultClusterID,
		target.Namespace,
		// Sanitized: an address may carry basic-auth userinfo or a token query
		// parameter, which must never become hash input.
		sanitizeVaultSourceURI(target.Address),
		sanitizeVaultSourceURI(target.SourceURI),
		target.DisplayName,
		target.Environment,
		target.KubernetesClusterID,
		strconv.FormatBool(target.DiscoverNamespaces),
		collectorInstanceID,
		sourceSystem,
	} {
		writeFreshnessString(hasher, field)
	}
	mounts := make([]string, 0, len(target.KubernetesClusterIDs))
	for mount := range target.KubernetesClusterIDs {
		mounts = append(mounts, mount)
	}
	slices.Sort(mounts)
	writeFreshnessString(hasher, strconv.Itoa(len(mounts)))
	for _, mount := range mounts {
		writeFreshnessString(hasher, mount)
		writeFreshnessString(hasher, target.KubernetesClusterIDs[mount])
	}
	return hex.EncodeToString(hasher.Sum(nil))
}
