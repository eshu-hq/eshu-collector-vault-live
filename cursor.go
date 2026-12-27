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
	// CursorUnconfirmedSentinel is emitted as cursor_value (with hold=false
	// and no etag, serial, watermark_at, or metadata) on any committed partial
	// or degraded scan. Because a partial or degraded commit still advances
	// ingestion_scopes.active_generation_id, holding a prior clean digest
	// would let a later recovery to that same Vault state wrongly return
	// unchanged and strand the graph on the degraded generation.
	CursorUnconfirmedSentinel = "vault-live-unconfirmed"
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
// unparsable family) emits its facts in full without copying any stale clean
// digest into generation.freshness_hint and advances the cursor to
// CursorUnconfirmedSentinel (hold=false, empty metadata), logging DecisionHeld
// because no clean digest was confirmed. A clean complete scan advances the
// cursor to its content digest, or collapses to an unchanged result with zero
// facts when the stored cursor is not the unconfirmed sentinel and still
// matches the digest, the config guards, and the age cap.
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
		return result, unconfirmedCursorUpdate(), scopecursor.DecisionHeld
	}
	if hasCoverageWarning(result.Facts) {
		return result, unconfirmedCursorUpdate(), scopecursor.DecisionHeld
	}

	hint := result.Generation.FreshnessHint
	decision := scopecursor.DecisionMiss
	if found {
		decision = scopecursor.DecisionAdvanced
		if state.CursorValue != CursorUnconfirmedSentinel &&
			scopecursor.GuardMatch(state, plan.fingerprint, CursorDigestVersion) {
			switch {
			case scopecursor.BackstopDue(state, plan.now, CursorBackstopMaxAge):
				decision = scopecursor.DecisionBackstopForced
			case hint != "" && state.CursorValue == hint:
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

// unconfirmedCursorUpdate returns the explicit sentinel cursor advance emitted
// on any committed partial or degraded result so the host overwrites any prior
// clean digest.
func unconfirmedCursorUpdate() *scopecursor.Update {
	return &scopecursor.Update{CursorValue: CursorUnconfirmedSentinel}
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
