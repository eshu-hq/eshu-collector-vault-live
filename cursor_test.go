// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	sdktransport "github.com/eshu-hq/eshu-sdk/collector/transport"

	"github.com/eshu-hq/eshu-collector-vault-live/internal/scopecursor"
)

var cursorTestEpoch = time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)

func cursorTestClient() *fakeVaultClient {
	return &fakeVaultClient{
		authMounts: []AuthMount{{Path: "kubernetes/", Accessor: "acc", Method: "kubernetes"}},
	}
}

func cursorHandler(t *testing.T, now time.Time, client Client, log *bytes.Buffer) Handler {
	t.Helper()
	handler := Handler{
		Getenv:       testHandlerEnv(t, "s.test-token"),
		Now:          func() time.Time { return now },
		NewCollector: fakeCollectClient(client),
	}
	if log != nil {
		handler.Log = log
	}
	return handler
}

func cursorRequest(t *testing.T, config map[string]any) sdk.Request {
	t.Helper()
	return sdk.Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           testClaim(t),
		Contract:        Contract(),
		Config:          config,
	}
}

// hostConfig simulates the host: it injects the update a previous claim
// returned as host_scope_cursor into a copy of the activation config.
func hostConfig(t *testing.T, base map[string]any, update *scopecursor.Update) map[string]any {
	t.Helper()
	if update == nil || update.Hold {
		t.Fatalf("hostConfig needs an advancing update, got %+v", update)
	}
	out := make(map[string]any, len(base)+1)
	for k, v := range base {
		out[k] = v
	}
	wire := map[string]any{
		"cursor_value": update.CursorValue,
		"cas_version":  json.Number("3"),
		"updated_at":   cursorTestEpoch.Format(time.RFC3339Nano),
	}
	if len(update.Metadata) > 0 {
		metadata := make(map[string]any, len(update.Metadata))
		for k, v := range update.Metadata {
			metadata[k] = v
		}
		wire["metadata"] = metadata
	}
	out[scopecursor.HostConfigKey] = wire
	return out
}

func assertUnconfirmedSentinelUpdate(t *testing.T, result sdk.Result, update *scopecursor.Update) {
	t.Helper()
	if update == nil || update.Hold || update.CursorValue != CursorUnconfirmedSentinel ||
		update.ETag != "" || update.Serial != "" || update.WatermarkAt != "" || len(update.Metadata) != 0 {
		t.Fatalf("update = %+v, want explicit unconfirmed sentinel advance {CursorValue:%q}", update, CursorUnconfirmedSentinel)
	}
	raw, err := scopecursor.MarshalResult(result, update)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		Cursor map[string]any `json:"cursor"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	if len(wire.Cursor) != 1 || wire.Cursor["cursor_value"] != CursorUnconfirmedSentinel {
		t.Fatalf("wire cursor = %v, want exactly {cursor_value:%q}", wire.Cursor, CursorUnconfirmedSentinel)
	}
}

func mustHandleCursor(
	t *testing.T,
	handler Handler,
	config map[string]any,
) (sdk.Result, *scopecursor.Update) {
	t.Helper()
	result, update, err := handler.HandleWithCursor(context.Background(), cursorRequest(t, config))
	if err != nil {
		t.Fatalf("HandleWithCursor() error = %v, want nil", err)
	}
	mustValidate(t, result)
	if update != nil {
		if err := scopecursor.ValidateUpdate(update); err != nil {
			t.Fatalf("ValidateUpdate() error = %v", err)
		}
		if _, err := scopecursor.MarshalResult(result, update); err != nil {
			t.Fatalf("MarshalResult() error = %v", err)
		}
	}
	return result, update
}

func decisions(t *testing.T, log *bytes.Buffer) []string {
	t.Helper()
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(log.String()), "\n") {
		var record struct {
			Event    string `json:"event"`
			Decision string `json:"cursor_decision"`
			Reason   string `json:"reason"`
		}
		if json.Unmarshal([]byte(line), &record) != nil || record.Event != "scope_cursor" {
			continue
		}
		entry := record.Decision
		if record.Reason != "" {
			entry += ":" + record.Reason
		}
		out = append(out, entry)
	}
	return out
}

func wantDecisions(t *testing.T, log *bytes.Buffer, want ...string) {
	t.Helper()
	got := decisions(t, log)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("cursor decisions = %v, want %v\nlog:\n%s", got, want, log.String())
	}
}

func TestHandleFirstClaimAdvancesCursor(t *testing.T) {
	t.Parallel()

	var log bytes.Buffer
	handler := cursorHandler(t, cursorTestEpoch, cursorTestClient(), &log)
	result, update := mustHandleCursor(t, handler, testHandlerSettings())

	if result.State != sdk.ResultComplete || len(result.Facts) == 0 {
		t.Fatalf("State=%q facts=%d, want complete with facts", result.State, len(result.Facts))
	}
	if update == nil || update.Hold {
		t.Fatalf("update = %+v, want an advancing cursor", update)
	}
	if update.CursorValue != result.Generation.FreshnessHint {
		t.Fatalf("cursor_value = %q, want freshness hint %q", update.CursorValue, result.Generation.FreshnessHint)
	}
	if update.Metadata[scopecursor.MetaDigestVersion] != CursorDigestVersion {
		t.Fatalf("digest_version = %q, want %q", update.Metadata[scopecursor.MetaDigestVersion], CursorDigestVersion)
	}
	if fp := update.Metadata[scopecursor.MetaConfigFingerprint]; len(fp) != 64 {
		t.Fatalf("config_fingerprint = %q, want 64-hex sha256", fp)
	}
	if update.Metadata[scopecursor.MetaFullAt] != cursorTestEpoch.Format(time.RFC3339) {
		t.Fatalf("full_at = %q, want %q", update.Metadata[scopecursor.MetaFullAt], cursorTestEpoch.Format(time.RFC3339))
	}
	wantDecisions(t, &log, "miss")
}

func TestHandleSecondClaimUnchangedEmitsZeroFacts(t *testing.T) {
	t.Parallel()

	_, first := mustHandleCursor(t, cursorHandler(t, cursorTestEpoch, cursorTestClient(), nil), testHandlerSettings())

	later := cursorTestEpoch.Add(3 * time.Hour)
	var log bytes.Buffer
	handler := cursorHandler(t, later, cursorTestClient(), &log)
	result, update := mustHandleCursor(t, handler, hostConfig(t, testHandlerSettings(), first))

	if result.State != sdk.ResultUnchanged {
		t.Fatalf("State = %q, want unchanged", result.State)
	}
	if len(result.Facts) != 0 {
		t.Fatalf("facts = %d, want 0 on unchanged", len(result.Facts))
	}
	if len(result.Statuses) != 1 || result.Statuses[0].Class != sdk.StatusProgress || result.Statuses[0].FactCount != 0 {
		t.Fatalf("statuses = %+v, want one progress status with fact_count 0", result.Statuses)
	}
	if result.Generation.FreshnessHint != first.CursorValue {
		t.Fatalf("freshness hint = %q, want %q", result.Generation.FreshnessHint, first.CursorValue)
	}
	if update == nil || update.Hold || update.CursorValue != first.CursorValue {
		t.Fatalf("update = %+v, want the preserved cursor", update)
	}
	if update.Metadata[scopecursor.MetaFullAt] != first.Metadata[scopecursor.MetaFullAt] {
		t.Fatalf("full_at moved on unchanged: %q -> %q",
			first.Metadata[scopecursor.MetaFullAt], update.Metadata[scopecursor.MetaFullAt])
	}
	wantDecisions(t, &log, "unchanged")
}

func TestHandleContentChangeForcesFullEmit(t *testing.T) {
	t.Parallel()

	_, first := mustHandleCursor(t, cursorHandler(t, cursorTestEpoch, cursorTestClient(), nil), testHandlerSettings())
	later := cursorTestEpoch.Add(time.Hour)

	tests := []struct {
		name   string
		client Client
	}{
		{
			name: "auth mount added",
			client: &fakeVaultClient{authMounts: []AuthMount{
				{Path: "kubernetes/", Accessor: "acc", Method: "kubernetes"},
				{Path: "approle/", Accessor: "acc2", Method: "approle"},
			}},
		},
		{
			name:   "auth mount deleted",
			client: &fakeVaultClient{},
		},
		{
			name: "mount accessor changed",
			client: &fakeVaultClient{authMounts: []AuthMount{
				{Path: "kubernetes/", Accessor: "acc-rotated", Method: "kubernetes"},
			}},
		},
		{
			name: "policy added",
			client: &fakeVaultClient{
				authMounts:  []AuthMount{{Path: "kubernetes/", Accessor: "acc", Method: "kubernetes"}},
				aclPolicies: []ACLPolicy{{PolicyName: "reader", PolicyHash: "h1"}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var log bytes.Buffer
			handler := cursorHandler(t, later, tt.client, &log)
			result, update := mustHandleCursor(t, handler, hostConfig(t, testHandlerSettings(), first))

			if result.State != sdk.ResultComplete {
				t.Fatalf("State = %q, want complete", result.State)
			}
			if update == nil || update.Hold || update.CursorValue == first.CursorValue {
				t.Fatalf("update = %+v, want a cursor advanced past %q", update, first.CursorValue)
			}
			if update.CursorValue != result.Generation.FreshnessHint {
				t.Fatalf("cursor_value = %q, want %q", update.CursorValue, result.Generation.FreshnessHint)
			}
			if update.Metadata[scopecursor.MetaFullAt] != later.Format(time.RFC3339) {
				t.Fatalf("full_at = %q, want refreshed to %q", update.Metadata[scopecursor.MetaFullAt], later.Format(time.RFC3339))
			}
			wantDecisions(t, &log, "advanced")
		})
	}
}

func TestHandleDegradedScanEmitsUnconfirmedSentinel(t *testing.T) {
	t.Parallel()

	degraded := aclFailClient{cursorTestClient()}

	t.Run("no stored cursor", func(t *testing.T) {
		t.Parallel()
		var log bytes.Buffer
		result, update := mustHandleCursor(t, cursorHandler(t, cursorTestEpoch, degraded, &log), testHandlerSettings())
		if !hasCoverageWarning(result.Facts) {
			t.Fatal("expected a coverage warning fact in the degraded scan")
		}
		if !strings.HasPrefix(result.Generation.FreshnessHint, "partial:") {
			t.Fatalf("freshness_hint = %q, want partial:<sha256>", result.Generation.FreshnessHint)
		}
		assertUnconfirmedSentinelUpdate(t, result, update)
		wantDecisions(t, &log, "held")
	})

	t.Run("matching stored cursor emits unconfirmed sentinel without copying stale clean hint", func(t *testing.T) {
		t.Parallel()
		_, first := mustHandleCursor(t, cursorHandler(t, cursorTestEpoch, cursorTestClient(), nil), testHandlerSettings())
		var log bytes.Buffer
		result, update := mustHandleCursor(t,
			cursorHandler(t, cursorTestEpoch.Add(time.Hour), degraded, &log),
			hostConfig(t, testHandlerSettings(), first))
		if result.State == sdk.ResultUnchanged || len(result.Facts) == 0 {
			t.Fatalf("State=%q facts=%d, a degraded scan must emit its facts", result.State, len(result.Facts))
		}
		if !strings.HasPrefix(result.Generation.FreshnessHint, "partial:") || result.Generation.FreshnessHint == first.CursorValue {
			t.Fatalf("freshness_hint = %q, must not copy stale clean digest %q", result.Generation.FreshnessHint, first.CursorValue)
		}
		assertUnconfirmedSentinelUpdate(t, result, update)
		wantDecisions(t, &log, "held")
	})
}

func TestPlanCursorPartialStateEmitsUnconfirmedSentinel(t *testing.T) {
	t.Parallel()

	stored := scopecursor.State{
		CursorValue: "complete:" + strings.Repeat("b", 64),
		Metadata:    scopecursor.NewMetadata(strings.Repeat("a", 64), CursorDigestVersion, cursorTestEpoch, nil),
	}
	result := sdk.Result{State: sdk.ResultPartial, Generation: sdk.Generation{FreshnessHint: "partial:abc"}}
	got, update, decision := planCursor(result, stored, true, cursorPlan{
		fingerprint: strings.Repeat("a", 64), now: cursorTestEpoch.Add(time.Hour),
	})
	if got.State != sdk.ResultPartial || got.Generation.FreshnessHint != "partial:abc" {
		t.Fatalf("result = %+v, want ResultPartial keeping its own freshness_hint", got)
	}
	if decision != scopecursor.DecisionHeld {
		t.Fatalf("decision = %q, want held", decision)
	}
	assertUnconfirmedSentinelUpdate(t, got, update)
}

func TestPlanCursorRetryableAndTerminalNeverCarryCursor(t *testing.T) {
	t.Parallel()

	for _, state := range []sdk.ResultState{sdk.ResultRetryable, sdk.ResultTerminal} {
		result := sdk.Result{State: state}
		_, update, decision := planCursor(result, scopecursor.State{}, false, cursorPlan{now: cursorTestEpoch})
		if update != nil || decision != "" {
			t.Fatalf("state %q: update=%+v decision=%q, want none", state, update, decision)
		}
	}
}

// failingAuthClient fails the root probe with a retryable HTTP status.
type failingAuthClient struct{ *fakeVaultClient }

func (failingAuthClient) ListAuthMounts(context.Context) ([]AuthMount, error) {
	return nil, sdktransport.HTTPError{Provider: "vault", StatusCode: 503}
}

func TestHandleFailureResultsNeverCarryCursor(t *testing.T) {
	t.Parallel()

	_, first := mustHandleCursor(t, cursorHandler(t, cursorTestEpoch, cursorTestClient(), nil), testHandlerSettings())
	withCursor := hostConfig(t, testHandlerSettings(), first)

	t.Run("retryable source failure", func(t *testing.T) {
		t.Parallel()
		var log bytes.Buffer
		result, update := mustHandleCursor(t, cursorHandler(t, cursorTestEpoch, failingAuthClient{cursorTestClient()}, &log), withCursor)
		if result.State != sdk.ResultRetryable || update != nil {
			t.Fatalf("State=%q update=%+v, want retryable with no cursor", result.State, update)
		}
		wantDecisions(t, &log)
	})
	t.Run("unknown scope", func(t *testing.T) {
		t.Parallel()
		request := cursorRequest(t, withCursor)
		request.Claim.Scope.ID = "vault_live:missing-scope"
		result, update, err := cursorHandler(t, cursorTestEpoch, cursorTestClient(), nil).
			HandleWithCursor(context.Background(), request)
		if err != nil || result.State != sdk.ResultRetryable || update != nil {
			t.Fatalf("err=%v State=%q update=%+v, want retryable with no cursor", err, result.State, update)
		}
	})
	t.Run("terminal invalid config", func(t *testing.T) {
		t.Parallel()
		config := map[string]any{scopecursor.HostConfigKey: map[string]any{"cursor_value": "x"}}
		result, update := mustHandleCursor(t, cursorHandler(t, cursorTestEpoch, cursorTestClient(), nil), config)
		if result.State != sdk.ResultTerminal || update != nil {
			t.Fatalf("State=%q update=%+v, want terminal with no cursor", result.State, update)
		}
	})
}

func TestHandleLegacyEntryIgnoresHostCursor(t *testing.T) {
	t.Parallel()

	_, first := mustHandleCursor(t, cursorHandler(t, cursorTestEpoch, cursorTestClient(), nil), testHandlerSettings())
	var log bytes.Buffer
	handler := cursorHandler(t, cursorTestEpoch.Add(time.Hour), cursorTestClient(), &log)
	result := mustHandle(t, handler, testClaim(t), hostConfig(t, testHandlerSettings(), first))
	if result.State != sdk.ResultComplete || len(result.Facts) == 0 {
		t.Fatalf("State=%q facts=%d, want the plain complete path", result.State, len(result.Facts))
	}
	wantDecisions(t, &log)
}
