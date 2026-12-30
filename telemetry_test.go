// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	sdkotel "github.com/eshu-hq/eshu-sdk/otel"
	"github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract"
	"github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract/thirdparty"
	"go.opentelemetry.io/otel/codes"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/eshu-hq/eshu-collector-vault-live/document"
	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
)

type testTelemetryHarness struct {
	tel      *Telemetry
	reader   *sdkmetric.ManualReader
	recorder *tracetest.SpanRecorder
	tp       *sdktrace.TracerProvider
	mp       *sdkmetric.MeterProvider
	logBuf   *bytes.Buffer
}

func newTestTelemetryHarness(t *testing.T) *testTelemetryHarness {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	recorder := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	var logBuf bytes.Buffer
	b, err := telemetrycontract.NewBootstrap(ServiceName)
	if err != nil {
		t.Fatalf("NewBootstrap() error = %v", err)
	}
	logger := telemetrycontract.NewLoggerWithWriter(b, "collector", "collector", &logBuf)
	tel, err := NewTelemetry(tp.Tracer(b.TracerName), mp.Meter(b.MeterName), logger)
	if err != nil {
		t.Fatalf("NewTelemetry() error = %v", err)
	}
	t.Cleanup(func() {
		_ = tp.Shutdown(context.Background())
		_ = mp.Shutdown(context.Background())
	})
	return &testTelemetryHarness{
		tel:      tel,
		reader:   reader,
		recorder: recorder,
		tp:       tp,
		mp:       mp,
		logBuf:   &logBuf,
	}
}

func (h *testTelemetryHarness) collectTelemetry(t *testing.T) *sdk.Telemetry {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := h.reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("ManualReader.Collect() error = %v", err)
	}
	tel, err := sdkotel.ConvertResourceMetrics(rm)
	if err != nil {
		t.Fatalf("ConvertResourceMetrics() error = %v", err)
	}
	return tel
}

func TestTelemetryNilSafety(t *testing.T) {
	t.Parallel()

	var nilTel *Telemetry
	if nilTel.Logger() != nil {
		t.Fatal("nil Telemetry.Logger() must be nil")
	}
	ctx, span := nilTel.StartSnapshotSpan(context.Background())
	span.End()
	ctx, apiSpan := nilTel.StartAPIRequestSpan(ctx, true)
	apiSpan.End()
	FinishSnapshotSpan(nil, "complete", "", 1, 0, scopecursor.DecisionMiss, false)
	nilTel.RecordClaim(ctx, "complete", "", time.Second)
	nilTel.RecordFacts(ctx, []sdk.Fact{{Kind: document.KindAuthMount}})
	nilTel.RecordCoverageWarning(ctx, vaultFamilyACLPolicies, gapPermissionDenied)
	nilTel.RecordAPIRequest(ctx, false, apiStatus2xx, time.Millisecond)
	nilTel.RecordCursorDecision(ctx, scopecursor.DecisionMiss)
	nilTel.RecordSourceRedaction(ctx, thirdparty.FieldClassURIUserinfo)

	if got := WithTelemetry(context.Background(), nil); got == nil {
		t.Fatal("WithTelemetry(bg, nil) returned nil")
	}
	if telemetryFromContext(context.Background()) != nil {
		t.Fatal("telemetryFromContext(bg) must be nil")
	}
	tel, err := NewTelemetry(nil, nil, nil)
	if err != nil || tel == nil {
		t.Fatalf("NewTelemetry(nil, nil, nil) = (%v, %v)", tel, err)
	}
}

func TestTelemetryExplicitBucketsAndClosedSetAllowlists(t *testing.T) {
	t.Parallel()

	h := newTestTelemetryHarness(t)
	ctx := context.Background()

	// Feed hostile / unallowlisted values alongside valid ones.
	const canary = "hvs.CANARY-SECRET-ALLOWLIST-99"
	h.tel.RecordClaim(ctx, "complete", "", 250*time.Millisecond)
	h.tel.RecordClaim(ctx, "hostile://"+canary, "https://vault.internal/"+canary, 150*time.Millisecond)
	h.tel.RecordFacts(ctx, []sdk.Fact{
		{Kind: document.KindAuthMount},
		{Kind: document.KindIdentityGroup},
		{Kind: "hostile_kind_" + canary},
	})
	h.tel.RecordCoverageWarning(ctx, vaultFamilyACLPolicies, gapPermissionDenied)
	h.tel.RecordCoverageWarning(ctx, "secret/data/"+canary, gapPermissionDenied)
	h.tel.RecordCoverageWarning(ctx, vaultFamilyACLPolicies, "raw_error_"+canary)
	h.tel.RecordAPIRequest(ctx, true, apiStatus2xx, 40*time.Millisecond)
	h.tel.RecordAPIRequest(ctx, false, "https://"+canary, 10*time.Millisecond)
	h.tel.RecordCursorDecision(ctx, scopecursor.DecisionAdvanced)
	h.tel.RecordCursorDecision(ctx, scopecursor.Decision("hostile_"+canary))
	h.tel.RecordSourceRedaction(ctx, thirdparty.FieldClassURIUserinfo)
	h.tel.RecordSourceRedaction(ctx, thirdparty.FieldClassURIQuery)
	h.tel.RecordSourceRedaction(ctx, thirdparty.FieldClassURIFragment)
	h.tel.RecordSourceRedaction(ctx, "raw_token_"+canary)

	got := h.collectTelemetry(t)
	if got == nil {
		t.Fatal("expected non-nil telemetry")
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal telemetry: %v", err)
	}
	if strings.Contains(string(raw), canary) {
		t.Fatalf("hostile canary leaked into telemetry labels: %s", raw)
	}

	// Verify explicit seconds histogram buckets (Trap 3).
	histBounds := map[string][]float64{}
	for _, hist := range got.Histograms {
		histBounds[hist.Name] = hist.Bounds
	}
	if !reflect.DeepEqual(histBounds[MetricClaimDurationSeconds], claimDurationBucketsSeconds) {
		t.Fatalf("%s bounds = %v, want %v", MetricClaimDurationSeconds, histBounds[MetricClaimDurationSeconds], claimDurationBucketsSeconds)
	}
	if !reflect.DeepEqual(histBounds[MetricAPIRequestDurationSeconds], apiDurationBucketsSeconds) {
		t.Fatalf("%s bounds = %v, want %v", MetricAPIRequestDurationSeconds, histBounds[MetricAPIRequestDurationSeconds], apiDurationBucketsSeconds)
	}

	// Verify all three source redaction field_class series were recorded.
	redactions := map[string]float64{}
	for _, c := range got.Counters {
		if c.Name == MetricSourceRedactionsTotal {
			redactions[c.Labels[thirdparty.MetricDimensionFieldClass]] = c.Value
		}
	}
	for _, want := range []string{
		thirdparty.FieldClassURIUserinfo,
		thirdparty.FieldClassURIQuery,
		thirdparty.FieldClassURIFragment,
	} {
		if redactions[want] != 1 {
			t.Fatalf("%s{field_class=%q} = %v, want 1", MetricSourceRedactionsTotal, want, redactions[want])
		}
	}
	if len(redactions) != 3 {
		t.Fatalf("unexpected extra redaction series: %+v", redactions)
	}
}

func TestHandlerEmitsSpansMetricsRedactionsAndTraceCorrelatedLogs(t *testing.T) {
	t.Parallel()

	h := newTestTelemetryHarness(t)
	const wantTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	const parentSpanID = "00f067aa0ba902b7"
	parentCtx := sdkotel.ExtractTraceContext(context.Background(), &sdk.TraceContext{
		Traceparent: "00-" + wantTraceID + "-" + parentSpanID + "-01",
	})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/sys/auth":
			_, _ = w.Write([]byte(`{"data":{"kubernetes/":{"type":"kubernetes","accessor":"acc"}}}`))
		case "/v1/sys/mounts":
			_, _ = w.Write([]byte(`{"data":{"secret/":{"type":"kv","accessor":"kv","options":{"version":"2"}}}}`))
		case "/v1/sys/policies/acl":
			w.WriteHeader(http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	settings := testHandlerSettings()
	targetMap := settings["targets"].([]any)[0].(map[string]any)
	targetMap["address"] = server.URL
	targetMap["source_uri"] = "https://u:CANARY-PASS-77@vault.internal:8200/v1/sys/auth?token=CANARY-Q#CANARY-F"

	handler := Handler{
		Getenv:    testHandlerEnv(t, "hvs.CANARY-TOKEN-88"),
		Telemetry: h.tel,
	}
	res, update, err := handler.HandleWithCursor(parentCtx, sdk.Request{
		ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
		Claim:           testClaim(t),
		Contract:        Contract(),
		Config:          settings,
	})
	if err != nil {
		t.Fatalf("HandleWithCursor() error = %v", err)
	}
	if res.State != sdk.ResultComplete || update == nil {
		t.Fatalf("State=%q update=%+v", res.State, update)
	}

	// Verify spans are parented to the host W3C trace context and contain no secrets.
	ended := h.recorder.Ended()
	if len(ended) < 2 {
		t.Fatalf("ended spans = %d, want snapshot + api_request spans", len(ended))
	}
	var sawSnapshot, sawAPI, sawAPI403 bool
	for _, sp := range ended {
		if sp.SpanContext().TraceID().String() != wantTraceID {
			t.Fatalf("span %q trace_id = %s, want %s", sp.Name(), sp.SpanContext().TraceID(), wantTraceID)
		}
		for _, attr := range sp.Attributes() {
			val := attr.Value.String()
			for _, secret := range []string{"CANARY", "vault.internal", "127.0.0.1", "sys/auth", "admin"} {
				if strings.Contains(val, secret) {
					t.Fatalf("span %q attr %s=%q leaked forbidden Vault detail %q", sp.Name(), attr.Key, val, secret)
				}
			}
		}
		switch sp.Name() {
		case SpanVaultLiveSnapshot:
			sawSnapshot = true
			if sp.Parent().SpanID().String() != parentSpanID {
				t.Fatalf("snapshot parent span = %s, want %s", sp.Parent().SpanID(), parentSpanID)
			}
			if sp.Status().Code != codes.Ok {
				t.Fatalf("snapshot status = %+v, want Ok", sp.Status())
			}
		case SpanVaultLiveAPIRequest:
			sawAPI = true
			if sp.Status().Code == codes.Error && sp.Status().Description == apiStatus403 {
				sawAPI403 = true
			}
		}
	}
	if !sawSnapshot || !sawAPI || !sawAPI403 {
		t.Fatalf("spans sawSnapshot=%t sawAPI=%t sawAPI403=%t", sawSnapshot, sawAPI, sawAPI403)
	}

	// Verify canonical trace-correlated JSON logs on stderr.
	lines := strings.Split(strings.TrimSpace(h.logBuf.String()), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected complete + scope_cursor log lines, got %q", h.logBuf.String())
	}
	var sawScopeCursor bool
	for _, line := range lines {
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("non-JSON log line %q: %v", line, err)
		}
		if rec["trace_id"] != wantTraceID || rec["service_name"] != ServiceName {
			t.Fatalf("log line missing canonical trace correlation: %s", line)
		}
		if rec["event"] == "scope_cursor" {
			sawScopeCursor = true
			if rec["severity_text"] != "INFO" {
				t.Fatalf("scope_cursor severity_text = %v, want INFO: %s", rec["severity_text"], line)
			}
			if spanID, _ := rec["span_id"].(string); spanID == "" {
				t.Fatalf("scope_cursor span_id = %v, want non-empty: %s", rec["span_id"], line)
			}
		}
		for _, secret := range []string{"CANARY", "vault.internal", "127.0.0.1"} {
			if strings.Contains(line, secret) {
				t.Fatalf("log line leaked secret %q: %s", secret, line)
			}
		}
	}
	if !sawScopeCursor {
		t.Fatalf("expected scope_cursor log line in stderr:\n%s", h.logBuf.String())
	}

	// Verify metrics including coverage warning and source redactions.
	tel := h.collectTelemetry(t)
	if _, err := sdk.NewValidator(Contract()).ValidateResult(sdk.Result{
		ProtocolVersion: res.ProtocolVersion,
		State:           res.State,
		Claim:           res.Claim,
		Generation:      res.Generation,
		Facts:           res.Facts,
		Statuses:        res.Statuses,
		Telemetry:       tel,
	}); err != nil {
		t.Fatalf("ValidateResult(with telemetry) error = %v", err)
	}
	seen := map[string]bool{}
	for _, c := range tel.Counters {
		seen[c.Name] = true
	}
	for _, wantMetric := range []string{
		MetricClaimsTotal,
		MetricFactsEmittedTotal,
		MetricCoverageWarningsTotal,
		MetricAPIRequestsTotal,
		MetricCursorDecisionsTotal,
		MetricSourceRedactionsTotal,
	} {
		if !seen[wantMetric] {
			t.Errorf("missing expected counter %q in %+v", wantMetric, tel.Counters)
		}
	}
}

func TestHandlerFailurePathsSetSpanErrorStatus(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		setup     func(t *testing.T) (Handler, sdk.Request)
		wantErr   bool
		wantClass string
	}{
		{
			name: "invalid config",
			setup: func(t *testing.T) (Handler, sdk.Request) {
				return Handler{}, sdk.Request{
					ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
					Claim:           testClaim(t),
					Contract:        Contract(),
					Config:          map[string]any{},
				}
			},
			wantClass: FailureInvalidConfig,
		},
		{
			name: "unknown scope",
			setup: func(t *testing.T) (Handler, sdk.Request) {
				c := testClaim(t)
				c.Scope.ID = "vault_live:missing"
				return Handler{Getenv: testHandlerEnv(t, "s.tok")}, sdk.Request{
					ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
					Claim:           c,
					Contract:        Contract(),
					Config:          testHandlerSettings(),
				}
			},
			wantClass: FailureUnknownScope,
		},
		{
			name: "auth denied",
			setup: func(t *testing.T) (Handler, sdk.Request) {
				return Handler{
						Getenv:       testHandlerEnv(t, "s.tok"),
						NewCollector: fakeCollectClient(authFailClient{&fakeVaultClient{}}),
					}, sdk.Request{
						ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
						Claim:           testClaim(t),
						Contract:        Contract(),
						Config:          testHandlerSettings(),
					}
			},
			wantClass: errorClassAuthDenied,
		},
		{
			name: "foreign collector kind",
			setup: func(t *testing.T) (Handler, sdk.Request) {
				c := testClaim(t)
				c.CollectorKind = "jira"
				return Handler{}, sdk.Request{
					ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
					Claim:           c,
					Contract:        Contract(),
					Config:          testHandlerSettings(),
				}
			},
			wantErr:   true,
			wantClass: "invalid_claim",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newTestTelemetryHarness(t)
			handler, req := tc.setup(t)
			handler.Telemetry = h.tel
			_, err := handler.Handle(context.Background(), req)
			if (err != nil) != tc.wantErr {
				t.Fatalf("Handle() err = %v, wantErr = %t", err, tc.wantErr)
			}
			ended := h.recorder.Ended()
			if len(ended) != 1 {
				t.Fatalf("ended spans = %d, want 1", len(ended))
			}
			sp := ended[0]
			if sp.Name() != SpanVaultLiveSnapshot {
				t.Fatalf("span name = %q, want %q", sp.Name(), SpanVaultLiveSnapshot)
			}
			if sp.Status().Code != codes.Error || sp.Status().Description != tc.wantClass {
				t.Fatalf("span status = (%v, %q), want (Error, %q)", sp.Status().Code, sp.Status().Description, tc.wantClass)
			}
		})
	}
}

type authFailClient struct{ *fakeVaultClient }

func (authFailClient) ListAuthMounts(context.Context) ([]AuthMount, error) {
	return nil, vaultAuthError{statusCode: http.StatusUnauthorized}
}
