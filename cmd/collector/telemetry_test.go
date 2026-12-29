// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	collector "github.com/eshu-hq/eshu-collector-vault-live"
	"github.com/eshu-hq/eshu-collector-vault-live/internal/scopecursor"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func claimV1Alpha3WithTrace(baseURL string, t *testing.T, tc *sdk.TraceContext) string {
	t.Helper()
	contract := collector.Contract()
	contract.ProtocolVersion = sdk.ProtocolVersionV1Alpha3
	payload := map[string]any{
		"protocol_version": sdk.ProtocolVersionV1Alpha3,
		"claim": map[string]any{
			"component_id":   collector.ComponentID,
			"instance_id":    "vault-live-1",
			"collector_kind": collector.CollectorKind,
			"source_system":  collector.CollectorKind,
			"scope":          map[string]any{"id": claimScope(t), "kind": "vault_cluster"},
			"source_run_id":  "run-1",
			"generation_id":  "vault_live:generation-9",
			"work_item_id":   "work-1",
			"fencing_token":  "7",
			"attempt":        1,
			"deadline":       time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
			"config_handle":  "component-config:vault-test",
		},
		"contract": contract,
		"config": map[string]any{
			"collector_instance_id": "vault-live-1",
			"targets": []any{map[string]any{
				"vault_cluster_id": testClusterID,
				"namespace":        testNamespace,
				"address":          baseURL,
				"token_env":        testTokenEnvVar,
				"source_uri":       baseURL,
			}},
		},
	}
	if tc != nil {
		payload["trace_context"] = tc
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// Trap 1: Enforce MaxResultBytes AFTER attaching Result.Telemetry; when
// attaching pushes encoded JSON over budget, drop Result.Telemetry = nil and
// log bounded canonical stderr WARN so facts survive.
func TestServeClaimPostTelemetryByteCapDropsTelemetryAndPreservesFacts(t *testing.T) {
	t.Parallel()

	server := stubVault(t)
	raw := claimFor(server.URL, t)
	fixedNow := func() time.Time { return time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC) }

	// Measure baseline size without telemetry.
	var withoutTelOut bytes.Buffer
	plainHandler := collector.Handler{Getenv: testGetenv, Now: fixedNow}
	if err := serveClaim(context.Background(), strings.NewReader(raw), &withoutTelOut, plainHandler.HandleWithCursor, defaultRunnerOptions()); err != nil {
		t.Fatalf("baseline serveClaim error = %v", err)
	}
	// Measure size with telemetry attached.
	var withTelOut, withTelErr bytes.Buffer
	telHandler := collector.Handler{Getenv: testGetenv, Now: fixedNow}
	optsWithTel := claimRunnerOptions(&withTelErr, testGetenv)
	if err := serveClaim(context.Background(), strings.NewReader(raw), &withTelOut, telHandler.HandleWithCursor, optsWithTel); err != nil {
		t.Fatalf("telemetry serveClaim error = %v", err)
	}
	withWire := decodeStdout(t, bytes.NewBuffer(withTelOut.Bytes()))
	if withWire.Telemetry == nil || len(withWire.Telemetry.Counters) == 0 || len(withWire.Telemetry.Histograms) == 0 {
		t.Fatalf("expected populated Result.Telemetry, got %+v", withWire.Telemetry)
	}
	if withTelOut.Len() <= withoutTelOut.Len() {
		t.Fatalf("expected telemetry to grow payload: with=%d without=%d", withTelOut.Len(), withoutTelOut.Len())
	}

	// Set budget tight enough for facts + cursor, but too tight for telemetry.
	var tightOut, tightErr bytes.Buffer
	tightOpts := claimRunnerOptions(&tightErr, testGetenv)
	tightOpts.maxResultBytes = int64(withoutTelOut.Len())
	if err := serveClaim(context.Background(), strings.NewReader(raw), &tightOut, telHandler.HandleWithCursor, tightOpts); err != nil {
		t.Fatalf("tight-budget serveClaim error = %v, want facts to survive", err)
	}
	if int64(tightOut.Len()) > tightOpts.maxResultBytes {
		t.Fatalf("output %d bytes exceeded budget %d", tightOut.Len(), tightOpts.maxResultBytes)
	}
	droppedWire := decodeStdout(t, &tightOut)
	if droppedWire.Telemetry != nil {
		t.Fatalf("expected Result.Telemetry to be dropped, got %+v", droppedWire.Telemetry)
	}
	if len(droppedWire.Facts) != 2 || droppedWire.State != sdk.ResultComplete {
		t.Fatalf("facts must survive telemetry drop: state=%q facts=%d", droppedWire.State, len(droppedWire.Facts))
	}
	if !strings.Contains(tightErr.String(), `"event":"telemetry_dropped"`) ||
		!strings.Contains(tightErr.String(), `"reason":"result_budget_exceeded"`) ||
		!strings.Contains(tightErr.String(), `"severity_text":"WARN"`) {
		t.Fatalf("stderr missing canonical WARN for dropped telemetry: %s", tightErr.String())
	}

	// Budget below facts alone still fails closed.
	var tooSmallOut, tooSmallErr bytes.Buffer
	tooSmallOpts := claimRunnerOptions(&tooSmallErr, testGetenv)
	tooSmallOpts.maxResultBytes = int64(withoutTelOut.Len()) - 1
	err := serveClaim(context.Background(), strings.NewReader(raw), &tooSmallOut, telHandler.HandleWithCursor, tooSmallOpts)
	if err == nil || err.Error() != "command result limit exceeded" || tooSmallOut.Len() != 0 {
		t.Fatalf("err=%v stdout=%d, want result limit exceeded with empty stdout", err, tooSmallOut.Len())
	}
}

// Trap 2: Cancel-safe collect & shutdown using context.WithoutCancel(ctx),
// plus bounded rt.Logger.Warn without raw err.Error() on non-nil errors.
func TestTelemetrySessionCancelSafeCollectAndShutdown(t *testing.T) {
	t.Parallel()

	var stderr bytes.Buffer
	recorder := tracetest.NewSpanRecorder()
	tracedCtx, session := startTelemetrySession(context.Background(), &telemetryOptions{
		serviceName:    collector.ServiceName,
		serviceVersion: collector.ComponentVersion,
		logWriter:      &stderr,
		getenv:         testGetenv,
		spanProcessor:  recorder,
	}, sdk.Request{ProtocolVersion: sdk.ProtocolVersionV1Alpha1})

	spanCtx, span := session.tel.StartSnapshotSpan(tracedCtx)
	session.tel.RecordClaim(spanCtx, "complete", "", 50*time.Millisecond)
	collector.FinishSnapshotSpan(span, "complete", "", 2, 0, scopecursor.DecisionMiss, false)
	span.End()

	// Cancel the context BEFORE calling collect and shutdown.
	canceledCtx, cancel := context.WithCancel(tracedCtx)
	cancel()

	collected := session.collect(canceledCtx)
	if collected == nil || len(collected.Counters) == 0 || len(collected.Histograms) == 0 {
		t.Fatalf("collect(canceledCtx) = %+v, want metrics via context.WithoutCancel", collected)
	}
	session.shutdown(canceledCtx)
	if len(recorder.Ended()) != 1 {
		t.Fatalf("ended spans after shutdown(canceledCtx) = %d, want 1", len(recorder.Ended()))
	}

	// Non-nil collect/shutdown errors must log bounded canonical WARN and never raw err.Error().
	const collectCanary = "RAW-COLLECT-CANARY-SECRET-123"
	const shutdownCanary = "RAW-SHUTDOWN-CANARY-SECRET-456"
	stderr.Reset()
	session.collectFn = func(ctx context.Context) (*sdk.Telemetry, error) {
		if ctx.Err() != nil {
			t.Error("collectFn received canceled context instead of WithoutCancel")
		}
		return nil, errors.New(collectCanary)
	}
	session.shutdownFn = func(ctx context.Context) error {
		if ctx.Err() != nil {
			t.Error("shutdownFn received canceled context instead of WithoutCancel")
		}
		return errors.New(shutdownCanary)
	}
	if got := session.collect(canceledCtx); got != nil {
		t.Fatalf("collect on error = %+v, want nil", got)
	}
	session.shutdown(canceledCtx)
	logs := stderr.String()
	if strings.Contains(logs, collectCanary) || strings.Contains(logs, shutdownCanary) {
		t.Fatalf("stderr leaked raw telemetry error: %s", logs)
	}
	if !strings.Contains(logs, `"stage":"collect"`) || !strings.Contains(logs, `"reason":"collect_failed"`) {
		t.Fatalf("stderr missing bounded collect_failed WARN: %s", logs)
	}
	if !strings.Contains(logs, `"stage":"shutdown"`) || !strings.Contains(logs, `"reason":"shutdown_failed"`) {
		t.Fatalf("stderr missing bounded shutdown_failed WARN: %s", logs)
	}
}

// Trap 5 + W3C propagation: Verify real bracketed spans via tracetest.SpanRecorder
// after Shutdown on both req.TraceContext and TRACEPARENT env fallback, and
// codes.Error on failure paths.
func TestServeClaimTracePropagationAndPostShutdownSpans(t *testing.T) {
	t.Parallel()

	const wantTraceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	const parentSpanID = "00f067aa0ba902b7"
	traceparent := "00-" + wantTraceID + "-" + parentSpanID + "-01"

	t.Run("request TraceContext on v1alpha3", func(t *testing.T) {
		t.Parallel()
		server := stubVault(t)
		raw := claimV1Alpha3WithTrace(server.URL, t, &sdk.TraceContext{
			Traceparent: traceparent,
			Tracestate:  "eshu=req",
		})
		recorder := tracetest.NewSpanRecorder()
		var stdout, stderr bytes.Buffer
		opts := claimRunnerOptions(&stderr, testGetenv)
		opts.supportedProtocols = []string{sdk.ProtocolVersionV1Alpha1, sdk.ProtocolVersionV1Alpha3}
		opts.telemetry.spanProcessor = recorder
		handler := collector.Handler{Getenv: testGetenv}

		if err := serveClaim(context.Background(), strings.NewReader(raw), &stdout, handler.HandleWithCursor, opts); err != nil {
			t.Fatalf("serveClaim() error = %v", err)
		}
		assertParentedSpansAndLogs(t, recorder, wantTraceID, parentSpanID, codes.Ok, "", stderr.String())
	})

	t.Run("TRACEPARENT env fallback on v1alpha1", func(t *testing.T) {
		t.Parallel()
		server := stubVault(t)
		raw := claimFor(server.URL, t)
		envWithTrace := func(key string) string {
			switch key {
			case "TRACEPARENT":
				return traceparent
			case "TRACESTATE":
				return "eshu=env"
			default:
				return testGetenv(key)
			}
		}
		recorder := tracetest.NewSpanRecorder()
		var stdout, stderr bytes.Buffer
		opts := claimRunnerOptions(&stderr, envWithTrace)
		opts.telemetry.spanProcessor = recorder
		handler := collector.Handler{Getenv: envWithTrace}

		if err := serveClaim(context.Background(), strings.NewReader(raw), &stdout, handler.HandleWithCursor, opts); err != nil {
			t.Fatalf("serveClaim() error = %v", err)
		}
		assertParentedSpansAndLogs(t, recorder, wantTraceID, parentSpanID, codes.Ok, "", stderr.String())
	})

	t.Run("failure path sets codes.Error on snapshot and API spans", func(t *testing.T) {
		t.Parallel()
		denied := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer denied.Close()

		raw := claimFor(denied.URL, t)
		envWithTrace := func(key string) string {
			if key == "TRACEPARENT" {
				return traceparent
			}
			return testGetenv(key)
		}
		recorder := tracetest.NewSpanRecorder()
		var stdout, stderr bytes.Buffer
		opts := claimRunnerOptions(&stderr, envWithTrace)
		opts.telemetry.spanProcessor = recorder
		handler := collector.Handler{Getenv: envWithTrace}

		if err := serveClaim(context.Background(), strings.NewReader(raw), &stdout, handler.HandleWithCursor, opts); err != nil {
			t.Fatalf("serveClaim() error = %v, want terminal result", err)
		}
		assertParentedSpansAndLogs(t, recorder, wantTraceID, parentSpanID, codes.Error, "auth_denied", stderr.String())
	})
}

func assertParentedSpansAndLogs(
	t *testing.T,
	recorder *tracetest.SpanRecorder,
	wantTraceID, wantParentSpanID string,
	wantCode codes.Code,
	wantDesc string,
	stderr string,
) {
	t.Helper()
	ended := recorder.Ended()
	if len(ended) < 2 {
		t.Fatalf("post-shutdown ended spans = %d, want >= 2", len(ended))
	}
	var sawSnapshot, sawAPI bool
	for _, sp := range ended {
		if sp.SpanContext().TraceID().String() != wantTraceID {
			t.Fatalf("span %q trace_id = %s, want %s", sp.Name(), sp.SpanContext().TraceID(), wantTraceID)
		}
		switch sp.Name() {
		case collector.SpanVaultLiveSnapshot:
			sawSnapshot = true
			if sp.Parent().SpanID().String() != wantParentSpanID {
				t.Fatalf("snapshot parent = %s, want %s", sp.Parent().SpanID(), wantParentSpanID)
			}
			if sp.Status().Code != wantCode || sp.Status().Description != wantDesc {
				t.Fatalf("snapshot status = (%v, %q), want (%v, %q)", sp.Status().Code, sp.Status().Description, wantCode, wantDesc)
			}
		case collector.SpanVaultLiveAPIRequest:
			sawAPI = true
		}
	}
	if !sawSnapshot || !sawAPI {
		t.Fatalf("expected snapshot and api spans, got snapshot=%t api=%t", sawSnapshot, sawAPI)
	}
	if !strings.Contains(stderr, `"trace_id":"`+wantTraceID+`"`) {
		t.Fatalf("stderr missing correlated trace_id %q: %s", wantTraceID, stderr)
	}
}
