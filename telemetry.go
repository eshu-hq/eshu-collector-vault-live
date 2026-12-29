// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract"
	"github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract/thirdparty"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/eshu-hq/eshu-collector-vault-live/document"
	"github.com/eshu-hq/eshu-collector-vault-live/internal/scopecursor"
)

// Telemetry signal names. Collector-owned metrics carry MetricsPrefix from
// manifest.yaml; source redactions emit the shared secrets/IAM counter using
// the bounded field_class vocabulary from telemetrycontract/thirdparty.
const (
	// ServiceName is the canonical OpenTelemetry service.name for this binary.
	ServiceName = "eshu-collector-vault-live"

	// MetricSourceRedactionsTotal counts credential-bearing field shapes
	// stripped from Vault source provenance before fact emission.
	MetricSourceRedactionsTotal = "eshu_dp_secrets_iam_source_redactions_total"
	// MetricClaimsTotal counts served claims by closed outcome and failure_class.
	MetricClaimsTotal = MetricsPrefix + "claims_total"
	// MetricClaimDurationSeconds measures claim wall time in seconds.
	MetricClaimDurationSeconds = MetricsPrefix + "claim_duration_seconds"
	// MetricFactsEmittedTotal counts emitted facts by closed fact_kind.
	MetricFactsEmittedTotal = MetricsPrefix + "facts_emitted_total"
	// MetricCoverageWarningsTotal counts coverage gaps by family and error_class.
	MetricCoverageWarningsTotal = MetricsPrefix + "coverage_warnings_total"
	// MetricAPIRequestsTotal counts Vault metadata HTTP calls by operation and status_class.
	MetricAPIRequestsTotal = MetricsPrefix + "api_requests_total"
	// MetricAPIRequestDurationSeconds measures Vault metadata HTTP call duration in seconds.
	MetricAPIRequestDurationSeconds = MetricsPrefix + "api_request_duration_seconds"
	// MetricCursorDecisionsTotal counts scope-cursor decisions by closed decision.
	MetricCursorDecisionsTotal = MetricsPrefix + "cursor_decisions_total"

	// SpanVaultLiveSnapshot wraps one served vault-live claim snapshot.
	SpanVaultLiveSnapshot = telemetrycontract.SpanVaultLiveSnapshot
	// SpanVaultLiveAPIRequest wraps one metadata-only Vault HTTP API request.
	SpanVaultLiveAPIRequest = "vault_live.api_request"
)

// Closed-set API status classes for metrics and spans. Never emit raw paths,
// addresses, namespaces, or response bodies.
const (
	apiStatus2xx            = "2xx"
	apiStatus3xx            = "3xx"
	apiStatus401            = "401"
	apiStatus403            = "403"
	apiStatus404            = "404"
	apiStatus429            = "429"
	apiStatus4xx            = "4xx"
	apiStatus5xx            = "5xx"
	apiStatusRefused        = "refused"
	apiStatusMalformed      = "malformed"
	apiStatusTooLarge       = "too_large"
	apiStatusTransportError = "transport_error"
)

// Explicit histogram bucket boundaries in seconds (never OTEL default ms buckets).
var (
	claimDurationBucketsSeconds = []float64{0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60}
	apiDurationBucketsSeconds   = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30}
)

type telemetryContextKey struct{}

// WithTelemetry attaches tel to ctx so Collector.Collect and the HTTP adapter
// record spans and bounded metrics under the active claim runtime.
func WithTelemetry(ctx context.Context, tel *Telemetry) context.Context {
	if tel == nil {
		return ctx
	}
	return context.WithValue(ctx, telemetryContextKey{}, tel)
}

func telemetryFromContext(ctx context.Context) *Telemetry {
	tel, _ := ctx.Value(telemetryContextKey{}).(*Telemetry)
	return tel
}

// Telemetry holds bounded OTEL tracing, metrics, and canonical logging handles
// for one short-lived vault-live claim invocation. A nil *Telemetry is a safe
// no-op on every method.
type Telemetry struct {
	tracer           trace.Tracer
	logger           *slog.Logger
	claimsTotal      metric.Int64Counter
	claimDuration    metric.Float64Histogram
	factsEmitted     metric.Int64Counter
	coverageWarnings metric.Int64Counter
	apiRequests      metric.Int64Counter
	apiDuration      metric.Float64Histogram
	cursorDecisions  metric.Int64Counter
	sourceRedactions metric.Int64Counter
}

// NewTelemetry creates the bounded vault-live telemetry instruments from the
// caller's OTEL tracer, meter, and canonical slog logger.
func NewTelemetry(tracer trace.Tracer, meter metric.Meter, logger *slog.Logger) (*Telemetry, error) {
	t := &Telemetry{
		tracer: tracer,
		logger: logger,
	}
	if meter == nil {
		return t, nil
	}
	var err error
	if t.claimsTotal, err = meter.Int64Counter(
		MetricClaimsTotal,
		metric.WithUnit("{claim}"),
		metric.WithDescription("Total vault-live claims processed by bounded outcome and failure_class."),
	); err != nil {
		return nil, fmt.Errorf("create %s counter: %w", MetricClaimsTotal, err)
	}
	if t.claimDuration, err = meter.Float64Histogram(
		MetricClaimDurationSeconds,
		metric.WithUnit("s"),
		metric.WithDescription("Vault-live claim wall time in seconds."),
		metric.WithExplicitBucketBoundaries(claimDurationBucketsSeconds...),
	); err != nil {
		return nil, fmt.Errorf("create %s histogram: %w", MetricClaimDurationSeconds, err)
	}
	if t.factsEmitted, err = meter.Int64Counter(
		MetricFactsEmittedTotal,
		metric.WithUnit("{fact}"),
		metric.WithDescription("Total vault-live facts emitted by bounded fact_kind."),
	); err != nil {
		return nil, fmt.Errorf("create %s counter: %w", MetricFactsEmittedTotal, err)
	}
	if t.coverageWarnings, err = meter.Int64Counter(
		MetricCoverageWarningsTotal,
		metric.WithUnit("{warning}"),
		metric.WithDescription("Total vault-live coverage warnings by bounded family and error_class."),
	); err != nil {
		return nil, fmt.Errorf("create %s counter: %w", MetricCoverageWarningsTotal, err)
	}
	if t.apiRequests, err = meter.Int64Counter(
		MetricAPIRequestsTotal,
		metric.WithUnit("{request}"),
		metric.WithDescription("Total Vault metadata API requests by bounded operation and status_class."),
	); err != nil {
		return nil, fmt.Errorf("create %s counter: %w", MetricAPIRequestsTotal, err)
	}
	if t.apiDuration, err = meter.Float64Histogram(
		MetricAPIRequestDurationSeconds,
		metric.WithUnit("s"),
		metric.WithDescription("Vault metadata API request duration in seconds."),
		metric.WithExplicitBucketBoundaries(apiDurationBucketsSeconds...),
	); err != nil {
		return nil, fmt.Errorf("create %s histogram: %w", MetricAPIRequestDurationSeconds, err)
	}
	if t.cursorDecisions, err = meter.Int64Counter(
		MetricCursorDecisionsTotal,
		metric.WithUnit("{decision}"),
		metric.WithDescription("Total scope-cursor decisions by bounded decision."),
	); err != nil {
		return nil, fmt.Errorf("create %s counter: %w", MetricCursorDecisionsTotal, err)
	}
	if t.sourceRedactions, err = meter.Int64Counter(
		MetricSourceRedactionsTotal,
		metric.WithUnit("{redaction}"),
		metric.WithDescription("Total credential-bearing field shapes stripped from Vault source provenance."),
	); err != nil {
		return nil, fmt.Errorf("create %s counter: %w", MetricSourceRedactionsTotal, err)
	}
	return t, nil
}

// Logger returns the canonical structured logger, or nil when unset.
func (t *Telemetry) Logger() *slog.Logger {
	if t == nil {
		return nil
	}
	return t.logger
}

// StartSnapshotSpan starts a bracketed vault_live.snapshot span parented to
// ctx. Callers must defer span.End().
func (t *Telemetry) StartSnapshotSpan(ctx context.Context) (context.Context, trace.Span) {
	if t == nil || t.tracer == nil {
		return ctx, trace.SpanFromContext(ctx)
	}
	return t.tracer.Start(ctx, SpanVaultLiveSnapshot, trace.WithAttributes(
		attribute.String("collector.kind", CollectorKind),
	))
}

// StartAPIRequestSpan starts a bracketed vault_live.api_request span with only
// the closed-set operation attribute (never URL, path, namespace, or token).
func (t *Telemetry) StartAPIRequestSpan(ctx context.Context, list bool) (context.Context, trace.Span) {
	if t == nil || t.tracer == nil {
		return ctx, trace.SpanFromContext(ctx)
	}
	return t.tracer.Start(ctx, SpanVaultLiveAPIRequest, trace.WithAttributes(
		attribute.String("vault_live.operation", allowAPIOperation(list)),
	))
}

// FinishSnapshotSpan annotates the snapshot span with closed-set attributes
// and sets codes.Error with a bounded class on failure paths.
func FinishSnapshotSpan(
	span trace.Span,
	outcome string,
	failureClass string,
	factCount int,
	warningCount int,
	cursorDecision scopecursor.Decision,
	isError bool,
) {
	if span == nil {
		return
	}
	allowedOutcome := allowClaimOutcome(outcome)
	attrs := []attribute.KeyValue{
		attribute.String("vault_live.outcome", allowedOutcome),
		attribute.Int("vault_live.fact_count", max(factCount, 0)),
		attribute.Int("vault_live.coverage_warning_count", max(warningCount, 0)),
	}
	if decision, ok := allowCursorDecision(cursorDecision); ok {
		attrs = append(attrs, attribute.String("vault_live.cursor_decision", decision))
	}
	if isError {
		boundedClass := allowSpanErrorClass(failureClass)
		attrs = append(attrs, attribute.String("vault_live.failure_class", boundedClass))
		span.SetAttributes(attrs...)
		span.SetStatus(codes.Error, boundedClass)
		return
	}
	span.SetAttributes(attrs...)
	span.SetStatus(codes.Ok, "")
}

// RecordClaim records claim count and wall-time duration using closed-set labels.
func (t *Telemetry) RecordClaim(ctx context.Context, outcome, failureClass string, duration time.Duration) {
	if t == nil {
		return
	}
	allowedOutcome := allowClaimOutcome(outcome)
	allowedFailure := allowFailureClass(failureClass)
	if t.claimsTotal != nil {
		t.claimsTotal.Add(ctx, 1, metric.WithAttributes(
			attribute.String("outcome", allowedOutcome),
			attribute.String("failure_class", allowedFailure),
		))
	}
	if t.claimDuration != nil {
		seconds := max(duration.Seconds(), 0)
		t.claimDuration.Record(ctx, seconds, metric.WithAttributes(
			attribute.String("outcome", allowedOutcome),
		))
	}
}

// RecordFacts counts emitted facts grouped by allowlisted fact_kind.
func (t *Telemetry) RecordFacts(ctx context.Context, facts []sdk.Fact) {
	if t == nil || t.factsEmitted == nil || len(facts) == 0 {
		return
	}
	counts := make(map[string]int64, len(document.FactKinds))
	for _, fact := range facts {
		kind, ok := allowFactKind(fact.Kind)
		if !ok {
			continue
		}
		counts[kind]++
	}
	for _, kind := range document.FactKinds {
		if n := counts[kind]; n > 0 {
			t.factsEmitted.Add(ctx, n, metric.WithAttributes(
				attribute.String("fact_kind", kind),
			))
		}
	}
}

// RecordCoverageWarning records one coverage gap using closed-set family and
// error_class labels.
func (t *Telemetry) RecordCoverageWarning(ctx context.Context, family, gapClass string) {
	if t == nil || t.coverageWarnings == nil {
		return
	}
	allowedFamily, okFamily := allowVaultFamily(family)
	allowedClass, okClass := allowCoverageGapClass(gapClass)
	if !okFamily || !okClass {
		return
	}
	t.coverageWarnings.Add(ctx, 1, metric.WithAttributes(
		attribute.String("family", allowedFamily),
		attribute.String("error_class", allowedClass),
	))
}

// RecordAPIRequest records one Vault metadata HTTP request count and duration.
func (t *Telemetry) RecordAPIRequest(ctx context.Context, list bool, statusClass string, duration time.Duration) {
	if t == nil {
		return
	}
	op := allowAPIOperation(list)
	sc := allowAPIStatusClass(statusClass)
	attrs := metric.WithAttributes(
		attribute.String("operation", op),
		attribute.String("status_class", sc),
	)
	if t.apiRequests != nil {
		t.apiRequests.Add(ctx, 1, attrs)
	}
	if t.apiDuration != nil {
		t.apiDuration.Record(ctx, max(duration.Seconds(), 0), attrs)
	}
}

// RecordCursorDecision records one closed-set scope-cursor decision.
func (t *Telemetry) RecordCursorDecision(ctx context.Context, decision scopecursor.Decision) {
	if t == nil || t.cursorDecisions == nil {
		return
	}
	allowed, ok := allowCursorDecision(decision)
	if !ok {
		return
	}
	t.cursorDecisions.Add(ctx, 1, metric.WithAttributes(
		attribute.String("decision", allowed),
	))
}

// RecordSourceRedaction records one stripped Vault provenance field shape on
// eshu_dp_secrets_iam_source_redactions_total using the closed field_class set.
func (t *Telemetry) RecordSourceRedaction(ctx context.Context, fieldClass string) {
	if t == nil || t.sourceRedactions == nil {
		return
	}
	allowed, ok := allowRedactionFieldClass(fieldClass)
	if !ok {
		return
	}
	t.sourceRedactions.Add(ctx, 1, metric.WithAttributes(
		attribute.String(thirdparty.MetricDimensionFieldClass, allowed),
	))
}

func allowClaimOutcome(v string) string {
	switch v {
	case "complete", "unchanged", "partial", "retryable", "terminal", "error":
		return v
	default:
		return "error"
	}
}

func allowFailureClass(v string) string {
	switch v {
	case "":
		return "none"
	case FailureInvalidConfig, FailureUnknownScope,
		errorClassAuthDenied, errorClassRateLimited,
		errorClassRetryable, errorClassNonRetryable:
		return v
	default:
		return "other"
	}
}

func allowSpanErrorClass(v string) string {
	switch v {
	case FailureInvalidConfig, FailureUnknownScope,
		errorClassAuthDenied, errorClassRateLimited,
		errorClassRetryable, errorClassNonRetryable,
		"invalid_claim", "canceled":
		return v
	default:
		return "other"
	}
}

func allowFactKind(v string) (string, bool) {
	switch v {
	case document.KindAuthMount,
		document.KindAuthRole,
		document.KindACLPolicy,
		document.KindIdentityEntity,
		document.KindIdentityAlias,
		document.KindIdentityGroup,
		document.KindKVMetadata,
		document.KindSecretEngineMount,
		document.KindCoverageWarning:
		return v, true
	default:
		return "", false
	}
}

func allowVaultFamily(v string) (string, bool) {
	switch v {
	case vaultFamilyAuthMounts,
		vaultFamilyAuthRoles,
		vaultFamilyACLPolicies,
		vaultFamilyIdentityEntities,
		vaultFamilyIdentityAliases,
		vaultFamilyIdentityGroups,
		vaultFamilyKVMetadata,
		vaultFamilySecretEngineMounts,
		vaultFamilyNamespaces:
		return v, true
	default:
		return "", false
	}
}

func allowCoverageGapClass(v string) (string, bool) {
	switch v {
	case gapListFailed,
		gapPermissionDenied,
		gapRefusedPath,
		gapTruncatedResponseBody,
		gapTruncatedRecursionDepth,
		gapTruncatedPathLimit,
		gapTruncatedNamespaceLimit,
		gapTruncatedRoleLimit,
		gapNamespacesUnavailable,
		gapPolicyParseFailed,
		gapNamespaceNotFound:
		return v, true
	default:
		return "", false
	}
}

func allowAPIOperation(list bool) string {
	if list {
		return "list"
	}
	return "read"
}

func allowAPIStatusClass(v string) string {
	switch v {
	case apiStatus2xx, apiStatus3xx, apiStatus401, apiStatus403, apiStatus404,
		apiStatus429, apiStatus4xx, apiStatus5xx, apiStatusRefused,
		apiStatusMalformed, apiStatusTooLarge, apiStatusTransportError:
		return v
	default:
		return apiStatusTransportError
	}
}

func allowCursorDecision(d scopecursor.Decision) (string, bool) {
	switch d {
	case scopecursor.DecisionMiss,
		scopecursor.DecisionUnchanged,
		scopecursor.DecisionAdvanced,
		scopecursor.DecisionHeld,
		scopecursor.DecisionIgnoredInvalid,
		scopecursor.DecisionBackstopForced:
		return string(d), true
	default:
		return "", false
	}
}

func allowRedactionFieldClass(v string) (string, bool) {
	switch v {
	case thirdparty.FieldClassURIUserinfo,
		thirdparty.FieldClassURIQuery,
		thirdparty.FieldClassURIFragment:
		return v, true
	default:
		return "", false
	}
}
