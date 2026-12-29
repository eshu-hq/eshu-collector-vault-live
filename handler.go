// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	sdktransport "github.com/eshu-hq/eshu-sdk/collector/transport"

	"github.com/eshu-hq/eshu-collector-vault-live/document"
	"github.com/eshu-hq/eshu-collector-vault-live/internal/scopecursor"
)

// defaultRetryAfterSeconds bounds the host backoff when upstream gives no
// Retry-After guidance. The SDK requires a positive retry_after_seconds on
// retryable failure statuses, so a missing header cannot mean zero.
const defaultRetryAfterSeconds = 60

// Handler failure classes. They name the failure in operator status rows and
// never carry upstream bodies, URLs, or credentials.
const (
	// FailureInvalidConfig marks a claim whose activation config is missing or
	// malformed. It is terminal: retrying the same config cannot succeed.
	FailureInvalidConfig = "invalid_config"
	// FailureUnknownScope marks a claim scope no configured target covers. It
	// is retryable: the coordinator may configure it later, and a tight
	// terminal loop must not spin on it.
	FailureUnknownScope = "unknown_scope"
)

// sourceErrorClass values classify collect-time failures for the handler.
const (
	errorClassRetryable    = "retryable"
	errorClassNonRetryable = "non_retryable"
	errorClassRateLimited  = "rate_limited"
	// errorClassAuthDenied marks a 401/403 from the root probe: the token is
	// invalid or cannot read sys/auth. It is terminal until an operator fixes
	// the token or its policy.
	errorClassAuthDenied = "auth_denied"
)

// Handler runs one SDK claim. The zero value is usable: it reads the process
// environment, the wall clock, and the live Vault HTTPS API.
type Handler struct {
	// Getenv resolves credential environment variables; nil selects os.Getenv,
	// so the zero value reads the process environment.
	Getenv func(string) string
	// Now supplies the clock; nil selects time.Now.
	Now func() time.Time
	// Log receives canonical JSON diagnostic lines when Logger and Telemetry
	// are unset; nil discards logs.
	Log io.Writer
	// Logger receives canonical trace-correlated JSON logs on stderr. When nil,
	// Telemetry.Logger() is used if present, falling back to a canonical logger
	// backed by Log.
	Logger *slog.Logger
	// Telemetry holds bounded OTEL tracer, meter, and logger handles for one
	// claim. When nil, any Telemetry attached to ctx via WithTelemetry is used.
	Telemetry *Telemetry
	// NewCollector builds the collection source; nil uses NewCollector. Tests
	// stub it to inject a fake without HTTP.
	NewCollector func(SourceConfig) (*Collector, error)
}

func (h Handler) now() time.Time {
	if h.Now != nil {
		return h.Now().UTC()
	}
	return time.Now().UTC()
}

func (h Handler) getenv(key string) string {
	if h.Getenv != nil {
		return h.Getenv(key)
	}
	return os.Getenv(key)
}

func (h Handler) newCollector(config SourceConfig) (*Collector, error) {
	if h.NewCollector != nil {
		return h.NewCollector(config)
	}
	return NewCollector(config)
}

// Handle collects the Vault target named by the claim and returns the SDK
// result the host validates and commits. It never returns facts together with
// a failure state, never lets a credential into a result, and echoes the
// claim unchanged so the host's identity check passes. Handle ignores any
// host scope cursor: it always runs the full scan and emits no cursor. The
// binary serves claims through HandleWithCursor.
func (h Handler) Handle(ctx context.Context, request sdk.Request) (sdk.Result, error) {
	result, _, err := h.handle(ctx, request, false)
	return result, err
}

// HandleWithCursor is Handle plus the host-owned scope cursor. It extracts
// and strips Config["host_scope_cursor"] (malformed state fails open to a full
// scan, never terminal), then returns the optional cursor update to emit
// beside the result: an advance or an unchanged preserve for a clean scan,
// an unconfirmed sentinel advance (CursorUnconfirmedSentinel) for a partial
// or degraded one, and nil for a retryable or terminal result.
func (h Handler) HandleWithCursor(
	ctx context.Context,
	request sdk.Request,
) (sdk.Result, *scopecursor.Update, error) {
	return h.handle(ctx, request, true)
}

func (h Handler) handle(
	ctx context.Context,
	request sdk.Request,
	cursorEnabled bool,
) (sdk.Result, *scopecursor.Update, error) {
	started := h.now()
	tel := h.activeTelemetry(ctx)
	if tel != nil {
		ctx = WithTelemetry(ctx, tel)
	}
	ctx, span := tel.StartSnapshotSpan(ctx)
	defer span.End()

	protocolVersion := strings.TrimSpace(request.ProtocolVersion)
	if protocolVersion == "" {
		protocolVersion = sdk.ProtocolVersionV1Alpha1
	}
	claim := request.Claim
	if strings.TrimSpace(claim.CollectorKind) != CollectorKind {
		FinishSnapshotSpan(span, "error", "invalid_claim", 0, 0, "", true)
		tel.RecordClaim(ctx, "error", "other", h.now().Sub(started))
		return sdk.Result{}, nil, fmt.Errorf("claim.collector_kind %q is not %q", claim.CollectorKind, CollectorKind)
	}
	if sourceSystem := strings.TrimSpace(claim.SourceSystem); sourceSystem != "" && sourceSystem != CollectorKind {
		FinishSnapshotSpan(span, "error", "invalid_claim", 0, 0, "", true)
		tel.RecordClaim(ctx, "error", "other", h.now().Sub(started))
		return sdk.Result{}, nil, fmt.Errorf("claim.source_system %q is not %q", claim.SourceSystem, CollectorKind)
	}
	fence, err := parseFencingToken(claim.FencingToken)
	if err != nil {
		FinishSnapshotSpan(span, "error", "invalid_claim", 0, 0, "", true)
		tel.RecordClaim(ctx, "error", "other", h.now().Sub(started))
		return sdk.Result{}, nil, err
	}
	// The host cursor key is stripped before strict config parsing in every
	// mode. Malformed injected state is a safe miss, never a terminal config
	// failure; only the cursor-enabled path acts on or reports it.
	cursorState, cursorFound, config, invalidReason := scopecursor.ExtractFromConfig(request.Config)
	if !cursorEnabled {
		cursorFound = false
	} else if invalidReason != "" {
		h.logCursorDecision(ctx, tel, scopecursor.DecisionIgnoredInvalid, invalidReason)
		tel.RecordCursorDecision(ctx, scopecursor.DecisionIgnoredInvalid)
	}
	settings, err := ParseSettings(config, h.getenv)
	if err != nil {
		// Parse errors name config keys only and never quote a configured
		// value, so they are safe for the diagnostic log line.
		h.logConfigFailure(ctx, tel, claim)
		FinishSnapshotSpan(span, "terminal", FailureInvalidConfig, 0, 0, "", true)
		tel.RecordClaim(ctx, "terminal", FailureInvalidConfig, h.now().Sub(started))
		return terminalResult(protocolVersion, claim, started, failureStatus(FailureInvalidConfig, 0, elapsedMS(started, h.now()))), nil, nil
	}
	collector, err := h.newCollector(settings.Source)
	if err != nil {
		h.logConfigFailure(ctx, tel, claim)
		FinishSnapshotSpan(span, "terminal", FailureInvalidConfig, 0, 0, "", true)
		tel.RecordClaim(ctx, "terminal", FailureInvalidConfig, h.now().Sub(started))
		return terminalResult(protocolVersion, claim, started, failureStatus(FailureInvalidConfig, 0, elapsedMS(started, h.now()))), nil, nil
	}
	target, err := collector.ResolveTarget(claim.Scope.ID)
	if err != nil {
		h.logUnknownScope(ctx, tel, claim)
		FinishSnapshotSpan(span, "retryable", FailureUnknownScope, 0, 0, "", true)
		tel.RecordClaim(ctx, "retryable", FailureUnknownScope, h.now().Sub(started))
		return retryableResult(
			protocolVersion,
			claim,
			started,
			failureStatus(FailureUnknownScope, defaultRetryAfterSeconds, elapsedMS(started, h.now())),
		), nil, nil
	}
	boundary := Boundary{
		ScopeID:             target.ScopeID,
		GenerationID:        claim.GenerationID,
		CollectorInstanceID: settings.Source.CollectorInstanceID,
		FencingToken:        fence,
		ObservedAt:          started,
		SourceSystem:        claim.SourceSystem,
	}
	facts, observedAt, err := collector.Collect(ctx, target, boundary)
	if err != nil {
		res, class := h.failureResultWithClass(ctx, tel, protocolVersion, claim, started, target, err)
		outcome := "retryable"
		if res.State == sdk.ResultTerminal {
			outcome = "terminal"
		}
		FinishSnapshotSpan(span, outcome, class, 0, 0, "", true)
		tel.RecordClaim(ctx, outcome, class, h.now().Sub(started))
		return res, nil, nil
	}
	if observedAt.IsZero() {
		observedAt = h.now()
	}
	freshnessHint := contentFreshnessHint(facts)
	latency := elapsedMS(started, h.now())
	h.logComplete(ctx, tel, target.ScopeID, claim.GenerationID, len(facts), latency, freshnessHint)
	result := sdk.Result{
		ProtocolVersion: protocolVersion,
		State:           sdk.ResultComplete,
		Claim:           claim,
		Generation: sdk.Generation{
			ID:            claim.GenerationID,
			ObservedAt:    observedAt.UTC(),
			FreshnessHint: freshnessHint,
		},
		Facts: facts,
		Statuses: []sdk.Status{{
			Class:           sdk.StatusComplete,
			FactCount:       len(facts),
			SourceLatencyMS: latency,
		}},
	}
	var update *scopecursor.Update
	var decision scopecursor.Decision
	if cursorEnabled {
		result, update, decision = planCursor(result, cursorState, cursorFound, cursorPlan{
			fingerprint: configFingerprint(target, settings.Source.CollectorInstanceID, claim.SourceSystem),
			now:         started,
		})
		h.logCursorDecision(ctx, tel, decision, "")
		tel.RecordCursorDecision(ctx, decision)
	}
	tel.RecordFacts(ctx, result.Facts)
	warningCount := countCoverageWarnings(result.Facts)
	outcome := "complete"
	switch {
	case result.State == sdk.ResultUnchanged:
		outcome = "unchanged"
	case warningCount > 0:
		outcome = "partial"
	}
	FinishSnapshotSpan(span, outcome, "", len(result.Facts), warningCount, decision, false)
	tel.RecordClaim(ctx, outcome, "", h.now().Sub(started))
	return result, update, nil
}

// parseFencingToken validates the claim fencing token before any client call:
// it must be a positive integer generation counter, mirroring the in-tree
// admission that rejects a missing fence before the client factory runs.
func parseFencingToken(raw string) (int64, error) {
	fence, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || fence <= 0 {
		return 0, fmt.Errorf("claim.fencing_token must be a positive integer generation counter")
	}
	return fence, nil
}

func (h Handler) failureResult(
	claim sdk.Claim,
	started time.Time,
	target TargetConfig,
	err error,
) sdk.Result {
	res, _ := h.failureResultWithClass(context.Background(), h.Telemetry, sdk.ProtocolVersionV1Alpha1, claim, started, target, err)
	return res
}

func (h Handler) failureResultWithClass(
	ctx context.Context,
	tel *Telemetry,
	protocolVersion string,
	claim sdk.Claim,
	started time.Time,
	target TargetConfig,
	err error,
) (sdk.Result, string) {
	classified := classifiedSourceFailure(err)
	class := sourceErrorClass(classified)
	latency := elapsedMS(started, h.now())
	h.logFailure(ctx, tel, target.ScopeID, claim.GenerationID, class, responseStatusCode(classified), latency, requestResult(classified))
	if isTerminalClass(class) {
		return terminalResult(protocolVersion, claim, started, failureStatus(class, 0, latency)), class
	}
	return retryableResult(protocolVersion, claim, started, failureStatus(class, retryAfterSeconds(classified), latency)), class
}

// configValidationError marks a static misconfiguration as terminal: retrying
// the same input cannot succeed.
type configValidationError struct {
	err error
}

// Error returns the underlying configuration validation error text.
func (e configValidationError) Error() string { return e.err.Error() }

// Unwrap returns the underlying configuration validation error.
func (e configValidationError) Unwrap() error { return e.err }

func sourceErrorClass(err error) string {
	if err == nil {
		return ""
	}
	var configErr configValidationError
	var mappingErr vaultMappingError
	if errors.As(err, &configErr) || errors.As(err, &mappingErr) {
		return errorClassNonRetryable
	}
	var authErr vaultAuthError
	if errors.As(err, &authErr) {
		return errorClassAuthDenied
	}
	code := responseStatusCode(err)
	switch {
	case code == http.StatusTooManyRequests:
		return errorClassRateLimited
	case code >= 400 && code < 500 && code != http.StatusRequestTimeout:
		return errorClassNonRetryable
	default:
		return errorClassRetryable
	}
}

func classifiedSourceFailure(err error) error {
	if err == nil {
		return nil
	}
	class := sourceErrorClass(err)
	return sourceFailure{
		err:      err,
		class:    class,
		terminal: isTerminalClass(class),
	}
}

// isTerminalClass reports whether a failure class must not be retried.
func isTerminalClass(class string) bool {
	return class == errorClassNonRetryable || class == errorClassAuthDenied
}

type sourceFailure struct {
	err      error
	class    string
	terminal bool
}

// Error returns the underlying source failure message.
func (e sourceFailure) Error() string { return e.err.Error() }

// Unwrap returns the wrapped source error.
func (e sourceFailure) Unwrap() error { return e.err }

// FailureClass returns the bounded failure classification for this error.
func (e sourceFailure) FailureClass() string { return e.class }

// TerminalFailure reports whether retrying this failure cannot succeed.
func (e sourceFailure) TerminalFailure() bool { return e.terminal }

func responseStatusCode(err error) int {
	var authErr vaultAuthError
	if errors.As(err, &authErr) {
		return authErr.statusCode
	}
	var httpErr sdktransport.HTTPError
	if !errors.As(err, &httpErr) {
		return 0
	}
	return httpErr.StatusCode
}

// requestResult classifies a collect error for operator status rows:
// throttling stays distinct from terminal failure.
func requestResult(err error) string {
	if err == nil {
		return "success"
	}
	var httpErr sdktransport.HTTPError
	if errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusTooManyRequests {
		return "rate_limited"
	}
	return "error"
}

// retryAfterSeconds prefers upstream Retry-After guidance and falls back to
// the bounded default so retryable statuses always validate.
func retryAfterSeconds(err error) int {
	var httpErr sdktransport.HTTPError
	if errors.As(err, &httpErr) && httpErr.RetryAfterDelay() > 0 {
		if seconds := int(httpErr.RetryAfterDelay().Seconds()); seconds > 0 {
			return seconds
		}
	}
	return defaultRetryAfterSeconds
}

func terminalResult(protocolVersion string, claim sdk.Claim, observedAt time.Time, status sdk.Status) sdk.Result {
	return sdk.Result{
		ProtocolVersion: protocolVersion,
		State:           sdk.ResultTerminal,
		Claim:           claim,
		Generation: sdk.Generation{
			ID:         claim.GenerationID,
			ObservedAt: observedAt.UTC(),
		},
		Statuses: []sdk.Status{status},
	}
}

func retryableResult(protocolVersion string, claim sdk.Claim, observedAt time.Time, status sdk.Status) sdk.Result {
	return sdk.Result{
		ProtocolVersion: protocolVersion,
		State:           sdk.ResultRetryable,
		Claim:           claim,
		Generation: sdk.Generation{
			ID:         claim.GenerationID,
			ObservedAt: observedAt.UTC(),
		},
		Statuses: []sdk.Status{status},
	}
}

func failureStatus(class string, retryAfterSeconds, latencyMS int) sdk.Status {
	return sdk.Status{
		Class:             sdk.StatusFailure,
		FailureClass:      class,
		RetryAfterSeconds: retryAfterSeconds,
		SourceLatencyMS:   latencyMS,
	}
}

func elapsedMS(started, now time.Time) int {
	if ms := int(now.Sub(started).Milliseconds()); ms >= 0 {
		return ms
	}
	return 0
}

func countCoverageWarnings(facts []sdk.Fact) int {
	n := 0
	for _, fact := range facts {
		if fact.Kind == document.KindCoverageWarning {
			n++
		}
	}
	return n
}
