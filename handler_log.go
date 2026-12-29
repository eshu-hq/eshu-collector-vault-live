// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"log/slog"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract"

	"github.com/eshu-hq/eshu-collector-vault-live/internal/scopecursor"
)

func (h Handler) activeTelemetry(ctx context.Context) *Telemetry {
	if h.Telemetry != nil {
		return h.Telemetry
	}
	return telemetryFromContext(ctx)
}

func (h Handler) logger(tel *Telemetry) *slog.Logger {
	if h.Logger != nil {
		return h.Logger
	}
	if tel != nil && tel.Logger() != nil {
		return tel.Logger()
	}
	if h.Log != nil {
		b, err := telemetrycontract.NewBootstrap(ServiceName)
		if err == nil {
			return telemetrycontract.NewLoggerWithWriter(b, "collector", "collector", h.Log)
		}
	}
	return nil
}

func (h Handler) logConfigFailure(ctx context.Context, tel *Telemetry, claim sdk.Claim) {
	logger := h.logger(tel)
	if logger == nil {
		return
	}
	logger.WarnContext(ctx, "vault live config failure",
		slog.String("event", "config_failure"),
		slog.String("scope", claim.Scope.ID),
		slog.String("generation", claim.GenerationID),
		slog.String("class", FailureInvalidConfig),
	)
}

func (h Handler) logUnknownScope(ctx context.Context, tel *Telemetry, claim sdk.Claim) {
	logger := h.logger(tel)
	if logger == nil {
		return
	}
	logger.WarnContext(ctx, "vault live unknown scope",
		slog.String("event", "unknown_scope"),
		slog.String("scope", claim.Scope.ID),
		slog.String("generation", claim.GenerationID),
		slog.String("class", FailureUnknownScope),
	)
}

func (h Handler) logComplete(ctx context.Context, tel *Telemetry, scopeID, generationID string, factCount, latencyMS int, freshness string) {
	logger := h.logger(tel)
	if logger == nil {
		return
	}
	logger.InfoContext(ctx, "vault live claim completed",
		slog.String("event", "complete"),
		slog.String("scope", scopeID),
		slog.String("generation", generationID),
		slog.Int("facts", factCount),
		slog.Int("latency_ms", latencyMS),
		slog.String("freshness", freshness),
	)
}

func (h Handler) logFailure(ctx context.Context, tel *Telemetry, scopeID, generationID, class string, httpStatus, latencyMS int, result string) {
	logger := h.logger(tel)
	if logger == nil {
		return
	}
	logger.WarnContext(ctx, "vault live claim failed",
		slog.String("event", "failure"),
		slog.String("scope", scopeID),
		slog.String("generation", generationID),
		slog.String("class", class),
		slog.Int("http_status", httpStatus),
		slog.Int("latency_ms", latencyMS),
		slog.String("result", result),
	)
}

func (h Handler) logCursorDecision(ctx context.Context, tel *Telemetry, decision scopecursor.Decision, reason string) {
	logger := h.logger(tel)
	if logger == nil {
		return
	}
	attrs := []any{
		slog.String("event", "scope_cursor"),
		slog.String("cursor_decision", string(decision)),
	}
	if reason != "" {
		attrs = append(attrs, slog.String("reason", reason))
	}
	logger.InfoContext(ctx, "vault live scope cursor decision", attrs...)
}
