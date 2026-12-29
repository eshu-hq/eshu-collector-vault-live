// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	collector "github.com/eshu-hq/eshu-collector-vault-live"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	sdkotel "github.com/eshu-hq/eshu-sdk/otel"
	"github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract"
	"github.com/go-logr/logr"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

var silenceOTELOnce sync.Once

// installOTELSilenceGuards suppresses OTEL global internal error handler and
// logr output so transport or exporter errors can never write raw URLs or
// credentials to stderr.
func installOTELSilenceGuards() {
	silenceOTELOnce.Do(func() {
		otel.SetErrorHandler(otel.ErrorHandlerFunc(func(error) {}))
		otel.SetLogger(logr.Discard())
	})
}

type telemetryOptions struct {
	serviceName     string
	serviceVersion  string
	logWriter       io.Writer
	getenv          func(string) string
	shutdownTimeout time.Duration
	// spanProcessor is an optional processor (e.g. tracetest.SpanRecorder in
	// tests) registered on the TracerProvider before the claim runs.
	spanProcessor sdktrace.SpanProcessor
	// bootstrapFn overrides sdkotel.BootstrapCollector in tests.
	bootstrapFn func(context.Context, sdkotel.CollectorConfig, sdk.Request) (context.Context, *sdkotel.CollectorRuntime, error)
}

type telemetrySession struct {
	rt         *sdkotel.CollectorRuntime
	tel        *collector.Telemetry
	collectFn  func(context.Context) (*sdk.Telemetry, error)
	shutdownFn func(context.Context) error
}

type sanitizedOTLP struct {
	endpoint string
	protocol sdkotel.OTLPProtocol
	insecure bool
	errCode  string
}

// sanitizeOTLPConfig validates and strips credential-bearing components
// (userinfo, query, fragment) from OTEL_EXPORTER_OTLP_ENDPOINT before
// BootstrapCollector ever sees it. Invalid endpoints or protocols yield a
// closed reason code so raw env values never reach logs or error strings.
func sanitizeOTLPConfig(getenv func(string) string) sanitizedOTLP {
	lookup := getenv
	if lookup == nil {
		lookup = os.Getenv
	}
	ep := strings.TrimSpace(lookup("OTEL_EXPORTER_OTLP_ENDPOINT"))
	if ep == "" {
		return sanitizedOTLP{}
	}
	protoRaw := strings.TrimSpace(lookup("OTEL_EXPORTER_OTLP_PROTOCOL"))
	var proto sdkotel.OTLPProtocol
	switch strings.ToLower(protoRaw) {
	case "", "grpc":
		proto = sdkotel.OTLPProtocolGRPC
	case "http/protobuf", "http":
		proto = sdkotel.OTLPProtocolHTTP
	default:
		return sanitizedOTLP{errCode: "otlp_protocol_invalid"}
	}
	insecure := strings.EqualFold(strings.TrimSpace(lookup("OTEL_EXPORTER_OTLP_INSECURE")), "true")
	if strings.Contains(ep, "://") {
		u, err := url.Parse(ep)
		if err != nil || strings.TrimSpace(u.Host) == "" {
			return sanitizedOTLP{errCode: "otlp_endpoint_invalid"}
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "http" && scheme != "https" {
			return sanitizedOTLP{errCode: "otlp_endpoint_invalid"}
		}
		clean := (&url.URL{
			Scheme: scheme,
			Host:   u.Host,
			Path:   strings.TrimRight(u.Path, "/"),
		}).String()
		return sanitizedOTLP{
			endpoint: clean,
			protocol: proto,
			insecure: insecure || scheme == "http",
		}
	}
	if strings.ContainsAny(ep, "@?#/ \t\r\n") {
		return sanitizedOTLP{errCode: "otlp_endpoint_invalid"}
	}
	return sanitizedOTLP{
		endpoint: ep,
		protocol: proto,
		insecure: insecure,
	}
}

func startTelemetrySession(
	ctx context.Context,
	opts *telemetryOptions,
	req sdk.Request,
) (context.Context, *telemetrySession) {
	installOTELSilenceGuards()

	serviceName := strings.TrimSpace(opts.serviceName)
	if serviceName == "" {
		serviceName = collector.ServiceName
	}
	writer := opts.logWriter
	if writer == nil {
		writer = os.Stderr
	}
	traceReq := req
	if (traceReq.TraceContext == nil || strings.TrimSpace(traceReq.TraceContext.Traceparent) == "") && opts.getenv != nil {
		if tp := strings.TrimSpace(opts.getenv("TRACEPARENT")); tp != "" {
			traceReq.TraceContext = &sdk.TraceContext{
				Traceparent: tp,
				Tracestate:  strings.TrimSpace(opts.getenv("TRACESTATE")),
			}
		}
	}

	otlp := sanitizeOTLPConfig(opts.getenv)
	bootstrap := opts.bootstrapFn
	if bootstrap == nil {
		bootstrap = sdkotel.BootstrapCollector
	}

	var (
		tracedCtx     context.Context
		rt            *sdkotel.CollectorRuntime
		fallbackClose func(context.Context) error
		bootstrapCode string
	)
	switch {
	case otlp.errCode != "":
		bootstrapCode = otlp.errCode
		tracedCtx, rt, fallbackClose = newFallbackRuntime(ctx, serviceName, writer, traceReq)
	case otlp.endpoint == "" && opts.getenv != nil && strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")) != "":
		// Isolate tests that pass a custom getenv without an OTLP endpoint from
		// any ambient process OTEL_EXPORTER_OTLP_ENDPOINT.
		tracedCtx, rt, fallbackClose = newFallbackRuntime(ctx, serviceName, writer, traceReq)
	default:
		var err error
		tracedCtx, rt, err = bootstrap(ctx, sdkotel.CollectorConfig{
			ServiceName:            serviceName,
			ServiceVersion:         opts.serviceVersion,
			Component:              "collector",
			RuntimeRole:            "collector",
			LogWriter:              writer,
			OTLPEndpoint:           otlp.endpoint,
			OTLPProtocol:           otlp.protocol,
			OTLPInsecure:           otlp.insecure,
			ShutdownTimeout:        opts.shutdownTimeout,
			DisableGlobalProviders: true,
		}, traceReq)
		if err != nil {
			bootstrapCode = "bootstrap_failed"
			tracedCtx, rt, fallbackClose = newFallbackRuntime(ctx, serviceName, writer, traceReq)
		}
	}

	if opts.spanProcessor != nil && rt != nil && rt.TracerProvider != nil {
		rt.TracerProvider.RegisterSpanProcessor(opts.spanProcessor)
	}

	session := &telemetrySession{rt: rt}
	if rt != nil {
		session.collectFn = rt.CollectTelemetry
		if fallbackClose != nil {
			session.shutdownFn = fallbackClose
		} else {
			session.shutdownFn = rt.Shutdown
		}
	}
	if bootstrapCode != "" {
		session.logError(tracedCtx, "bootstrap", bootstrapCode)
	}
	if rt != nil {
		tel, err := collector.NewTelemetry(rt.Tracer(""), rt.Meter(""), rt.Logger)
		if err != nil {
			session.logError(tracedCtx, "bootstrap", "instruments_failed")
		} else {
			session.tel = tel
			tracedCtx = collector.WithTelemetry(tracedCtx, tel)
		}
	}
	return tracedCtx, session
}

// newFallbackRuntime builds an in-process ManualReader + non-exporting
// TracerProvider + canonical stderr logger when OTLP configuration is invalid
// or BootstrapCollector fails, ensuring claims still complete without echoing
// raw errors or credentials.
func newFallbackRuntime(
	ctx context.Context,
	serviceName string,
	writer io.Writer,
	req sdk.Request,
) (context.Context, *sdkotel.CollectorRuntime, func(context.Context) error) {
	b, err := telemetrycontract.NewBootstrap(serviceName)
	if err != nil {
		b, _ = telemetrycontract.NewBootstrap(collector.ServiceName)
	}
	tracedCtx := sdkotel.ExtractTraceContext(ctx, req.TraceContext)
	logger := telemetrycontract.NewLoggerWithWriter(b, "collector", "collector", writer)
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	tp := sdktrace.NewTracerProvider()
	closeFn := func(sctx context.Context) error {
		return errors.Join(tp.Shutdown(sctx), mp.Shutdown(sctx))
	}
	return tracedCtx, &sdkotel.CollectorRuntime{
		Bootstrap:      b,
		Logger:         logger,
		TracerProvider: tp,
		MeterProvider:  mp,
		ManualReader:   reader,
		Propagator:     sdkotel.NewPropagator(),
	}, closeFn
}

func (s *telemetrySession) collect(ctx context.Context) *sdk.Telemetry {
	if s == nil || s.collectFn == nil {
		return nil
	}
	safeCtx := context.WithoutCancel(ctx)
	tel, err := s.collectFn(safeCtx)
	if err != nil {
		s.logError(safeCtx, "collect", "collect_failed")
		return nil
	}
	return tel
}

func (s *telemetrySession) shutdown(ctx context.Context) {
	if s == nil || s.shutdownFn == nil {
		return
	}
	safeCtx := context.WithoutCancel(ctx)
	if err := s.shutdownFn(safeCtx); err != nil {
		s.logError(safeCtx, "shutdown", "shutdown_failed")
	}
}

func (s *telemetrySession) logDropped(ctx context.Context, reason string) {
	if s == nil || s.rt == nil || s.rt.Logger == nil {
		return
	}
	s.rt.Logger.WarnContext(
		context.WithoutCancel(ctx),
		"vault live telemetry dropped to stay within result byte budget",
		slog.String("event", "telemetry_dropped"),
		slog.String("reason", reason),
	)
}

func (s *telemetrySession) logError(ctx context.Context, stage, reason string) {
	if s == nil || s.rt == nil || s.rt.Logger == nil {
		return
	}
	s.rt.Logger.WarnContext(
		context.WithoutCancel(ctx),
		"vault live telemetry operation failed",
		slog.String("event", "telemetry_error"),
		slog.String("stage", stage),
		slog.String("reason", reason),
	)
}
