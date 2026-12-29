// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"

	collector "github.com/eshu-hq/eshu-collector-vault-live"
	"github.com/eshu-hq/eshu-collector-vault-live/internal/scopecursor"
)

// Wire budgets for one claim, the same values the binary passed to the SDK
// command runner before it needed a cursor-bearing result.
const (
	maxRequestBytes = 1 << 20
	maxResultBytes  = 32 << 20
)

// claimHandler serves one structurally valid request. The returned cursor
// update is the optional top-level "cursor" object written beside the result;
// nil writes a result byte-identical to the SDK command runner's output.
type claimHandler func(context.Context, sdk.Request) (sdk.Result, *scopecursor.Update, error)

// runnerOptions sets the admitted SDK protocols, encoded byte budgets, and
// optional OTEL telemetry bootstrap.
type runnerOptions struct {
	supportedProtocols []string
	maxRequestBytes    int64
	maxResultBytes     int64
	telemetry          *telemetryOptions
}

func defaultRunnerOptions() runnerOptions {
	return runnerOptions{
		supportedProtocols: []string{sdk.ProtocolVersionV1Alpha1},
		maxRequestBytes:    maxRequestBytes,
		maxResultBytes:     maxResultBytes,
	}
}

func claimRunnerOptions(stderr io.Writer, getenv func(string) string) runnerOptions {
	opts := defaultRunnerOptions()
	opts.telemetry = &telemetryOptions{
		serviceName:    collector.ServiceName,
		serviceVersion: collector.ComponentVersion,
		logWriter:      stderr,
		getenv:         getenv,
	}
	return opts
}

// serveClaim is eshu-sdk/collector/command.Run with one addition: the result
// is encoded through scopecursor.MarshalResult so the handler can attach the
// host scope cursor. Every other step mirrors the SDK runner exactly (request
// size cap, strict JSON decode, trailing-data rejection, request validation,
// protocol admission, deadline check, deadline-bound context, staged output
// capped at the result budget, then one write) so the two stay byte- and
// error-compatible; the differential tests in runner_test.go pin that.
// Errors are fixed strings that never carry request or result content.
func serveClaim(
	ctx context.Context,
	reader io.Reader,
	writer io.Writer,
	handle claimHandler,
	opts runnerOptions,
) error {
	if ctx == nil || reader == nil || writer == nil || handle == nil ||
		opts.maxRequestBytes <= 0 || opts.maxRequestBytes == math.MaxInt64 ||
		opts.maxResultBytes <= 0 || len(opts.supportedProtocols) == 0 {
		return errors.New("command options invalid")
	}
	for _, protocol := range opts.supportedProtocols {
		if !admittedProtocol(protocol) {
			return errors.New("command options protocol invalid")
		}
	}
	if ctx.Err() != nil {
		return errors.New("command canceled")
	}
	raw, err := io.ReadAll(io.LimitReader(reader, opts.maxRequestBytes+1))
	if err != nil {
		return errors.New("command read failed")
	}
	if int64(len(raw)) > opts.maxRequestBytes {
		return errors.New("command request limit exceeded")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	decoder.UseNumber()
	var request *sdk.Request
	if decoder.Decode(&request) != nil || request == nil {
		return errors.New("command decode failed")
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return errors.New("command trailing data")
	}
	if request.Validate() != nil {
		return errors.New("command request invalid")
	}
	admitted := false
	for _, protocol := range opts.supportedProtocols {
		if request.ProtocolVersion == protocol {
			admitted = true
			break
		}
	}
	if !admitted {
		return errors.New("command protocol unsupported")
	}
	if !request.Claim.Deadline.After(time.Now()) {
		return errors.New("command deadline expired")
	}
	callCtx, cancel := context.WithDeadline(ctx, request.Claim.Deadline)
	defer cancel()
	if callCtx.Err() != nil {
		return errors.New("command canceled")
	}
	var session *telemetrySession
	if opts.telemetry != nil {
		callCtx, session = startTelemetrySession(callCtx, opts.telemetry, *request)
		defer session.shutdown(callCtx)
	}
	result, update, err := handle(callCtx, *request)
	if err != nil {
		return errors.New("command handler failed")
	}
	if callCtx.Err() != nil {
		return errors.New("command canceled")
	}
	if session != nil {
		result.Telemetry = session.collect(callCtx)
	}
	encoded, err := scopecursor.MarshalResult(result, update)
	if err != nil {
		return errors.New("command encode failed")
	}
	// Stage the newline with the payload so the budget counts the exact bytes
	// the host reads, as the SDK runner's staged encoder buffer does.
	staged := append(encoded, '\n')
	if int64(len(staged)) > opts.maxResultBytes {
		if result.Telemetry != nil {
			// Drop telemetry before failing the claim so facts survive when
			// telemetry pushes the encoded result over the wire budget.
			result.Telemetry = nil
			if session != nil {
				session.logDropped(callCtx, "result_budget_exceeded")
			}
			encoded, err = scopecursor.MarshalResult(result, update)
			if err != nil {
				return errors.New("command encode failed")
			}
			staged = append(encoded, '\n')
		}
		if int64(len(staged)) > opts.maxResultBytes {
			return errors.New("command result limit exceeded")
		}
	}
	if callCtx.Err() != nil {
		return errors.New("command canceled")
	}
	n, err := writer.Write(staged)
	if err != nil || n != len(staged) {
		return errors.New("command write failed")
	}
	return nil
}

// admittedProtocol reports whether protocol is a collector SDK wire protocol
// the runner can decode: v1alpha1, v1alpha2, or the paged v1alpha3.
func admittedProtocol(protocol string) bool {
	switch protocol {
	case sdk.ProtocolVersionV1Alpha1, sdk.ProtocolVersionV1Alpha2, sdk.ProtocolVersionV1Alpha3:
		return true
	default:
		return false
	}
}
