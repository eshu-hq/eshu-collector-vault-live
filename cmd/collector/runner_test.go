// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	collector "github.com/eshu-hq/eshu-collector-vault-live"
	"github.com/eshu-hq/eshu-collector-vault-live/internal/scopecursor"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/command"
)

// legacyOptions are the options the binary passed to command.Run before the
// cursor-aware runner replaced it.
func legacyOptions() command.Options {
	return command.Options{
		SupportedProtocols: []string{sdk.ProtocolVersionV1Alpha1},
		MaxRequestBytes:    1 << 20,
		MaxResultBytes:     32 << 20,
	}
}

func optionsFrom(legacy command.Options) runnerOptions {
	return runnerOptions{
		supportedProtocols: legacy.SupportedProtocols,
		maxRequestBytes:    legacy.MaxRequestBytes,
		maxResultBytes:     legacy.MaxResultBytes,
	}
}

// nilCursor adapts a legacy handler to the cursor-aware seam with no cursor.
func nilCursor(handle command.Handler) claimHandler {
	return func(ctx context.Context, request sdk.Request) (sdk.Result, *scopecursor.Update, error) {
		result, err := handle(ctx, request)
		return result, nil, err
	}
}

type runOutcome struct {
	stdout []byte
	err    string
}

func outcome(stdout *bytes.Buffer, err error) runOutcome {
	out := runOutcome{stdout: stdout.Bytes()}
	if err != nil {
		out.err = err.Error()
	}
	return out
}

// runBoth feeds the same input to command.Run and serveClaim and returns both
// outcomes.
func runBoth(
	t *testing.T,
	input func() io.Reader,
	handle command.Handler,
	legacy command.Options,
) (old, got runOutcome) {
	t.Helper()
	var oldOut, newOut bytes.Buffer
	oldErr := command.Run(context.Background(), input(), &oldOut, handle, legacy)
	newErr := serveClaim(context.Background(), input(), &newOut, nilCursor(handle), optionsFrom(legacy))
	return outcome(&oldOut, oldErr), outcome(&newOut, newErr)
}

func assertSameOutcome(t *testing.T, old, got runOutcome) {
	t.Helper()
	if old.err != got.err {
		t.Fatalf("error = %q, want the SDK runner's %q", got.err, old.err)
	}
	if !bytes.Equal(old.stdout, got.stdout) {
		t.Fatalf("stdout differs from the SDK runner:\n got: %q\nwant: %q", got.stdout, old.stdout)
	}
}

// TestServeClaimIsByteIdenticalToSDKRunnerForRealClaims is the differential
// golden test: for the real handler and a nil cursor, the cursor-aware runner
// must write exactly the bytes command.Run wrote.
func TestServeClaimIsByteIdenticalToSDKRunnerForRealClaims(t *testing.T) {
	t.Parallel()

	server := stubVault(t)
	handler := collector.Handler{
		Getenv: testGetenv,
		Now:    func() time.Time { return time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC) },
	}
	valid := claimFor(server.URL, t)
	tests := []struct {
		name  string
		input string
		state sdk.ResultState
	}{
		{name: "complete", input: valid, state: sdk.ResultComplete},
		{
			name:  "unknown scope is retryable",
			input: strings.Replace(valid, claimScope(t), "vault_live:missing-scope", 1),
			state: sdk.ResultRetryable,
		},
		{
			name:  "invalid config is terminal",
			input: strings.Replace(valid, `"collector_instance_id":"vault-live-1"`, `"collector_instance_id":""`, 1),
			state: sdk.ResultTerminal,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			old, got := runBoth(t, func() io.Reader { return strings.NewReader(tt.input) }, handler.Handle, legacyOptions())
			assertSameOutcome(t, old, got)
			if got.err != "" {
				t.Fatalf("run error = %q, want a result", got.err)
			}
			var result sdk.Result
			if err := json.Unmarshal(got.stdout, &result); err != nil || result.State != tt.state {
				t.Fatalf("decode err=%v State=%q, want %q", err, result.State, tt.state)
			}
			if !bytes.HasSuffix(got.stdout, []byte("\n")) || bytes.Contains(got.stdout, []byte(`"cursor"`)) {
				t.Fatalf("stdout must be one newline-terminated result without a cursor: %q", got.stdout)
			}
		})
	}
}

// TestServeClaimMatchesSDKRunnerOnEveryRejection pins error and stdout parity
// for each rejection path, so strict decoding and the budgets cannot drift.
func TestServeClaimMatchesSDKRunnerOnEveryRejection(t *testing.T) {
	t.Parallel()

	server := stubVault(t)
	valid := claimFor(server.URL, t)
	okResult := func(_ context.Context, request sdk.Request) (sdk.Result, error) {
		return sdk.Result{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			State:           sdk.ResultComplete,
			Claim:           request.Claim,
			Generation:      sdk.Generation{ID: request.Claim.GenerationID, ObservedAt: time.Unix(0, 0).UTC()},
			Statuses:        []sdk.Status{{Class: sdk.StatusComplete}},
		}, nil
	}
	failing := func(context.Context, sdk.Request) (sdk.Result, error) { return sdk.Result{}, errors.New("boom") }

	withField := func(extra string) string { return strings.Replace(valid, `{"claim"`, `{`+extra+`"claim"`, 1) }
	tests := []struct {
		name    string
		input   string
		handler command.Handler
		opts    func(*command.Options)
		want    string
		wantOK  bool
	}{
		{name: "malformed json", input: `{"claim":`, handler: okResult, want: "command decode failed"},
		{name: "json null", input: `null`, handler: okResult, want: "command decode failed"},
		{name: "unknown top-level field", input: withField(`"bogus":1,`), handler: okResult, want: "command decode failed"},
		{name: "trailing data", input: valid + ` {}`, handler: okResult, want: "command trailing data"},
		{name: "empty object fails validation", input: `{}`, handler: okResult, want: "command request invalid"},
		{
			name:    "protocol not admitted",
			input:   strings.ReplaceAll(valid, sdk.ProtocolVersionV1Alpha1, sdk.ProtocolVersionV1Alpha2),
			handler: okResult,
			want:    "command protocol unsupported",
		},
		{name: "oversize request", input: strings.Repeat("x", (1<<20)+1), handler: okResult, want: "command request limit exceeded"},
		{
			name:    "expired deadline",
			input:   claimForDeadline(server.URL, t, time.Now().UTC().Add(-3*time.Hour)),
			handler: okResult,
			want:    "command deadline expired",
		},
		{name: "handler error", input: valid, handler: failing, want: "command handler failed"},
		{
			name: "result over budget", input: valid, handler: okResult,
			opts: func(o *command.Options) { o.MaxResultBytes = 16 },
			want: "command result limit exceeded",
		},
		{
			name: "result exactly one byte over budget by newline", input: valid, handler: okResult,
			opts: func(o *command.Options) {
				raw, _ := json.Marshal(mustResult(t, okResult, valid))
				o.MaxResultBytes = int64(len(raw)) // newline pushes it over
			},
			want: "command result limit exceeded",
		},
		{
			name: "result exactly at budget", input: valid, handler: okResult,
			opts: func(o *command.Options) {
				raw, _ := json.Marshal(mustResult(t, okResult, valid))
				o.MaxResultBytes = int64(len(raw)) + 1
			},
			wantOK: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			legacy := legacyOptions()
			if tt.opts != nil {
				tt.opts(&legacy)
			}
			old, got := runBoth(t, func() io.Reader { return strings.NewReader(tt.input) }, tt.handler, legacy)
			assertSameOutcome(t, old, got)
			if got.err != tt.want {
				t.Fatalf("error = %q, want %q", got.err, tt.want)
			}
			if tt.wantOK && len(got.stdout) == 0 {
				t.Fatal("expected a result on stdout")
			}
			if got.err != "" && len(got.stdout) != 0 {
				t.Fatal("a rejected claim must not write a result")
			}
		})
	}
}

func mustResult(t *testing.T, handle command.Handler, input string) sdk.Result {
	t.Helper()
	var request sdk.Request
	if err := json.Unmarshal([]byte(input), &request); err != nil {
		t.Fatal(err)
	}
	result, err := handle(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) { return len(p) - 1, nil }

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("pipe closed") }

func TestServeClaimMatchesSDKRunnerOnIOAndOptionFailures(t *testing.T) {
	t.Parallel()

	server := stubVault(t)
	valid := claimFor(server.URL, t)
	handler := collector.Handler{Getenv: testGetenv}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()

	tests := []struct {
		name   string
		ctx    context.Context
		reader func() io.Reader
		writer func() io.Writer
		opts   func(*command.Options)
		want   string
	}{
		{name: "short write", ctx: context.Background(), reader: func() io.Reader { return strings.NewReader(valid) }, writer: func() io.Writer { return shortWriter{} }, want: "command write failed"},
		{name: "write error", ctx: context.Background(), reader: func() io.Reader { return strings.NewReader(valid) }, writer: func() io.Writer { return failWriter{} }, want: "command write failed"},
		{name: "read error", ctx: context.Background(), reader: func() io.Reader { return failReader{} }, writer: func() io.Writer { return io.Discard }, want: "command read failed"},
		{name: "canceled context", ctx: canceled, reader: func() io.Reader { return strings.NewReader(valid) }, writer: func() io.Writer { return io.Discard }, want: "command canceled"},
		{
			name: "no protocols", ctx: context.Background(), reader: func() io.Reader { return strings.NewReader(valid) }, writer: func() io.Writer { return io.Discard },
			opts: func(o *command.Options) { o.SupportedProtocols = nil }, want: "command options invalid",
		},
		{
			name: "zero request budget", ctx: context.Background(), reader: func() io.Reader { return strings.NewReader(valid) }, writer: func() io.Writer { return io.Discard },
			opts: func(o *command.Options) { o.MaxRequestBytes = 0 }, want: "command options invalid",
		},
		{
			name: "zero result budget", ctx: context.Background(), reader: func() io.Reader { return strings.NewReader(valid) }, writer: func() io.Writer { return io.Discard },
			opts: func(o *command.Options) { o.MaxResultBytes = 0 }, want: "command options invalid",
		},
		{
			name: "unknown protocol option", ctx: context.Background(), reader: func() io.Reader { return strings.NewReader(valid) }, writer: func() io.Writer { return io.Discard },
			opts: func(o *command.Options) { o.SupportedProtocols = []string{"collector-sdk/v9"} }, want: "command options protocol invalid",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			legacy := legacyOptions()
			if tt.opts != nil {
				tt.opts(&legacy)
			}
			oldErr := command.Run(tt.ctx, tt.reader(), tt.writer(), handler.Handle, legacy)
			newErr := serveClaim(tt.ctx, tt.reader(), tt.writer(), nilCursor(handler.Handle), optionsFrom(legacy))
			if oldErr == nil || newErr == nil || oldErr.Error() != newErr.Error() || newErr.Error() != tt.want {
				t.Fatalf("errors old=%v new=%v, want both %q", oldErr, newErr, tt.want)
			}
		})
	}

	t.Run("nil arguments", func(t *testing.T) {
		t.Parallel()
		if err := serveClaim(context.Background(), nil, io.Discard, nilCursor(handler.Handle), defaultRunnerOptions()); err == nil || err.Error() != "command options invalid" {
			t.Fatalf("nil reader error = %v", err)
		}
	})
}

func decodeStdout(t *testing.T, stdout *bytes.Buffer) scopecursor.WireResult {
	t.Helper()
	decoder := json.NewDecoder(stdout)
	decoder.DisallowUnknownFields()
	var wire scopecursor.WireResult
	if err := decoder.Decode(&wire); err != nil {
		t.Fatalf("stdout is not one SDK result with an optional cursor: %v", err)
	}
	if decoder.More() {
		t.Fatal("stdout carries more than one JSON value")
	}
	return wire
}

// withHostCursor injects update as Config["host_scope_cursor"] into a claim
// request, the way the extension host does.
func withHostCursor(t *testing.T, raw string, update *scopecursor.Update) string {
	t.Helper()
	var request map[string]any
	if err := json.Unmarshal([]byte(raw), &request); err != nil {
		t.Fatal(err)
	}
	config := request["config"].(map[string]any)
	metadata := map[string]any{}
	for k, v := range update.Metadata {
		metadata[k] = v
	}
	config[scopecursor.HostConfigKey] = map[string]any{
		"cursor_value": update.CursorValue,
		"metadata":     metadata,
		"cas_version":  1,
		"updated_at":   time.Now().UTC().Format(time.RFC3339Nano),
	}
	out, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestRunClaimEmitsCursorThenUnchangedOnSecondClaim(t *testing.T) {
	t.Parallel()

	server := stubVault(t)
	raw := claimFor(server.URL, t)

	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), nil, strings.NewReader(raw), &stdout, &stderr, testGetenv); err != nil {
		t.Fatalf("first run error = %v", err)
	}
	first := decodeStdout(t, &stdout)
	if first.State != sdk.ResultComplete || len(first.Facts) != 2 {
		t.Fatalf("first State=%q facts=%d, want complete with 2", first.State, len(first.Facts))
	}
	if first.Cursor == nil || first.Cursor.Hold || first.Cursor.CursorValue != first.Generation.FreshnessHint {
		t.Fatalf("first cursor = %+v, want an advance to the freshness hint", first.Cursor)
	}
	if !strings.Contains(stderr.String(), `"cursor_decision":"miss"`) {
		t.Fatalf("stderr = %q, want a miss decision line", stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if err := run(context.Background(), nil, strings.NewReader(withHostCursor(t, raw, first.Cursor)), &stdout, &stderr, testGetenv); err != nil {
		t.Fatalf("second run error = %v", err)
	}
	second := decodeStdout(t, &stdout)
	if second.State != sdk.ResultUnchanged || len(second.Facts) != 0 {
		t.Fatalf("second State=%q facts=%d, want unchanged with 0", second.State, len(second.Facts))
	}
	if second.Cursor == nil || second.Cursor.CursorValue != first.Cursor.CursorValue ||
		second.Cursor.Metadata[scopecursor.MetaFullAt] != first.Cursor.Metadata[scopecursor.MetaFullAt] {
		t.Fatalf("second cursor = %+v, want the preserved first cursor %+v", second.Cursor, first.Cursor)
	}
	if _, err := sdk.NewValidator(collector.Contract()).ValidateResult(second.Result); err != nil {
		t.Fatalf("ValidateResult(unchanged) error = %v", err)
	}
	if !strings.Contains(stderr.String(), `"cursor_decision":"unchanged"`) {
		t.Fatalf("stderr = %q, want an unchanged decision line", stderr.String())
	}
}

func TestRunClaimMalformedHostCursorStillCompletes(t *testing.T) {
	t.Parallel()

	server := stubVault(t)
	var request map[string]any
	if err := json.Unmarshal([]byte(claimFor(server.URL, t)), &request); err != nil {
		t.Fatal(err)
	}
	request["config"].(map[string]any)[scopecursor.HostConfigKey] = []any{"not", "an", "object"}
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if err := run(context.Background(), nil, bytes.NewReader(raw), &stdout, &stderr, testGetenv); err != nil {
		t.Fatalf("run error = %v, want a full scan", err)
	}
	wire := decodeStdout(t, &stdout)
	if wire.State != sdk.ResultComplete || len(wire.Facts) != 2 || wire.Cursor == nil {
		t.Fatalf("State=%q facts=%d cursor=%+v, want complete with facts and an advancing cursor",
			wire.State, len(wire.Facts), wire.Cursor)
	}
	if !strings.Contains(stderr.String(), `"reason":"not_object"`) {
		t.Fatalf("stderr = %q, want an ignored_invalid not_object line", stderr.String())
	}
}

// TestServeClaimRefusesCursorOnFailureStates pins the runner side of the
// "never a cursor on retryable or terminal" rule: a handler bug cannot leak
// one onto the wire.
func TestServeClaimRefusesCursorOnFailureStates(t *testing.T) {
	t.Parallel()

	server := stubVault(t)
	handler := func(_ context.Context, request sdk.Request) (sdk.Result, *scopecursor.Update, error) {
		return sdk.Result{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			State:           sdk.ResultRetryable,
			Claim:           request.Claim,
			Generation:      sdk.Generation{ID: request.Claim.GenerationID},
			Statuses:        []sdk.Status{{Class: sdk.StatusFailure, FailureClass: "x", RetryAfterSeconds: 1}},
		}, &scopecursor.Update{CursorValue: "v"}, nil
	}
	var stdout bytes.Buffer
	err := serveClaim(context.Background(), strings.NewReader(claimFor(server.URL, t)), &stdout, handler, defaultRunnerOptions())
	if err == nil || err.Error() != "command encode failed" || stdout.Len() != 0 {
		t.Fatalf("err=%v stdout=%q, want encode failure and no output", err, stdout.String())
	}
}
