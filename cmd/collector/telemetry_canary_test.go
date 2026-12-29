// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	collector "github.com/eshu-hq/eshu-collector-vault-live"
	sdk "github.com/eshu-hq/eshu-sdk/collector"
	sdkotel "github.com/eshu-hq/eshu-sdk/otel"
)

// Trap 6: Zero raw input / URL / credential echo on stderr or stdout across
// hostile protocol_version, Vault tokens, secret OTLP endpoints, and
// BootstrapCollector errors.
func TestCanaryZeroLeakOnStderrAndStdout(t *testing.T) {
	t.Parallel()

	t.Run("hostile protocol_version never echoes", func(t *testing.T) {
		t.Parallel()
		const hostileProto = "collector-sdk/HOSTILE-PROTO-CANARY-9911"
		server := stubVault(t)
		raw := strings.ReplaceAll(claimFor(server.URL, t), sdk.ProtocolVersionV1Alpha1, hostileProto)
		var stdout, stderr bytes.Buffer
		err := run(context.Background(), nil, strings.NewReader(raw), &stdout, &stderr, testGetenv)
		if err == nil {
			t.Fatal("expected unsupported protocol error")
		}
		for _, surface := range []string{err.Error(), stdout.String(), stderr.String()} {
			if strings.Contains(surface, hostileProto) {
				t.Fatalf("hostile protocol_version leaked into %q", surface)
			}
		}
	})

	t.Run("vault token and secret OTLP endpoint userinfo never echo", func(t *testing.T) {
		t.Parallel()
		const vaultTokenCanary = "hvs.CANARY-VAULT-TOKEN-7744"
		const otlpSecretCanary = "CANARY-OTLP-SECRET-1122"
		const otlpBadURLCanary = "CANARY-OTLP-BADURL-3344"
		const otlpBareCanary = "CANARY-OTLP-BARE-5566"
		const otlpProtoCanary = "CANARY-OTLP-PROTO-6677"
		const bootstrapErrCanary = "CANARY-BOOTSTRAP-ERR-7788"

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/v1/sys/auth":
				_, _ = w.Write([]byte(`{"data":{"kubernetes/":{"type":"kubernetes","accessor":"acc"}}}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()

		cases := []struct {
			name        string
			endpoint    string
			protocol    string
			bootstrapFn func(context.Context, sdkotel.CollectorConfig, sdk.Request) (context.Context, *sdkotel.CollectorRuntime, error)
			canaries    []string
		}{
			{
				name:     "valid OTLP URL with userinfo query and fragment",
				endpoint: "http://otlpuser:" + otlpSecretCanary + "@127.0.0.1:1/otlp?k=" + otlpSecretCanary + "#" + otlpSecretCanary,
				protocol: "http/protobuf",
				canaries: []string{vaultTokenCanary, otlpSecretCanary},
			},
			{
				name:     "invalid OTLP URL with userinfo",
				endpoint: "http://otlpuser:" + otlpBadURLCanary + "@bad host:4318",
				canaries: []string{vaultTokenCanary, otlpBadURLCanary},
			},
			{
				name:     "bare OTLP host with userinfo",
				endpoint: "otlpuser:" + otlpBareCanary + "@127.0.0.1:4317",
				canaries: []string{vaultTokenCanary, otlpBareCanary},
			},
			{
				name:     "invalid OTLP protocol",
				endpoint: "http://127.0.0.1:4318",
				protocol: otlpProtoCanary,
				canaries: []string{vaultTokenCanary, otlpProtoCanary},
			},
			{
				name: "BootstrapCollector raw error never echoed",
				bootstrapFn: func(context.Context, sdkotel.CollectorConfig, sdk.Request) (context.Context, *sdkotel.CollectorRuntime, error) {
					return nil, nil, errors.New("raw endpoint " + bootstrapErrCanary)
				},
				canaries: []string{vaultTokenCanary, bootstrapErrCanary},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				getenv := func(key string) string {
					switch key {
					case testTokenEnvVar:
						return vaultTokenCanary
					case "ESHU_VAULT_LIVE_REDACTION_KEY":
						return testRedactKey
					case "OTEL_EXPORTER_OTLP_ENDPOINT":
						return tc.endpoint
					case "OTEL_EXPORTER_OTLP_PROTOCOL":
						return tc.protocol
					}
					return ""
				}
				var stdout, stderr bytes.Buffer
				opts := claimRunnerOptions(&stderr, getenv)
				opts.telemetry.shutdownTimeout = 50 * time.Millisecond
				opts.telemetry.bootstrapFn = tc.bootstrapFn
				handler := collector.Handler{Getenv: getenv}

				err := serveClaim(context.Background(), strings.NewReader(claimFor(server.URL, t)), &stdout, handler.HandleWithCursor, opts)
				if err != nil {
					t.Fatalf("serveClaim() error = %v, want non-fatal telemetry fallback", err)
				}
				for _, canary := range tc.canaries {
					if strings.Contains(stdout.String(), canary) {
						t.Fatalf("canary %q leaked to stdout: %s", canary, stdout.String())
					}
					if strings.Contains(stderr.String(), canary) {
						t.Fatalf("canary %q leaked to stderr: %s", canary, stderr.String())
					}
				}
			})
		}
	})
}

func TestSanitizeOTLPConfigMatrix(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		env      map[string]string
		wantEP   string
		wantProt sdkotel.OTLPProtocol
		wantIns  bool
		wantCode string
	}{
		{name: "empty"},
		{
			name:     "https strips userinfo query fragment",
			env:      map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "https://u:p@otel.internal:4318/v1/?token=x#frag", "OTEL_EXPORTER_OTLP_PROTOCOL": "http/protobuf"},
			wantEP:   "https://otel.internal:4318/v1",
			wantProt: sdkotel.OTLPProtocolHTTP,
		},
		{
			name:     "http implies insecure",
			env:      map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:4318", "OTEL_EXPORTER_OTLP_PROTOCOL": "http"},
			wantEP:   "http://127.0.0.1:4318",
			wantProt: sdkotel.OTLPProtocolHTTP,
			wantIns:  true,
		},
		{
			name:     "bare host port with insecure flag",
			env:      map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "127.0.0.1:4317", "OTEL_EXPORTER_OTLP_INSECURE": "true"},
			wantEP:   "127.0.0.1:4317",
			wantProt: sdkotel.OTLPProtocolGRPC,
			wantIns:  true,
		},
		{
			name:     "unsupported scheme rejected",
			env:      map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "ftp://u:p@otel.internal:4317"},
			wantCode: "otlp_endpoint_invalid",
		},
		{
			name:     "empty host rejected",
			env:      map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "https:///path"},
			wantCode: "otlp_endpoint_invalid",
		},
		{
			name:     "bare host with userinfo rejected",
			env:      map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "u:p@otel.internal:4317"},
			wantCode: "otlp_endpoint_invalid",
		},
		{
			name:     "invalid protocol rejected",
			env:      map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "127.0.0.1:4317", "OTEL_EXPORTER_OTLP_PROTOCOL": "bogus"},
			wantCode: "otlp_protocol_invalid",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := sanitizeOTLPConfig(func(k string) string { return tc.env[k] })
			if got.endpoint != tc.wantEP || got.protocol != tc.wantProt || got.insecure != tc.wantIns || got.errCode != tc.wantCode {
				t.Fatalf("sanitizeOTLPConfig() = %+v, want ep=%q prot=%q ins=%t code=%q",
					got, tc.wantEP, tc.wantProt, tc.wantIns, tc.wantCode)
			}
		})
	}
}
