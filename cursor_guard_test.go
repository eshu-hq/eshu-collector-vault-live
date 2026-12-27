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

	"github.com/eshu-hq/eshu-collector-vault-live/internal/scopecursor"
)

func TestHandleGuardMismatchForcesFullEmit(t *testing.T) {
	t.Parallel()

	_, first := mustHandleCursor(t, cursorHandler(t, cursorTestEpoch, cursorTestClient(), nil), testHandlerSettings())
	later := cursorTestEpoch.Add(time.Hour)

	tests := []struct {
		name   string
		mutate func(config map[string]any, update *scopecursor.Update)
	}{
		{
			name: "config fingerprint differs",
			mutate: func(_ map[string]any, update *scopecursor.Update) {
				update.Metadata[scopecursor.MetaConfigFingerprint] = strings.Repeat("0", 64)
			},
		},
		{
			name: "digest version differs",
			mutate: func(_ map[string]any, update *scopecursor.Update) {
				update.Metadata[scopecursor.MetaDigestVersion] = "vault-live-cursor-v0"
			},
		},
		{
			name: "effective target config changed",
			mutate: func(config map[string]any, _ *scopecursor.Update) {
				target := config["targets"].([]any)[0].(map[string]any)
				target["environment"] = "prod"
			},
		},
		{
			name: "namespace discovery toggled",
			mutate: func(config map[string]any, _ *scopecursor.Update) {
				target := config["targets"].([]any)[0].(map[string]any)
				target["discover_namespaces"] = true
			},
		},
		{
			name: "guard metadata missing",
			mutate: func(_ map[string]any, update *scopecursor.Update) {
				update.Metadata = map[string]string{scopecursor.MetaFullAt: cursorTestEpoch.Format(time.RFC3339)}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			stored := *first
			stored.Metadata = map[string]string{}
			for k, v := range first.Metadata {
				stored.Metadata[k] = v
			}
			config := testHandlerSettings()
			tt.mutate(config, &stored)

			var log bytes.Buffer
			handler := cursorHandler(t, later, cursorTestClient(), &log)
			result, update := mustHandleCursor(t, handler, hostConfig(t, config, &stored))

			if result.State != sdk.ResultComplete || len(result.Facts) == 0 {
				t.Fatalf("State=%q facts=%d, want complete with facts", result.State, len(result.Facts))
			}
			if update == nil || update.Hold || update.CursorValue != result.Generation.FreshnessHint {
				t.Fatalf("update = %+v, want an advancing cursor", update)
			}
			wantDecisions(t, &log, "advanced")
		})
	}
}

func TestHandleAgeCapForcesBackstop(t *testing.T) {
	t.Parallel()

	_, first := mustHandleCursor(t, cursorHandler(t, cursorTestEpoch, cursorTestClient(), nil), testHandlerSettings())

	t.Run("one second under the cap stays unchanged", func(t *testing.T) {
		t.Parallel()
		now := cursorTestEpoch.Add(24*time.Hour - time.Second)
		result, _ := mustHandleCursor(t, cursorHandler(t, now, cursorTestClient(), nil), hostConfig(t, testHandlerSettings(), first))
		if result.State != sdk.ResultUnchanged {
			t.Fatalf("State = %q, want unchanged", result.State)
		}
	})
	for _, age := range []time.Duration{24 * time.Hour, 48 * time.Hour} {
		t.Run("age "+age.String()+" forces a full emit", func(t *testing.T) {
			t.Parallel()
			var log bytes.Buffer
			now := cursorTestEpoch.Add(age)
			result, update := mustHandleCursor(t, cursorHandler(t, now, cursorTestClient(), &log), hostConfig(t, testHandlerSettings(), first))
			if result.State != sdk.ResultComplete || len(result.Facts) == 0 {
				t.Fatalf("State=%q facts=%d, want complete with facts", result.State, len(result.Facts))
			}
			if update == nil || update.Metadata[scopecursor.MetaFullAt] != now.Format(time.RFC3339) {
				t.Fatalf("update = %+v, want full_at refreshed to %s", update, now.Format(time.RFC3339))
			}
			wantDecisions(t, &log, "backstop_forced")
		})
	}
}

func TestHandleMalformedHostCursorFailsOpen(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		cursor any
		reason string
	}{
		{name: "not an object", cursor: "garbage", reason: scopecursor.InvalidReasonNotObject},
		{name: "unknown field", cursor: map[string]any{"cursor_value": "x", "bogus": true}, reason: scopecursor.InvalidReasonDecodeFailed},
		{name: "oversized cursor value", cursor: map[string]any{"cursor_value": strings.Repeat("a", scopecursor.MaxCursorValueBytes+1)}, reason: scopecursor.InvalidReasonBoundsExceeded},
		{name: "bad timestamp", cursor: map[string]any{"cursor_value": "x", "updated_at": "yesterday"}, reason: scopecursor.InvalidReasonInvalidTime},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			config := testHandlerSettings()
			config[scopecursor.HostConfigKey] = tt.cursor
			var log bytes.Buffer
			result, update := mustHandleCursor(t, cursorHandler(t, cursorTestEpoch, cursorTestClient(), &log), config)

			if result.State != sdk.ResultComplete || len(result.Facts) == 0 {
				t.Fatalf("State=%q facts=%d, want a full complete scan, never terminal", result.State, len(result.Facts))
			}
			if update == nil || update.Hold || update.CursorValue != result.Generation.FreshnessHint {
				t.Fatalf("update = %+v, want an advancing cursor", update)
			}
			wantDecisions(t, &log, "ignored_invalid:"+tt.reason, "miss")
		})
	}
}

func TestHandleValidHostCursorKeyNeverReachesSettingsParser(t *testing.T) {
	t.Parallel()

	// A strict settings parser must never see host_scope_cursor; a nil
	// cursor value is the host's "no state" shape and also falls open.
	config := testHandlerSettings()
	config[scopecursor.HostConfigKey] = nil
	result, update := mustHandleCursor(t, cursorHandler(t, cursorTestEpoch, cursorTestClient(), nil), config)
	if result.State != sdk.ResultComplete || update == nil {
		t.Fatalf("State=%q update=%+v, want complete with an advancing cursor", result.State, update)
	}
}

func TestConfigFingerprintCoversTargetAndExcludesSecrets(t *testing.T) {
	t.Parallel()

	base := TargetConfig{
		ScopeID: "vault_live:a", VaultClusterID: "vault-a", Namespace: "admin",
		Address: "https://vault.internal.example:8200", Token: "s.secret-one",
		KubernetesClusterIDs: map[string]string{"kubernetes/": "k8s-1", "other/": "k8s-2"},
	}
	fp := configFingerprint(base, "inst", "vault_live")
	if len(fp) != 64 {
		t.Fatalf("fingerprint = %q, want 64 hex", fp)
	}
	if again := configFingerprint(base, "inst", "vault_live"); again != fp {
		t.Fatal("fingerprint is not deterministic")
	}
	rotated := base
	rotated.Token = "s.secret-two"
	if configFingerprint(rotated, "inst", "vault_live") != fp {
		t.Fatal("token rotation must not change the fingerprint (the token is never an input)")
	}
	credentialed := base
	credentialed.Address = "https://u:pw1@vault.internal.example:8200?token=a#frag"
	credentialed.SourceURI = "https://u:pw1@vault.internal.example:8200/ui?token=a"
	plain := base
	plain.Address = "https://vault.internal.example:8200"
	plain.SourceURI = "https://vault.internal.example:8200/ui"
	rotatedCreds := credentialed
	rotatedCreds.Address = "https://u:pw2@vault.internal.example:8200?token=b#other"
	rotatedCreds.SourceURI = "https://u:pw2@vault.internal.example:8200/ui?token=b"
	if configFingerprint(credentialed, "inst", "vault_live") != configFingerprint(rotatedCreds, "inst", "vault_live") {
		t.Error("address userinfo or query credentials changed the fingerprint")
	}
	if configFingerprint(credentialed, "inst", "vault_live") != configFingerprint(plain, "inst", "vault_live") {
		t.Error("stripping credentials from the address changed the fingerprint")
	}
	changes := map[string]func(*TargetConfig){
		"scope":       func(c *TargetConfig) { c.ScopeID = "vault_live:b" },
		"cluster":     func(c *TargetConfig) { c.VaultClusterID = "vault-b" },
		"namespace":   func(c *TargetConfig) { c.Namespace = "other" },
		"address":     func(c *TargetConfig) { c.Address = "https://other.example:8200" },
		"source_uri":  func(c *TargetConfig) { c.SourceURI = "https://x" },
		"display":     func(c *TargetConfig) { c.DisplayName = "x" },
		"environment": func(c *TargetConfig) { c.Environment = "prod" },
		"k8s id":      func(c *TargetConfig) { c.KubernetesClusterID = "k" },
		"k8s id map":  func(c *TargetConfig) { c.KubernetesClusterIDs = map[string]string{"kubernetes/": "k8s-9"} },
		"discover":    func(c *TargetConfig) { c.DiscoverNamespaces = true },
	}
	for name, mutate := range changes {
		changed := base
		mutate(&changed)
		if configFingerprint(changed, "inst", "vault_live") == fp {
			t.Errorf("%s change did not change the fingerprint", name)
		}
	}
	if configFingerprint(base, "inst-2", "vault_live") == fp {
		t.Error("collector instance id change did not change the fingerprint")
	}
	if configFingerprint(base, "inst", "other_system") == fp {
		t.Error("source system change did not change the fingerprint")
	}
}

func TestCursorCarriesNoSecretMaterial(t *testing.T) {
	t.Parallel()

	const (
		token   = "s.canary-token-7f3a"
		address = "https://vault-canary.internal.example:8200"
		kvPath  = "payments/prod/db-password"
		envName = "VAULT_TOKEN_CANARY"
	)
	getenv := func(key string) string {
		switch key {
		case envName:
			return token
		case envRedactionKey:
			return "canary-redaction-key-91bd"
		}
		return ""
	}
	config := map[string]any{
		"collector_instance_id": "vault-live-1",
		"targets": []any{map[string]any{
			"vault_cluster_id": "vault-a", "namespace": "admin",
			"address": address, "token_env": envName, "source_uri": address,
		}},
	}
	client := &fakeVaultClient{
		authMounts: []AuthMount{{Path: "kubernetes/", Accessor: "acc", Method: "kubernetes"}},
		kvMetadata: []KVMetadata{{MountPath: "secret/", Path: kvPath, CurrentVersion: 3}},
	}
	var log bytes.Buffer
	handler := Handler{
		Getenv: getenv, Log: &log,
		Now:          func() time.Time { return cursorTestEpoch },
		NewCollector: fakeCollectClient(client),
	}
	first, update, err := handler.HandleWithCursor(context.Background(), cursorRequest(t, config))
	if err != nil || update == nil {
		t.Fatalf("err=%v update=%+v", err, update)
	}
	second, secondUpdate, err := handler.HandleWithCursor(context.Background(), cursorRequest(t, hostConfig(t, config, update)))
	if err != nil || second.State != sdk.ResultUnchanged || secondUpdate == nil {
		t.Fatalf("second claim err=%v State=%q update=%+v, want unchanged", err, second.State, secondUpdate)
	}
	_ = first

	wireFirst, err := json.Marshal(update)
	if err != nil {
		t.Fatal(err)
	}
	wireSecond, err := json.Marshal(secondUpdate)
	if err != nil {
		t.Fatal(err)
	}
	var decisionLines []string
	for _, line := range strings.Split(strings.TrimSpace(log.String()), "\n") {
		if strings.Contains(line, `"scope_cursor"`) {
			decisionLines = append(decisionLines, line)
		}
	}
	surfaces := string(wireFirst) + string(wireSecond) + strings.Join(decisionLines, "\n")
	for _, canary := range []string{
		token, "canary-token", address, "vault-canary", "internal.example", kvPath, "db-password",
		envName, "canary-redaction-key", "kubernetes/", "secret/",
	} {
		if strings.Contains(surfaces, canary) {
			t.Fatalf("cursor surface leaks %q:\n%s", canary, surfaces)
		}
	}
}
