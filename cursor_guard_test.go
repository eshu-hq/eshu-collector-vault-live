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

	"github.com/eshu-hq/eshu-sdk/collector/scopecursor"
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
		{name: "invalid metadata", cursor: map[string]any{"cursor_value": "x", "metadata": map[string]any{"": "v"}}, reason: scopecursor.InvalidReasonInvalidMetadata},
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

// fakeHostCursorStore mirrors core Eshu's collector_scope_cursors semantics:
// nil or hold=true leaves the prior stored cursor untouched, while hold=false
// overwrites the stored cursor atomically on commit.
type fakeHostCursorStore struct {
	stored *scopecursor.Update
}

func (s *fakeHostCursorStore) apply(update *scopecursor.Update) {
	if update == nil || update.Hold {
		return
	}
	cp := *update
	if len(update.Metadata) > 0 {
		cp.Metadata = make(map[string]string, len(update.Metadata))
		for k, v := range update.Metadata {
			cp.Metadata[k] = v
		}
	}
	s.stored = &cp
}

func (s *fakeHostCursorStore) configFor(t *testing.T, base map[string]any) map[string]any {
	t.Helper()
	if s.stored == nil {
		return base
	}
	return hostConfig(t, base, s.stored)
}

func (s *fakeHostCursorStore) state() (scopecursor.State, bool) {
	if s.stored == nil {
		return scopecursor.State{}, false
	}
	var meta map[string]string
	if len(s.stored.Metadata) > 0 {
		meta = make(map[string]string, len(s.stored.Metadata))
		for k, v := range s.stored.Metadata {
			meta[k] = v
		}
	}
	return scopecursor.State{
		CursorValue: s.stored.CursorValue,
		ETag:        s.stored.ETag,
		Serial:      s.stored.Serial,
		Metadata:    meta,
		CASVersion:  3,
		UpdatedAt:   cursorTestEpoch,
	}, true
}

func TestHandleCleanDegradedCleanRecoveryDoesNotSkip(t *testing.T) {
	t.Parallel()

	var store fakeHostCursorStore
	base := testHandlerSettings()

	// Claim 1: clean A commits in full and advances the cursor to digest(A).
	claim1, update1 := mustHandleCursor(t, cursorHandler(t, cursorTestEpoch, cursorTestClient(), nil), store.configFor(t, base))
	cleanDigest := claim1.Generation.FreshnessHint
	if claim1.State != sdk.ResultComplete || len(claim1.Facts) == 0 || !strings.HasPrefix(cleanDigest, "complete:") {
		t.Fatalf("claim 1 State=%q facts=%d hint=%q, want complete digest with facts",
			claim1.State, len(claim1.Facts), cleanDigest)
	}
	store.apply(update1)

	// Claim 2: degraded B commits with a coverage warning and must advance the
	// host cursor to the unconfirmed sentinel rather than holding digest(A).
	var log2 bytes.Buffer
	claim2, update2 := mustHandleCursor(t,
		cursorHandler(t, cursorTestEpoch.Add(time.Hour), aclFailClient{cursorTestClient()}, &log2),
		store.configFor(t, base))
	if claim2.State != sdk.ResultComplete || !hasCoverageWarning(claim2.Facts) {
		t.Fatalf("claim 2 State=%q warning=%v, want degraded complete", claim2.State, hasCoverageWarning(claim2.Facts))
	}
	if !strings.HasPrefix(claim2.Generation.FreshnessHint, "partial:") || claim2.Generation.FreshnessHint == cleanDigest {
		t.Fatalf("claim 2 freshness_hint = %q, must not copy stale clean digest %q", claim2.Generation.FreshnessHint, cleanDigest)
	}
	assertUnconfirmedSentinelUpdate(t, claim2, update2)
	wantDecisions(t, &log2, "held")
	store.apply(update2)

	// Claim 3: clean A recovers well under the 24h backstop. It MUST commit A
	// in full and MUST NOT emit ResultUnchanged against Claim 1's digest.
	var log3 bytes.Buffer
	t3 := cursorTestEpoch.Add(2 * time.Hour)
	claim3, update3 := mustHandleCursor(t, cursorHandler(t, t3, cursorTestClient(), &log3), store.configFor(t, base))
	if claim3.State != sdk.ResultComplete || len(claim3.Facts) != len(claim1.Facts) {
		t.Fatalf("claim 3 State=%q facts=%d, want complete with %d facts", claim3.State, len(claim3.Facts), len(claim1.Facts))
	}
	if claim3.Generation.FreshnessHint != cleanDigest || update3 == nil || update3.Hold || update3.CursorValue != cleanDigest {
		t.Fatalf("claim 3 hint=%q update=%+v, want advance to %q", claim3.Generation.FreshnessHint, update3, cleanDigest)
	}
	if update3.Metadata[scopecursor.MetaFullAt] != t3.Format(time.RFC3339) {
		t.Fatalf("claim 3 full_at = %q, want %q", update3.Metadata[scopecursor.MetaFullAt], t3.Format(time.RFC3339))
	}
	wantDecisions(t, &log3, "advanced")
	store.apply(update3)

	// Claim 4: clean A again after recovery now safely short-circuits.
	claim4, update4 := mustHandleCursor(t,
		cursorHandler(t, cursorTestEpoch.Add(3*time.Hour), cursorTestClient(), nil),
		store.configFor(t, base))
	if claim4.State != sdk.ResultUnchanged || len(claim4.Facts) != 0 || update4 == nil ||
		update4.Metadata[scopecursor.MetaFullAt] != t3.Format(time.RFC3339) {
		t.Fatalf("claim 4 State=%q facts=%d update=%+v, want unchanged preserving full_at", claim4.State, len(claim4.Facts), update4)
	}
}

func TestHandleStoredSentinelNeverMatchesSubsequentClaim(t *testing.T) {
	t.Parallel()

	t.Run("repeated degraded scan never returns unchanged", func(t *testing.T) {
		t.Parallel()
		var store fakeHostCursorStore
		base := testHandlerSettings()
		degraded := aclFailClient{cursorTestClient()}

		_, u1 := mustHandleCursor(t, cursorHandler(t, cursorTestEpoch, cursorTestClient(), nil), store.configFor(t, base))
		store.apply(u1)
		_, u2 := mustHandleCursor(t, cursorHandler(t, cursorTestEpoch.Add(time.Hour), degraded, nil), store.configFor(t, base))
		store.apply(u2)

		var log3 bytes.Buffer
		r3, u3 := mustHandleCursor(t, cursorHandler(t, cursorTestEpoch.Add(2*time.Hour), degraded, &log3), store.configFor(t, base))
		if r3.State != sdk.ResultComplete || !hasCoverageWarning(r3.Facts) || !strings.HasPrefix(r3.Generation.FreshnessHint, "partial:") {
			t.Fatalf("r3 State=%q warning=%v hint=%q, want degraded complete", r3.State, hasCoverageWarning(r3.Facts), r3.Generation.FreshnessHint)
		}
		assertUnconfirmedSentinelUpdate(t, r3, u3)
		wantDecisions(t, &log3, "held")
	})

	t.Run("planCursor clean -> ResultPartial -> clean commits in full", func(t *testing.T) {
		t.Parallel()
		var store fakeHostCursorStore
		fp := strings.Repeat("a", 64)
		cleanDigest := "complete:" + strings.Repeat("1", 64)
		cleanRes := sdk.Result{
			State:      sdk.ResultComplete,
			Generation: sdk.Generation{FreshnessHint: cleanDigest},
			Facts:      []sdk.Fact{{Kind: "vault_auth_mount", StableKey: "k1"}},
		}

		// Claim 1: clean A.
		s1, f1 := store.state()
		_, u1, _ := planCursor(cleanRes, s1, f1, cursorPlan{fingerprint: fp, now: cursorTestEpoch})
		store.apply(u1)

		// Claim 2: ResultPartial B must emit the sentinel and keep its partial hint.
		s2, f2 := store.state()
		partialRes := sdk.Result{State: sdk.ResultPartial, Generation: sdk.Generation{FreshnessHint: "partial:" + strings.Repeat("2", 64)}}
		got2, u2, d2 := planCursor(partialRes, s2, f2, cursorPlan{fingerprint: fp, now: cursorTestEpoch.Add(time.Hour)})
		if got2.State != sdk.ResultPartial || got2.Generation.FreshnessHint != partialRes.Generation.FreshnessHint || d2 != scopecursor.DecisionHeld {
			t.Fatalf("claim 2 got=%+v decision=%q", got2, d2)
		}
		assertUnconfirmedSentinelUpdate(t, got2, u2)
		store.apply(u2)

		// Claim 3a: another ResultPartial against stored sentinel never returns unchanged.
		s3, f3 := store.state()
		got3p, u3p, d3p := planCursor(partialRes, s3, f3, cursorPlan{fingerprint: fp, now: cursorTestEpoch.Add(2 * time.Hour)})
		if got3p.State != sdk.ResultPartial || d3p != scopecursor.DecisionHeld {
			t.Fatalf("claim 3p got=%+v decision=%q, want partial/held", got3p, d3p)
		}
		assertUnconfirmedSentinelUpdate(t, got3p, u3p)

		// Claim 3b: clean A recovery against stored sentinel must emit in full.
		got3, u3, d3 := planCursor(cleanRes, s3, f3, cursorPlan{fingerprint: fp, now: cursorTestEpoch.Add(2 * time.Hour)})
		if got3.State != sdk.ResultComplete || len(got3.Facts) != 1 || d3 != scopecursor.DecisionAdvanced {
			t.Fatalf("claim 3 got State=%q facts=%d decision=%q, want complete/1/advanced", got3.State, len(got3.Facts), d3)
		}
		if u3 == nil || u3.Hold || u3.CursorValue != cleanDigest {
			t.Fatalf("claim 3 update = %+v, want advance to %q", u3, cleanDigest)
		}
	})

	t.Run("stored sentinel with forged matching metadata never returns unchanged", func(t *testing.T) {
		t.Parallel()
		fp := strings.Repeat("a", 64)
		forged := scopecursor.State{
			CursorValue: CursorUnconfirmedSentinel,
			Metadata:    scopecursor.NewMetadata(fp, CursorDigestVersion, cursorTestEpoch, nil),
		}
		res := sdk.Result{
			State:      sdk.ResultComplete,
			Generation: sdk.Generation{FreshnessHint: CursorUnconfirmedSentinel},
			Facts:      []sdk.Fact{{Kind: "vault_auth_mount", StableKey: "k1"}},
		}
		got, _, decision := planCursor(res, forged, true, cursorPlan{fingerprint: fp, now: cursorTestEpoch.Add(time.Hour)})
		if got.State != sdk.ResultComplete || decision != scopecursor.DecisionAdvanced {
			t.Fatalf("forged sentinel State=%q decision=%q, want complete/advanced", got.State, decision)
		}
	})
}
