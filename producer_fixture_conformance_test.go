// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
)

const (
	producerFixturePath    = "testdata/contract-fixture.json"
	producerFixturePinPath = "testdata/contract-fixture.pin.json"
)

// TestProducerFixtureConformance runs real Handler.Handle over a deterministic
// local Vault HTTP server across all 9 declared Vault fact kinds, verifies
// two-run determinism, manifest/contract/schema conformance, and share-safety
// via conformance.VerifyProducerFixture, and pins the canonical artifact and
// SHA-256 metadata in testdata/.
func TestProducerFixtureConformance(t *testing.T) {
	manifest := loadManifest(t)
	// manifest.yaml deliberately omits consumerContracts.reducer.phases (verified
	// by TestManifestReleaseProvenance); populate the trusted core reducer phase
	// on the in-memory copy so conformance.Run validates core fact authorization.
	manifest.Spec.ConsumerContracts.Reducer.Phases = []string{"secrets_iam"}
	schemas := vaultPayloadSchemas(t, manifest)
	coreFacts, reserved := vaultCoreTestAuthorization(t)
	contract := Contract()

	stub := newVaultStub(t)
	seedFullVault(stub)
	// Replace the third-party JWT audience URL with a reserved placeholder
	// domain so the committed contract fixture stays strictly share-safe.
	stub.routes["/v1/auth/jwt/role/gh"] = `{"data":{"role_type":"jwt","bound_audiences":["https://idp.example.test/org"],` +
		`"bound_claims":{"repository":"` + canaryClaimValue + `"},"token_policies":["gh-deploy"]}}`
	srv := httptest.NewServer(stub.handler())
	t.Cleanup(srv.Close)

	fixedNow := time.Date(2026, time.September, 1, 0, 0, 0, 0, time.UTC)
	claim := sdk.Claim{
		ComponentID:   ComponentID,
		InstanceID:    "vault-live-1",
		CollectorKind: CollectorKind,
		SourceSystem:  CollectorKind,
		Scope:         sdk.Scope{ID: mustScopeID(t, "vault-a", "admin"), Kind: "vault_cluster"},
		SourceRunID:   "run-1",
		GenerationID:  "vault_live:generation-9",
		WorkItemID:    "work-1",
		FencingToken:  "7",
		Attempt:       1,
		Deadline:      fixedNow.Add(time.Hour),
		ConfigHandle:  "component-config:vault-test",
	}
	config := map[string]any{
		"collector_instance_id": "vault-live-1",
		"targets": []any{map[string]any{
			"vault_cluster_id":       "vault-a",
			"namespace":              "admin",
			"address":                srv.URL,
			"token_env":              "VAULT_TOKEN_TEST",
			"kubernetes_cluster_id":  "cluster-default",
			"kubernetes_cluster_ids": map[string]any{"k8s-east/": "cluster-east"},
		}},
	}
	handler := Handler{
		Getenv: testHandlerEnv(t, canaryVaultToken),
		Now:    func() time.Time { return fixedNow },
	}

	collectFn := func() (sdk.Result, error) {
		result, err := handler.Handle(context.Background(), sdk.Request{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			Claim:           claim,
			Contract:        contract,
			Config:          config,
		})
		if err != nil {
			return sdk.Result{}, err
		}
		if result.State != sdk.ResultComplete {
			return sdk.Result{}, fmt.Errorf("Handler.Handle state = %q, want %q", result.State, sdk.ResultComplete)
		}
		for i := range result.Statuses {
			if result.Statuses[i].SourceLatencyMS < 0 {
				return sdk.Result{}, fmt.Errorf("statuses[%d].SourceLatencyMS = %d, want >= 0", i, result.Statuses[i].SourceLatencyMS)
			}
			result.Statuses[i].SourceLatencyMS = 0
		}
		return result, nil
	}

	baseOpts := conformance.ProducerFixtureOptions{
		PayloadSchemas:          schemas,
		Contract:                &contract,
		Manifest:                &manifest,
		CoreFacts:               coreFacts,
		ReservedFactKinds:       reserved,
		HostRewrites:            map[string]string{srv.URL: "https://vault-live.example.test"},
		EnforcePlaceholderHosts: true,
	}

	if os.Getenv("ESHU_UPDATE_PRODUCER_FIXTURE") == "1" {
		artifact, err := conformance.VerifyProducerFixture(conformance.VerifyProducerFixtureOptions{
			ProducerFixtureOptions: baseOpts,
			Collect:                collectFn,
		})
		if err != nil {
			t.Fatalf("VerifyProducerFixture(update) error = %v", err)
		}
		assertDeclaredKindsCovered(t, manifest, artifact.FactKinds)
		writeProducerFixtureFiles(t, artifact)
		return
	}

	committedJSON, err := os.ReadFile(producerFixturePath)
	if err != nil {
		t.Fatalf("read %s: %v (run with ESHU_UPDATE_PRODUCER_FIXTURE=1 to generate)", producerFixturePath, err)
	}
	pinRaw, err := os.ReadFile(producerFixturePinPath)
	if err != nil {
		t.Fatalf("read %s: %v (run with ESHU_UPDATE_PRODUCER_FIXTURE=1 to generate)", producerFixturePinPath, err)
	}
	var pin conformance.ProducerFixturePin
	if err := json.Unmarshal(pinRaw, &pin); err != nil {
		t.Fatalf("unmarshal %s: %v", producerFixturePinPath, err)
	}
	if pin.SchemaVersion != conformance.ProducerFixturePinSchemaVersion {
		t.Fatalf("pin.schema_version = %q, want %q", pin.SchemaVersion, conformance.ProducerFixturePinSchemaVersion)
	}
	if pin.FixturePath != producerFixturePath {
		t.Fatalf("pin.fixture_path = %q, want %q", pin.FixturePath, producerFixturePath)
	}

	artifact, err := conformance.VerifyProducerFixture(conformance.VerifyProducerFixtureOptions{
		ProducerFixtureOptions: baseOpts,
		Collect:                collectFn,
		CommittedJSON:          committedJSON,
		CommittedSHA256:        pin.SHA256,
	})
	if err != nil {
		t.Fatalf("VerifyProducerFixture() error = %v", err)
	}
	assertDeclaredKindsCovered(t, manifest, artifact.FactKinds)

	if pin.FactCount != artifact.FactCount {
		t.Fatalf("pin.fact_count = %d, want %d", pin.FactCount, artifact.FactCount)
	}
	if !slices.Equal(pin.FactKinds, artifact.FactKinds) {
		t.Fatalf("pin.fact_kinds = %v, want %v", pin.FactKinds, artifact.FactKinds)
	}
	if pin.SHA256 != artifact.SHA256 {
		t.Fatalf("pin.sha256 = %q, want %q", pin.SHA256, artifact.SHA256)
	}
}

func assertDeclaredKindsCovered(t *testing.T, manifest conformance.Manifest, emitted []string) {
	t.Helper()
	want := make([]string, 0, len(manifest.Spec.EmittedFacts))
	for _, family := range manifest.Spec.EmittedFacts {
		want = append(want, family.Kind)
	}
	slices.Sort(want)
	if !slices.Equal(emitted, want) {
		t.Fatalf("emitted fact kinds = %v, want all declared kinds %v", emitted, want)
	}
}

func writeProducerFixtureFiles(t *testing.T, artifact conformance.ProducerFixtureArtifact) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(producerFixturePath), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(producerFixturePath), err)
	}
	if err := os.WriteFile(producerFixturePath, artifact.CanonicalJSON, 0o644); err != nil {
		t.Fatalf("write %s: %v", producerFixturePath, err)
	}
	pinBytes, err := json.MarshalIndent(artifact.Pin(producerFixturePath), "", "  ")
	if err != nil {
		t.Fatalf("marshal pin: %v", err)
	}
	pinBytes = append(pinBytes, '\n')
	if err := os.WriteFile(producerFixturePinPath, pinBytes, 0o644); err != nil {
		t.Fatalf("write %s: %v", producerFixturePinPath, err)
	}
}
