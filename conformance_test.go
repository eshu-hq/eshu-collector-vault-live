// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	"github.com/eshu-hq/eshu-sdk/factschema/fixturepack"

	"github.com/eshu-hq/eshu-collector-vault-live/document"
)

func vaultCoreTestAuthorization(t *testing.T) (*conformance.CoreFactContext, []string) {
	t.Helper()

	facts := make([]conformance.CoreFactAuthorization, 0, len(document.FactKinds))
	reserved := make([]string, 0, len(document.FactKinds))
	for _, kind := range document.FactKinds {
		facts = append(facts, conformance.CoreFactAuthorization{
			Kind:             kind,
			PayloadSchemaRef: kind,
			Emissions: []conformance.CoreFactEmission{
				{CollectorKind: CollectorKind, SchemaVersions: []string{SchemaVersion}},
			},
			ReducerPhases: []string{"secrets_iam"},
		})
		reserved = append(reserved, kind)
	}
	return &conformance.CoreFactContext{
		ComponentID:      ComponentID,
		ComponentVersion: ComponentVersion,
		Facts:            facts,
	}, reserved
}

func vaultPayloadSchemas(t *testing.T, manifest conformance.Manifest) map[string]json.RawMessage {
	t.Helper()

	schemas := make(map[string]json.RawMessage, len(manifest.Spec.EmittedFacts))
	for _, family := range manifest.Spec.EmittedFacts {
		if strings.TrimSpace(family.PayloadSchemaRef) == "" {
			t.Fatalf("manifest emittedFacts[%q] missing payloadSchemaRef", family.Kind)
		}
		schema, ok := fixturepack.SchemaFor(family.PayloadSchemaRef)
		if !ok {
			t.Fatalf("pinned fixture pack ships no schema for %q (kind %q)", family.PayloadSchemaRef, family.Kind)
		}
		schemas[family.Kind] = schema
	}
	return schemas
}

func hasConformanceFinding(report conformance.Report, code conformance.FindingCode) bool {
	for _, finding := range report.Findings {
		if finding.Code == code {
			return true
		}
	}
	return false
}

// TestConformanceHTTPFixturePack proves real HTTP collection against the
// deterministic local Vault httptest.Server covers all 9 declared Vault fact
// kinds and passes conformance.Run(ModeFixture) against manifest.yaml and
// pinned fixturepack schemas, while invalid payloads for every declared kind
// fail closed with payload_schema_invalid.
func TestConformanceHTTPFixturePack(t *testing.T) {
	t.Parallel()

	manifest := loadManifest(t)
	// manifest.yaml deliberately omits consumerContracts.reducer.phases (verified
	// by TestManifestReleaseProvenance); populate the trusted core reducer phase
	// on the in-memory copy so conformance.Run validates core fact authorization.
	manifest.Spec.ConsumerContracts.Reducer.Phases = []string{"secrets_iam"}
	schemas := vaultPayloadSchemas(t, manifest)
	coreFacts, reserved := vaultCoreTestAuthorization(t)

	stub := newVaultStub(t)
	seedFullVault(stub)
	result := runFullVaultHandler(t, stub)
	if result.State != sdk.ResultComplete {
		t.Fatalf("State = %q, want complete", result.State)
	}
	mustValidate(t, result)

	seen := make(map[string]int, len(manifest.Spec.EmittedFacts))
	for _, fact := range result.Facts {
		seen[fact.Kind]++
	}
	for _, family := range manifest.Spec.EmittedFacts {
		if seen[family.Kind] == 0 {
			t.Fatalf("full Vault HTTP fixture omitted declared fact kind %q (emitted=%v)", family.Kind, seen)
		}
	}

	report := conformance.Run(conformance.Request{
		Manifest:          manifest,
		Fixtures:          []sdk.Result{result},
		Mode:              conformance.ModeFixture,
		PayloadSchemas:    schemas,
		CoreFacts:         coreFacts,
		ReservedFactKinds: reserved,
	})
	if !report.OK() {
		t.Fatalf("conformance.Run(ModeFixture) findings = %#v, want passed", report.Findings)
	}
	if !report.Summary.IdempotentReemissionChecked {
		t.Fatal("IdempotentReemissionChecked = false, want true")
	}

	observedAt := time.Date(2026, time.September, 1, 0, 0, 0, 0, time.UTC)
	claim := testClaim(t)
	for _, family := range manifest.Spec.EmittedFacts {
		invalidPayload, ok := fixturepack.InvalidPayload(family.PayloadSchemaRef)
		if !ok {
			t.Fatalf("pinned fixture pack ships no invalid payload for %q", family.PayloadSchemaRef)
		}
		invalidResult := sdk.Result{
			ProtocolVersion: sdk.ProtocolVersionV1Alpha1,
			State:           sdk.ResultComplete,
			Claim:           claim,
			Generation:      sdk.Generation{ID: claim.GenerationID, ObservedAt: observedAt},
			Facts: []sdk.Fact{{
				Kind:             family.Kind,
				SchemaVersion:    SchemaVersion,
				StableKey:        "vault:invalid:" + family.Kind,
				SourceConfidence: sdk.SourceConfidenceReported,
				ObservedAt:       observedAt,
				SourceRef: sdk.SourceRef{
					SourceSystem: SourceSystem,
					ScopeID:      claim.Scope.ID,
					GenerationID: claim.GenerationID,
					FactKey:      "vault:invalid:" + family.Kind,
					URI:          "https://vault.example.invalid#invalid",
					RecordID:     "invalid-" + family.Kind,
				},
				Payload: invalidPayload,
			}},
		}
		negReport := conformance.Run(conformance.Request{
			Manifest:          manifest,
			Fixtures:          []sdk.Result{invalidResult},
			Mode:              conformance.ModeFixture,
			PayloadSchemas:    schemas,
			CoreFacts:         coreFacts,
			ReservedFactKinds: reserved,
		})
		if negReport.OK() {
			t.Fatalf("invalid payload for %q: report OK = true, want failed closed", family.Kind)
		}
		if !hasConformanceFinding(negReport, conformance.FindingPayloadSchemaInvalid) {
			t.Fatalf("invalid payload for %q: findings = %#v, want payload_schema_invalid", family.Kind, negReport.Findings)
		}
	}
}
