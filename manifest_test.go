// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/eshu-hq/eshu-sdk/collector/conformance"
	factschemafixture "github.com/eshu-hq/eshu-sdk/factschema/fixturepack"

	"github.com/eshu-hq/eshu-collector-vault-live/document"
	"github.com/eshu-hq/eshu-collector-vault-live/runtime"
)

var digestPattern = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

// TestDigestPatternRejectsMalformedImageRefs pins both sides of digestPattern:
// valid lowercase 64-hex digests match while uppercase, short, long, or
// tag-only references fail.
func TestDigestPatternRejectsMalformedImageRefs(t *testing.T) {
	t.Parallel()

	const repo = "ghcr.io/eshu-hq/eshu-collector-vault-live"
	valid := repo + "@sha256:" + strings.Repeat("a1", 32)
	if !digestPattern.MatchString(valid) {
		t.Fatalf("digestPattern rejected valid lowercase ref %q", valid)
	}
	for name, bad := range map[string]string{
		"uppercase hex": repo + "@sha256:" + strings.Repeat("A1", 32),
		"63 hex chars":  repo + "@sha256:" + strings.Repeat("a", 63),
		"65 hex chars":  repo + "@sha256:" + strings.Repeat("a", 65),
		"tag only":      repo + ":v0.3.1",
		"non-hex char":  repo + "@sha256:" + strings.Repeat("g", 64),
	} {
		if digestPattern.MatchString(bad) {
			t.Errorf("%s: digestPattern accepted malformed ref %q", name, bad)
		}
	}
}

const reducerConsumerPhase = "secrets_iam_trust_chain"

// manifestVersion is the component version release tags follow:
// release.yml only publishes v<manifestVersion> (or a v<manifestVersion>-*
// prerelease such as a QA pre-release). Bump this test with manifest.yaml.
const manifestVersion = ComponentVersion

func loadManifest(t testing.TB) conformance.Manifest {
	t.Helper()
	raw, err := os.ReadFile("manifest.yaml")
	if err != nil {
		t.Fatalf("os.ReadFile(manifest.yaml) error = %v", err)
	}
	var manifest conformance.Manifest
	if err := yaml.Unmarshal(raw, &manifest); err != nil {
		t.Fatalf("yaml.Unmarshal(manifest.yaml) error = %v", err)
	}
	// The conformance Manifest type drops unknown fields; fail closed when
	// the checked-in manifest drifts from the decoded shape.
	if !manifestMatchesRaw(t, raw, manifest) {
		t.Fatal("manifest.yaml does not round-trip through the conformance shape")
	}
	return manifest
}

func manifestMatchesRaw(t testing.TB, raw []byte, manifest conformance.Manifest) bool {
	t.Helper()
	var decoded map[string]any
	if err := yaml.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("yaml.Unmarshal(manifest.yaml) error = %v", err)
	}
	spec, ok := decoded["spec"].(map[string]any)
	if !ok {
		return false
	}
	declared, ok := spec["emittedFacts"].([]any)
	if !ok {
		return false
	}
	return len(declared) == len(manifest.Spec.EmittedFacts)
}

// TestManifestReleaseProvenance proves releases are reproducible and the
// component manifest is valid: every artifact is digest-pinned, the manifest
// carries the supported core range and wire protocol, every emitted fact
// family is versioned with declared confidence, and the reducer consumer
// contract names the core phase that materializes these facts.
func TestManifestReleaseProvenance(t *testing.T) {
	t.Parallel()

	manifest := loadManifest(t)
	if strings.TrimSpace(manifest.APIVersion) == "" || strings.TrimSpace(manifest.Kind) == "" {
		t.Fatal("manifest missing apiVersion/kind")
	}
	if manifest.Metadata.ID != "dev.eshu.collector.vault-live" {
		t.Fatalf("manifest id = %q", manifest.Metadata.ID)
	}
	if manifest.Metadata.Version != manifestVersion {
		t.Fatalf("manifest version = %q, want %q", manifest.Metadata.Version, manifestVersion)
	}
	if len(manifest.Spec.Artifacts) == 0 {
		t.Fatal("manifest declares no artifacts")
	}
	for _, artifact := range manifest.Spec.Artifacts {
		if !digestPattern.MatchString(artifact.Image) {
			t.Fatalf("artifact image %q is not digest-pinned with @sha256:[0-9a-f]{64}", artifact.Image)
		}
		if strings.HasSuffix(artifact.Image, "@sha256:"+strings.Repeat("0", 64)) {
			t.Fatalf("artifact image %q still carries the all-zero placeholder digest", artifact.Image)
		}
	}
	if len(manifest.Spec.EmittedFacts) == 0 {
		t.Fatal("manifest declares no emitted facts")
	}
	for _, family := range manifest.Spec.EmittedFacts {
		if strings.TrimSpace(family.Kind) == "" {
			t.Fatal("emitted fact kind empty")
		}
		if len(family.SchemaVersions) == 0 {
			t.Fatalf("fact kind %q has no schema versions", family.Kind)
		}
		if len(family.SourceConfidence) == 0 {
			t.Fatalf("fact kind %q has no source confidence", family.Kind)
		}
	}
	if got := manifest.Spec.ConsumerContracts.Reducer.Phases; !reflect.DeepEqual(got, []string{reducerConsumerPhase}) {
		t.Fatalf("consumerContracts.reducer.phases = %v, want [%s]", got, reducerConsumerPhase)
	}
	if strings.TrimSpace(manifest.Spec.Telemetry.MetricsPrefix) == "" {
		t.Fatal("manifest missing telemetry metrics prefix")
	}
}

// TestManifestDeclaresTheNineVaultKinds keeps the manifest, the document
// vocabulary, and the published payload schemas in step: every kind is
// declared once at schema 1.0.0 with reported confidence and a
// payloadSchemaRef that resolves in the pinned fixture pack.
func TestManifestDeclaresTheNineVaultKinds(t *testing.T) {
	t.Parallel()

	manifest := loadManifest(t)
	want := document.FactKinds
	var got []string
	for _, family := range manifest.Spec.EmittedFacts {
		got = append(got, family.Kind)
		if strings.Join(family.SchemaVersions, ",") != document.VaultLiveSchemaVersionV1 ||
			strings.Join(family.SourceConfidence, ",") != "reported" {
			t.Errorf("%s: schemaVersions=%v sourceConfidence=%v", family.Kind, family.SchemaVersions, family.SourceConfidence)
		}
		if family.PayloadSchemaRef != family.Kind {
			t.Errorf("%s: payloadSchemaRef = %q, want the kind", family.Kind, family.PayloadSchemaRef)
		}
		if _, ok := factschemafixture.SchemaFor(family.PayloadSchemaRef); !ok {
			t.Errorf("%s: pinned fixture pack has no schema %q", family.Kind, family.PayloadSchemaRef)
		}
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("manifest kinds %v, want %v", got, want)
	}
	if len(manifest.Spec.CollectorKinds) != 1 || manifest.Spec.CollectorKinds[0] != runtime.CollectorKind {
		t.Fatalf("collectorKinds = %v, want [%s]", manifest.Spec.CollectorKinds, runtime.CollectorKind)
	}
}

// TestManifestDeclaresExactlyOneCollectorKind pins the host contract: a
// satellite worker admits exactly one collector kind and fails closed
// otherwise. The surviving kind is runtime.CollectorKind (vault_live), the
// activation scope kind. The vault.* document fact kinds stay emittedFacts
// under that scope: fact vocabulary is not scheduling identity.
func TestManifestDeclaresExactlyOneCollectorKind(t *testing.T) {
	t.Parallel()

	manifest := loadManifest(t)
	if len(manifest.Spec.CollectorKinds) != 1 {
		t.Fatalf("collectorKinds = %v, want exactly one kind (host admits one per satellite)", manifest.Spec.CollectorKinds)
	}
	if manifest.Spec.CollectorKinds[0] != runtime.CollectorKind {
		t.Fatalf("collectorKinds = %v, want [%q] (the activation scope kind)", manifest.Spec.CollectorKinds, runtime.CollectorKind)
	}
}

// TestEmbeddedManifestMatchesFile proves the binary ships the checked-in
// manifest: seed writes ManifestYAML, so a drift between the embed and the
// file would seed stale activation metadata.
func TestEmbeddedManifestMatchesFile(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("manifest.yaml")
	if err != nil {
		t.Fatalf("os.ReadFile(manifest.yaml) error = %v", err)
	}
	if string(ManifestYAML) != string(raw) {
		t.Fatal("embedded manifest differs from manifest.yaml")
	}
}
