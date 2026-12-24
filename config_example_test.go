// SPDX-License-Identifier: MIT
// Copyright (c) 2026 eshu-hq

package collector

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestConfigExampleParsesAndValidates proves config.example.yaml stays aligned
// with ParseSettings and NewCollector, carries no inline secret keys, and
// requires environment-backed credentials at claim time.
func TestConfigExampleParsesAndValidates(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("config.example.yaml")
	if err != nil {
		t.Fatalf("os.ReadFile(config.example.yaml) error = %v", err)
	}

	var decoded map[string]any
	if err := yaml.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("yaml.Unmarshal(config.example.yaml) error = %v", err)
	}

	rawTargets, ok := decoded["targets"].([]any)
	if !ok || len(rawTargets) == 0 {
		t.Fatalf("config.example.yaml must define at least one target")
	}

	env := map[string]string{
		envRedactionKey: "example-test-redaction-key",
	}
	for i, item := range rawTargets {
		target, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("targets[%d] must be a YAML mapping", i)
		}
		tokenEnv, _ := target["token_env"].(string)
		tokenEnv = strings.TrimSpace(tokenEnv)
		if tokenEnv == "" {
			t.Fatalf("targets[%d] must declare a non-empty token_env", i)
		}
		env[tokenEnv] = "example-test-readonly-token"
	}

	settings, err := ParseSettings(decoded, envFromMap(env))
	if err != nil {
		t.Fatalf("ParseSettings(config.example.yaml) error = %v", err)
	}
	if settings.Source.CollectorInstanceID == "" {
		t.Fatal("ParseSettings() returned blank collector_instance_id")
	}
	if len(settings.Source.Targets) != len(rawTargets) {
		t.Fatalf("parsed %d targets, want %d", len(settings.Source.Targets), len(rawTargets))
	}

	col, err := NewCollector(settings.Source)
	if err != nil {
		t.Fatalf("NewCollector(config.example.yaml) error = %v", err)
	}
	for i, target := range settings.Source.Targets {
		if _, err := col.ResolveTarget(target.ScopeID); err != nil {
			t.Fatalf("ResolveTarget(targets[%d]) error = %v", i, err)
		}
		if target.Address == "" || target.VaultClusterID == "" {
			t.Fatalf("targets[%d] missing required address or vault_cluster_id", i)
		}
		if target.KubernetesClusterID == "" || len(target.KubernetesClusterIDs) == 0 {
			t.Fatalf("targets[%d] should exercise kubernetes_cluster_id and kubernetes_cluster_ids", i)
		}
	}

	// Prove credentials are not embedded in the example file: an empty
	// environment must fail closed.
	if _, err := ParseSettings(decoded, envFromMap(nil)); err == nil {
		t.Fatal("ParseSettings(config.example.yaml) with empty env succeeded, want error")
	}
}
