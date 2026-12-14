// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"reflect"
	"strings"
	"testing"
)

func clusterTestEnv() func(string) string {
	return envFromMap(map[string]string{"VAULT_TOKEN_A": "tok", envRedactionKey: "k"})
}

func TestParseSettingsKubernetesClusterAndNamespaceOptions(t *testing.T) {
	t.Parallel()

	config := vaultTestConfig("VAULT_TOKEN_A")
	target := config["targets"].([]any)[0].(map[string]any)
	target["kubernetes_cluster_id"] = " cluster-prod "
	target["kubernetes_cluster_ids"] = map[string]any{"k8s-east/": " cluster-east ", "auth/k8s-west": "cluster-west"}
	target["discover_namespaces"] = true
	settings, err := ParseSettings(config, clusterTestEnv())
	if err != nil {
		t.Fatalf("ParseSettings() error = %v", err)
	}
	got := settings.Source.Targets[0]
	if got.KubernetesClusterID != "cluster-prod" || !got.DiscoverNamespaces {
		t.Fatalf("target = %+v", got)
	}
	want := map[string]string{"k8s-east": "cluster-east", "auth/k8s-west": "cluster-west"}
	if !reflect.DeepEqual(got.KubernetesClusterIDs, want) {
		t.Fatalf("KubernetesClusterIDs = %v, want %v", got.KubernetesClusterIDs, want)
	}
}

func TestParseSettingsRejectsBadClusterOptions(t *testing.T) {
	t.Parallel()

	for name, value := range map[string]map[string]any{
		"cluster id not string":   {"kubernetes_cluster_id": 7},
		"cluster map not object":  {"kubernetes_cluster_ids": "x"},
		"cluster map blank value": {"kubernetes_cluster_ids": map[string]any{"k8s/": " "}},
		"cluster map non-string":  {"kubernetes_cluster_ids": map[string]any{"k8s/": 3}},
		"cluster map blank mount": {"kubernetes_cluster_ids": map[string]any{"/": "c"}},
		"cluster map duplicate":   {"kubernetes_cluster_ids": map[string]any{"k8s/": "a", "k8s": "b"}},
		"discover not boolean":    {"discover_namespaces": "yes"},
	} {
		config := vaultTestConfig("VAULT_TOKEN_A")
		target := config["targets"].([]any)[0].(map[string]any)
		for key, v := range value {
			target[key] = v
		}
		_, err := ParseSettings(config, clusterTestEnv())
		if err == nil {
			t.Errorf("%s: ParseSettings() error = nil", name)
			continue
		}
		if strings.Contains(err.Error(), "cluster-") {
			t.Errorf("%s: error quotes a value: %v", name, err)
		}
	}
}

// TestKubernetesClusterIDResolution proves the per-mount override wins over
// the target default under equivalent mount spellings.
func TestKubernetesClusterIDResolution(t *testing.T) {
	t.Parallel()

	run := &collectRun{target: TargetConfig{
		KubernetesClusterID:  "default",
		KubernetesClusterIDs: map[string]string{"k8s-east": "east", "blank": " "},
	}}
	for mount, want := range map[string]string{"k8s-east/": "east", "/k8s-east": "east", "kubernetes/": "default", "blank/": "default"} {
		if got := run.kubernetesClusterID(mount); got != want {
			t.Errorf("kubernetesClusterID(%q) = %q, want %q", mount, got, want)
		}
	}
}
