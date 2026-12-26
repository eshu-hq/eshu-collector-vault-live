// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"strings"

	sdkredact "github.com/eshu-hq/eshu-sdk/collector/redact"
	sdkidentity "github.com/eshu-hq/eshu-sdk/factschema/identity"
)

// redactionMarkerPrefix is the keyed-HMAC marker prefix the in-tree redaction
// lane emits. Markers are opaque join keys and fingerprints, never raw values.
const redactionMarkerPrefix = sdkredact.Prefix

// redactionKey is deployment-scoped secret material used to produce HMAC
// redaction markers for Vault names and paths before fact emission. It is the
// command-local counterpart of runtime.Key: the material is resolved from the
// environment (never from the claim config), copied on construction, and never
// exposed, logged, or emitted.
type redactionKey = sdkredact.Key

// newRedactionKey constructs a redaction key from deployment-scoped secret
// material. Blank material is rejected because unkeyed markers are vulnerable
// to offline guessing for low-entropy values.
func newRedactionKey(material []byte) (redactionKey, error) {
	return sdkredact.NewKey(material)
}

// k8sJoinKey returns the unkeyed join key for one Kubernetes ServiceAccount
// selector (cluster, namespace, name). Unlike Vault value fingerprints it is
// deliberately not HMAC-keyed: it is the cross-lane IAM-Vault join anchor the
// in-tree lane emits as "sha256:" + StableID("SecretsIAMKubernetesFingerprint",
// {kind, parts}), and byte-equality here keeps that join intact.
func k8sJoinKey(clusterID, namespace, name string) string {
	return "sha256:" + sdkidentity.StableID("SecretsIAMKubernetesFingerprint", map[string]any{
		"kind": "service_account_join",
		"parts": []string{
			strings.TrimSpace(clusterID),
			strings.TrimSpace(namespace),
			strings.TrimSpace(name),
		},
	})
}
