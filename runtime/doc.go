// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Package runtime owns the vault-live collector's runtime boundary: the scope
// identity, the cross-boundary target and config types, and the
// deployment-scoped redaction-key handle.
//
// The boundary contract is that no secret material crosses from the command
// into this package except the single documented exception,
// Config.RedactionKey. Connection details and the read-only Vault token stay
// in the command-local client factory, keyed by authKey(cluster, namespace).
package runtime
