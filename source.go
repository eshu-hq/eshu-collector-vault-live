// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
	"github.com/eshu-hq/eshu-sdk/runtimecontract/telemetrycontract/thirdparty"

	"github.com/eshu-hq/eshu-collector-vault-live/document"
)

// Collector is the validated standalone collection source: configured Vault
// targets and the client factory. The SDK handler drives it once per claim.
type Collector struct {
	collectorInstanceID string
	targets             map[string]TargetConfig
	key                 redactionKey
	newClient           func(TargetConfig) (Client, error)
}

// NewCollector validates config and builds a standalone collection source.
func NewCollector(config SourceConfig) (*Collector, error) {
	collectorID := strings.TrimSpace(config.CollectorInstanceID)
	if collectorID == "" {
		return nil, fmt.Errorf("vault live collector instance id is required")
	}
	if config.Key.IsZero() {
		return nil, fmt.Errorf("vault live collector redaction key is required")
	}
	if len(config.Targets) == 0 {
		return nil, fmt.Errorf("vault live collector requires at least one target")
	}
	newClient := config.NewClient
	if newClient == nil {
		newClient = defaultVaultClient
	}
	targets := make(map[string]TargetConfig, len(config.Targets))
	for i, target := range config.Targets {
		if strings.TrimSpace(target.VaultClusterID) == "" {
			return nil, fmt.Errorf("target %d: vault_cluster_id must not be blank", i)
		}
		if strings.TrimSpace(target.ScopeID) == "" {
			return nil, fmt.Errorf("target %d: scope_id must not be blank", i)
		}
		if _, dup := targets[target.ScopeID]; dup {
			return nil, fmt.Errorf("target %d: duplicate vault target scope_id %q", i, target.ScopeID)
		}
		targets[target.ScopeID] = target
	}
	return &Collector{
		collectorInstanceID: collectorID,
		targets:             targets,
		key:                 config.Key,
		newClient:           newClient,
	}, nil
}

func defaultVaultClient(target TargetConfig) (Client, error) {
	return newHTTPAdapter(target.Address, target.Token, target.Namespace, nil)
}

// ResolveTarget returns the configured target for scopeID.
func (c *Collector) ResolveTarget(scopeID string) (TargetConfig, error) {
	if target, ok := c.targets[strings.TrimSpace(scopeID)]; ok {
		return target, nil
	}
	return TargetConfig{}, fmt.Errorf(
		"vault live target scope_id %q is not configured for collector instance %q",
		strings.TrimSpace(scopeID),
		c.collectorInstanceID,
	)
}

// vaultMappingError marks a malformed-observation failure as terminal: the
// same input cannot succeed on retry.
type vaultMappingError struct {
	err error
}

// Error returns the underlying fact-mapping error text.
func (e vaultMappingError) Error() string { return e.err.Error() }

// Unwrap returns the wrapped fact-mapping error.
func (e vaultMappingError) Unwrap() error { return e.err }

// collectInto builds one fact per item via build and appends it to dst,
// wrapping a build error with the fact-family label so a malformed
// observation is diagnosable.
func collectInto[T any](
	dst []sdk.Fact,
	family string,
	items []T,
	build func(T) (sdk.Fact, error),
) ([]sdk.Fact, error) {
	dst = slices.Grow(dst, len(items))
	for _, item := range items {
		fact, err := build(item)
		if err != nil {
			return nil, vaultMappingError{err: fmt.Errorf("build %s fact: %w", family, err)}
		}
		dst = append(dst, fact)
	}
	return dst, nil
}

// hasCoverageWarning reports whether the collected facts include a
// secrets/IAM coverage-warning fact, which marks the generation as covering
// only part of the cluster.
func hasCoverageWarning(facts []sdk.Fact) bool {
	for _, fact := range facts {
		if fact.Kind == document.KindCoverageWarning {
			return true
		}
	}
	return false
}

// sanitizeVaultSourceURI returns a provenance-safe form of a Vault endpoint
// URL with any userinfo, query, and fragment removed, so a credential-bearing
// Vault address (basic-auth userinfo or token query parameters) can never be
// persisted in a fact's SourceRef. It returns "" when the value is not a
// parseable absolute URL, so an unexpected shape is omitted rather than
// leaked.
func sanitizeVaultSourceURI(raw string) string {
	safe, _ := sanitizeVaultSourceURIWithClasses(raw)
	return safe
}

// sanitizeVaultSourceURIWithClasses strips userinfo, query, and fragment from
// a Vault endpoint URL and reports the closed thirdparty.FieldClass* values
// for each stripped component so redaction counters stay accurate without
// ever recording raw URI material.
func sanitizeVaultSourceURIWithClasses(raw string) (string, []string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return "", nil
	}
	var classes []string
	if parsed.User != nil {
		classes = append(classes, thirdparty.FieldClassURIUserinfo)
	}
	if parsed.RawQuery != "" || parsed.ForceQuery {
		classes = append(classes, thirdparty.FieldClassURIQuery)
	}
	if parsed.Fragment != "" {
		classes = append(classes, thirdparty.FieldClassURIFragment)
	}
	safe := url.URL{Scheme: parsed.Scheme, Host: parsed.Host, Path: parsed.Path}
	return safe.String(), classes
}
