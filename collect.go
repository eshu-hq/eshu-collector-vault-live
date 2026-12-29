// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	sdk "github.com/eshu-hq/eshu-sdk/collector"
)

const (
	// namespaceMaxDepth bounds child-namespace recursion below the target.
	namespaceMaxDepth = 8
	// namespaceMaxCount bounds the child namespaces collected in one claim.
	namespaceMaxCount = 256
	// engineMaxConfiguredRoles bounds configured role/key names per engine.
	engineMaxConfiguredRoles = 1024
)

// Collect reads metadata from the Vault Client for one target and returns
// redacted reported-confidence SDK facts covering every Vault metadata fact
// family. It performs no graph writes and never reads a secret value.
//
// sys/auth and sys/mounts are read once per namespace; the auth-role, engine
// role-name, and KV walks reuse those lists. The target namespace's sys/auth
// read is the root probe: a 401 or 403 there fails the claim terminally.
// Throttling, server errors, and transport failures fail the claim as
// retryable. Everything else that leaves a family incomplete (a per-path 403,
// a refused path, an oversized body, a recursion or count cap, a policy the
// parser rejects) emits a redacted secrets_iam_coverage_warning with a
// bounded error_class, so a partial generation is never reported complete.
func (c *Collector) Collect(
	ctx context.Context,
	target TargetConfig,
	boundary Boundary,
) ([]sdk.Fact, time.Time, error) {
	client, err := c.newClient(target)
	if err != nil {
		return nil, time.Time{}, err
	}
	if client == nil {
		return nil, time.Time{}, fmt.Errorf("vault client is required")
	}
	// Sanitize the Vault endpoint URL once: a credential-bearing address
	// (basic-auth userinfo or a token query param) must never reach a fact's
	// SourceRef. The target address backs the source URI when no explicit
	// source_uri is configured so the host-required SourceRef URI is never
	// blank.
	tel := telemetryFromContext(ctx)
	uri, redactedClasses := sanitizeVaultSourceURIWithClasses(firstNonBlank(target.SourceURI, target.Address))
	for _, fieldClass := range redactedClasses {
		tel.RecordSourceRedaction(ctx, fieldClass)
	}
	run := &collectRun{target: target, gapSeen: map[string]struct{}{}}
	// Facts and join keys use the canonical namespace so a "root" target
	// emits root semantics; the scope id keeps the configured spelling.
	rootCtx := EnvelopeContext{
		VaultClusterID:      target.VaultClusterID,
		Namespace:           canonicalNamespace(target.Namespace),
		ScopeID:             boundary.ScopeID,
		GenerationID:        boundary.GenerationID,
		CollectorInstanceID: c.collectorInstanceID,
		FencingToken:        boundary.FencingToken,
		ObservedAt:          boundary.ObservedAt,
		SourceURI:           uri,
		SourceSystem:        boundary.SourceSystem,
		Key:                 c.key,
	}
	if err := run.collectNamespace(ctx, client, rootCtx, true); err != nil {
		return nil, time.Time{}, err
	}
	if target.DiscoverNamespaces {
		if err := run.discoverNamespaces(ctx, client, rootCtx, 0); err != nil {
			return nil, time.Time{}, err
		}
	}
	for _, gap := range run.gaps {
		warning, werr := NewCoverageGapFact(gap.vaultCtx, gap.family, gap.class, "")
		if werr != nil {
			return nil, time.Time{}, vaultMappingError{err: fmt.Errorf("build vault %s coverage warning: %w", gap.family, werr)}
		}
		tel.RecordCoverageWarning(ctx, gap.family, gap.class)
		run.facts = append(run.facts, warning)
	}
	return run.facts, boundary.ObservedAt, nil
}

// coverageGap is one deduplicated (namespace, family, class) gap.
type coverageGap struct {
	vaultCtx EnvelopeContext
	family   string
	class    string
}

// collectRun accumulates one claim's facts and coverage gaps.
type collectRun struct {
	target         TargetConfig
	facts          []sdk.Fact
	gaps           []coverageGap
	gapSeen        map[string]struct{}
	namespaceCount int
}

func (r *collectRun) addGap(vaultCtx EnvelopeContext, family, class string) {
	key := vaultCtx.Namespace + "\x00" + family + "\x00" + class
	if _, seen := r.gapSeen[key]; seen {
		return
	}
	r.gapSeen[key] = struct{}{}
	r.gaps = append(r.gaps, coverageGap{vaultCtx: vaultCtx, family: family, class: class})
}

// absorb turns a family list error into a coverage gap, or returns it when
// it must fail the claim (context cancellation, or a fatal class).
func (r *collectRun) absorb(ctx context.Context, vaultCtx EnvelopeContext, family string, err error) error {
	if ctx.Err() != nil {
		return fmt.Errorf("list vault %s: %w", family, ctx.Err())
	}
	class, fatal := familyErrorClass(err)
	if fatal {
		return fmt.Errorf("list vault %s: %w", family, err)
	}
	r.addGap(vaultCtx, family, class)
	return nil
}

// emit builds one fact per item and appends it; a build error is terminal.
func emit[T any](r *collectRun, family string, items []T, build func(T) (sdk.Fact, error)) error {
	var err error
	r.facts, err = collectInto(r.facts, family, items, build)
	return err
}

// collectNamespace collects every family inside one namespace. root marks the
// target namespace, whose sys/auth read is the root auth probe.
func (r *collectRun) collectNamespace(ctx context.Context, client Client, vaultCtx EnvelopeContext, root bool) error {
	if err := r.collectAuth(ctx, client, vaultCtx, root); err != nil {
		return err
	}
	if err := r.collectPolicies(ctx, client, vaultCtx); err != nil {
		return err
	}
	if err := r.collectIdentity(ctx, client, vaultCtx); err != nil {
		return err
	}
	return r.collectEngines(ctx, client, vaultCtx)
}

func (r *collectRun) collectAuth(ctx context.Context, client Client, vaultCtx EnvelopeContext, root bool) error {
	mounts, err := client.ListAuthMounts(ctx)
	if err != nil {
		if root && ctx.Err() == nil && isRootAuthDenied(err) {
			return fmt.Errorf("vault root probe sys/auth: %w", err)
		}
		if root && ctx.Err() == nil && errors.Is(err, errNamespaceNotFound) {
			// The configured target namespace does not exist: retrying the
			// same config cannot succeed, and an empty generation would hide it.
			return configValidationError{err: fmt.Errorf("vault root probe sys/auth: target %w", err)}
		}
		if aerr := r.absorb(ctx, vaultCtx, vaultFamilyAuthMounts, err); aerr != nil {
			return aerr
		}
		// Roles hang off the mount list, so they are missing for the same
		// reason.
		class, _ := familyErrorClass(err)
		r.addGap(vaultCtx, vaultFamilyAuthRoles, class)
		return nil
	}
	if err := emit(r, vaultFamilyAuthMounts, mounts, func(m AuthMount) (sdk.Fact, error) {
		return NewAuthMountFact(vaultCtx, m, "")
	}); err != nil {
		return err
	}
	for _, mount := range mounts {
		roles, err := client.ListAuthRoles(ctx, mount)
		if err != nil {
			if aerr := r.absorb(ctx, vaultCtx, vaultFamilyAuthRoles, err); aerr != nil {
				return aerr
			}
			continue
		}
		clusterID := r.kubernetesClusterID(mount.Path)
		for i := range roles {
			if strings.EqualFold(roles[i].Method, "kubernetes") && roles[i].KubernetesClusterID == "" {
				roles[i].KubernetesClusterID = clusterID
			}
		}
		if err := emit(r, vaultFamilyAuthRoles, roles, func(role AuthRole) (sdk.Fact, error) {
			return NewAuthRoleFact(vaultCtx, role, "")
		}); err != nil {
			return err
		}
	}
	return nil
}

// kubernetesClusterID resolves the Kubernetes cluster a Kubernetes auth mount
// verifies against: the per-mount override, else the target default.
func (r *collectRun) kubernetesClusterID(mountPath string) string {
	canonical := canonicalVaultPath(mountPath)
	for key, clusterID := range r.target.KubernetesClusterIDs {
		if canonicalVaultPath(key) == canonical && strings.TrimSpace(clusterID) != "" {
			return strings.TrimSpace(clusterID)
		}
	}
	return strings.TrimSpace(r.target.KubernetesClusterID)
}

func (r *collectRun) collectPolicies(ctx context.Context, client Client, vaultCtx EnvelopeContext) error {
	policies, err := client.ListACLPolicies(ctx)
	if err != nil {
		return r.absorb(ctx, vaultCtx, vaultFamilyACLPolicies, err)
	}
	for _, policy := range policies {
		if policy.ParseFailed {
			r.addGap(vaultCtx, vaultFamilyACLPolicies, gapPolicyParseFailed)
		}
	}
	return emit(r, vaultFamilyACLPolicies, policies, func(p ACLPolicy) (sdk.Fact, error) {
		return NewACLPolicyFact(vaultCtx, p, "")
	})
}

func (r *collectRun) collectIdentity(ctx context.Context, client Client, vaultCtx EnvelopeContext) error {
	if entities, err := client.ListIdentityEntities(ctx); err != nil {
		if aerr := r.absorb(ctx, vaultCtx, vaultFamilyIdentityEntities, err); aerr != nil {
			return aerr
		}
	} else if err := emit(r, vaultFamilyIdentityEntities, entities, func(e IdentityEntity) (sdk.Fact, error) {
		return NewIdentityEntityFact(vaultCtx, e, "")
	}); err != nil {
		return err
	}
	if aliases, err := client.ListIdentityAliases(ctx); err != nil {
		if aerr := r.absorb(ctx, vaultCtx, vaultFamilyIdentityAliases, err); aerr != nil {
			return aerr
		}
	} else if err := emit(r, vaultFamilyIdentityAliases, aliases, func(a IdentityAlias) (sdk.Fact, error) {
		return NewIdentityAliasFact(vaultCtx, a, "")
	}); err != nil {
		return err
	}
	groups, err := client.ListIdentityGroups(ctx)
	if err != nil {
		return r.absorb(ctx, vaultCtx, vaultFamilyIdentityGroups, err)
	}
	return emit(r, vaultFamilyIdentityGroups, groups, func(g IdentityGroup) (sdk.Fact, error) {
		return NewIdentityGroupFact(vaultCtx, g, "")
	})
}

func (r *collectRun) collectEngines(ctx context.Context, client Client, vaultCtx EnvelopeContext) error {
	engines, err := client.ListSecretEngineMounts(ctx)
	if err != nil {
		if aerr := r.absorb(ctx, vaultCtx, vaultFamilySecretEngineMounts, err); aerr != nil {
			return aerr
		}
		// KV walks hang off the mount list, so they are missing for the same
		// reason.
		class, _ := familyErrorClass(err)
		r.addGap(vaultCtx, vaultFamilyKVMetadata, class)
		return nil
	}
	for i := range engines {
		names, err := client.ListEngineRoleNames(ctx, engines[i])
		if err != nil {
			if aerr := r.absorb(ctx, vaultCtx, vaultFamilySecretEngineMounts, err); aerr != nil {
				return aerr
			}
			continue
		}
		names = normalizeKeyList(names)
		if len(names) > engineMaxConfiguredRoles {
			names = names[:engineMaxConfiguredRoles]
			r.addGap(vaultCtx, vaultFamilySecretEngineMounts, gapTruncatedRoleLimit)
		}
		engines[i].ConfiguredRoles = names
	}
	if err := emit(r, vaultFamilySecretEngineMounts, engines, func(m SecretEngineMount) (sdk.Fact, error) {
		return NewSecretEngineMountFact(vaultCtx, m, "")
	}); err != nil {
		return err
	}
	// The client decides which mounts are KV v2 (others return an empty
	// listing without a request).
	for _, engine := range engines {
		listing, err := client.ListKVMetadata(ctx, engine)
		if err != nil {
			if aerr := r.absorb(ctx, vaultCtx, vaultFamilyKVMetadata, err); aerr != nil {
				return aerr
			}
			continue
		}
		for _, gap := range listing.Gaps {
			r.addGap(vaultCtx, vaultFamilyKVMetadata, gap)
		}
		if err := emit(r, vaultFamilyKVMetadata, listing.Items, func(m KVMetadata) (sdk.Fact, error) {
			return NewKVMetadataFact(vaultCtx, m, "")
		}); err != nil {
			return err
		}
	}
	return nil
}

// discoverNamespaces enumerates child namespaces below vaultCtx.Namespace,
// depth-first and sorted, collecting every family inside each one. Depth and
// total count are bounded; reaching either bound records an explicit
// truncation gap. A server without namespace support, or a token that may not
// list them, degrades to a namespaces coverage gap.
func (r *collectRun) discoverNamespaces(ctx context.Context, client Client, vaultCtx EnvelopeContext, depth int) error {
	keys, err := client.ListNamespaces(ctx)
	if err != nil {
		return r.absorb(ctx, vaultCtx, vaultFamilyNamespaces, err)
	}
	if len(keys) > 0 && depth >= namespaceMaxDepth {
		r.addGap(vaultCtx, vaultFamilyNamespaces, gapTruncatedRecursionDepth)
		return nil
	}
	sort.Strings(keys)
	for _, key := range keys {
		name := strings.Trim(strings.TrimSpace(key), "/")
		if name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
			r.addGap(vaultCtx, vaultFamilyNamespaces, gapRefusedPath)
			continue
		}
		if r.namespaceCount >= namespaceMaxCount {
			r.addGap(vaultCtx, vaultFamilyNamespaces, gapTruncatedNamespaceLimit)
			return nil
		}
		r.namespaceCount++
		childCtx := vaultCtx
		childCtx.Namespace = joinNamespace(vaultCtx.Namespace, name)
		childClient := client.WithNamespace(childCtx.Namespace)
		if err := r.collectNamespace(ctx, childClient, childCtx, false); err != nil {
			return err
		}
		if err := r.discoverNamespaces(ctx, childClient, childCtx, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// joinNamespace appends a child namespace name to a parent namespace path.
// The parent is canonicalized first, so a "root" parent yields the bare child
// ("team-a", never "root/team-a", which Vault and OpenBao answer with 404).
func joinNamespace(parent, child string) string {
	parent = canonicalNamespace(parent)
	if parent == "" {
		return child
	}
	return parent + "/" + child
}
