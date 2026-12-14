// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"time"
)

// Vault metadata views. Every struct carries metadata only: no secret value,
// token, or credential material. The Client surface is metadata-only by
// construction: there is deliberately no method that reads a KV /data/ value,
// a token, or any other secret material. New methods added here must preserve
// that invariant — list and describe metadata only, never read values. The
// source test TestClientSurfaceIsMetadataOnly guards it structurally.
type (
	// AuthMount is the metadata-only view of one Vault auth method mount.
	AuthMount struct {
		Path                   string
		Accessor               string
		Method                 string
		Description            string
		Local                  bool
		DefaultLeaseTTLSeconds int
		MaxLeaseTTLSeconds     int
	}

	// AuthRole is the metadata-only view of one Vault auth role across the
	// kubernetes, aws, gcp, approle, jwt, and oidc methods. It carries
	// binding selectors and policy names only: never a token, JWT, AppRole
	// role ID or secret ID, or bound-claim value.
	AuthRole struct {
		MountPath                     string
		RoleName                      string
		Method                        string
		KubernetesClusterID           string
		BoundServiceAccountNames      []string
		BoundServiceAccountNamespaces []string
		BoundAudiences                []string
		BoundClaimsKeys               []string
		BoundAWSARNs                  []string
		BoundGCPServiceAccounts       []string
		AliasNameSource               string
		TokenPolicyNames              []string
		TokenTTLSeconds               int
	}

	// ACLRule is one metadata-only Vault ACL rule: a path pattern, its
	// capabilities, whether denied_parameters is set, and the
	// allowed_parameters key NAMES. Parameter values are never carried.
	ACLRule struct {
		Path                    string
		Capabilities            []string
		DeniedParametersPresent bool
		AllowedParameterKeys    []string
	}

	// ACLPolicy is the metadata-only view of one Vault ACL policy. It carries
	// a policy name, a content hash, and the parsed rule summaries, never the
	// raw policy body. ParseFailed marks a body the parser rejected; its
	// Rules are then empty and the collection reports a coverage warning.
	ACLPolicy struct {
		PolicyName  string
		PolicyHash  string
		Rules       []ACLRule
		ParseFailed bool
	}

	// IdentityEntity is the metadata-only view of one Vault identity entity.
	IdentityEntity struct {
		EntityID    string
		EntityName  string
		AliasCount  int
		GroupCount  int
		Disabled    bool
		PolicyNames []string
		GroupIDs    []string
	}

	// IdentityGroup is the metadata-only view of one Vault identity group:
	// its policies, direct members, and (for an external group) its alias.
	// Group metadata values are never read.
	IdentityGroup struct {
		GroupID            string
		GroupName          string
		GroupType          string
		PolicyNames        []string
		MemberEntityIDs    []string
		MemberGroupIDs     []string
		AliasName          string
		AliasMountAccessor string
	}

	// IdentityAlias is the metadata-only view of one Vault identity alias and
	// its mount/entity join anchors.
	IdentityAlias struct {
		AliasID       string
		EntityID      string
		MountPath     string
		MountAccessor string
		AliasName     string
	}

	// KVMetadata is the metadata-only view of one Vault KV v2 metadata path.
	// It is sourced from the KV v2 metadata endpoint only — never /data/ —
	// and carries version counters and custom-metadata key names, never
	// values or secret data.
	KVMetadata struct {
		MountPath              string
		Path                   string
		CurrentVersion         int
		OldestVersion          int
		MaxVersions            int
		CASRequired            bool
		DeleteVersionAfterSecs int
		CustomMetadataKeys     []string
	}

	// SecretEngineMount is the metadata-only view of one Vault secret-engine
	// mount.
	SecretEngineMount struct {
		MountPath              string
		MountAccessor          string
		MountType              string
		KVVersion              string
		EngineVersion          string
		Description            string
		Local                  bool
		DefaultLeaseTTLSeconds int
		MaxLeaseTTLSeconds     int
		// ConfiguredRoles are PKI role, Transit key, or database role NAMES
		// from the engine's LIST endpoint. Names only: never keys,
		// certificates, or passwords.
		ConfiguredRoles []string
	}

	// KVListing is the result of walking one KV v2 mount's metadata tree:
	// the metadata entries plus the bounded coverage-gap classes the walk
	// hit (a recursion or path cap, a denied subtree, a truncated body).
	KVListing struct {
		Items []KVMetadata
		Gaps  []string
	}
)

// Client is the narrow, read-only Vault metadata surface the source lane
// needs. The HTTP adapter implements it with the per-target token resolved
// from the environment; tests stub it.
//
// The mount lists are read once per namespace and passed back in: the
// per-mount methods (auth roles, engine role names, KV metadata) never
// re-read sys/auth or sys/mounts.
type Client interface {
	ListAuthMounts(ctx context.Context) ([]AuthMount, error)
	ListAuthRoles(ctx context.Context, mount AuthMount) ([]AuthRole, error)
	ListACLPolicies(ctx context.Context) ([]ACLPolicy, error)
	ListIdentityEntities(ctx context.Context) ([]IdentityEntity, error)
	ListIdentityAliases(ctx context.Context) ([]IdentityAlias, error)
	ListIdentityGroups(ctx context.Context) ([]IdentityGroup, error)
	ListSecretEngineMounts(ctx context.Context) ([]SecretEngineMount, error)
	ListEngineRoleNames(ctx context.Context, mount SecretEngineMount) ([]string, error)
	ListKVMetadata(ctx context.Context, mount SecretEngineMount) (KVListing, error)
	// ListNamespaces lists the direct child namespaces of the client's
	// namespace (sys/namespaces LIST), as relative names.
	ListNamespaces(ctx context.Context) ([]string, error)
	// WithNamespace returns a client scoped to the absolute namespace path.
	WithNamespace(namespace string) Client
}

// TargetConfig describes one bounded Vault collection target: a single Vault
// cluster and namespace under a coordinator-assigned claim scope. It carries
// durable, non-secret identity plus the command-local connection settings
// (resolved from the environment, never from the claim).
type TargetConfig struct {
	VaultClusterID string
	Namespace      string
	DisplayName    string
	Environment    string
	SourceURI      string
	ScopeID        string
	Address        string
	Token          string
	// KubernetesClusterID is the Eshu Kubernetes cluster id the target's
	// Kubernetes auth mounts verify ServiceAccount tokens against. It anchors
	// bound_service_account_join_keys; blank emits no join keys.
	KubernetesClusterID string
	// KubernetesClusterIDs overrides KubernetesClusterID per Kubernetes auth
	// mount, keyed by canonical mount path (for example "kubernetes-east").
	KubernetesClusterIDs map[string]string
	// DiscoverNamespaces enables bounded child-namespace enumeration
	// (sys/namespaces) and collection inside each discovered namespace.
	DiscoverNamespaces bool
}

// SourceConfig configures the standalone collection source.
type SourceConfig struct {
	CollectorInstanceID string
	Targets             []TargetConfig
	// Key is the deployment-scoped HMAC redaction key. It is resolved from
	// the environment by ParseSettings, never from the claim config.
	Key redactionKey
	// NewClient builds the Vault client for one target. Nil selects the
	// HTTP adapter. Tests stub it to inject a fake without HTTP.
	NewClient func(TargetConfig) (Client, error)
	// Now supplies the clock; nil selects time.Now.
	Now func() time.Time
}

// Boundary carries the SDK claim identity copied into emitted facts.
type Boundary struct {
	ScopeID             string
	GenerationID        string
	CollectorInstanceID string
	FencingToken        int64
	ObservedAt          time.Time
	// SourceSystem scopes provenance to the claim's source system, which the
	// host requires to match the claim.
	SourceSystem string
}

// Vault fact-family identifiers. They are the bounded resource_scope labels
// for coverage warnings — never a path or secret.
const (
	vaultFamilyAuthMounts         = "auth_mounts"
	vaultFamilyAuthRoles          = "auth_roles"
	vaultFamilyACLPolicies        = "acl_policies"
	vaultFamilyIdentityEntities   = "identity_entities"
	vaultFamilyIdentityAliases    = "identity_aliases"
	vaultFamilyKVMetadata         = "kv_metadata"
	vaultFamilySecretEngineMounts = "secret_engine_mounts"
	vaultFamilyIdentityGroups     = "identity_groups"
	vaultFamilyNamespaces         = "namespaces"
)
