// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
)

// mountInfo is the shared sys/auth and sys/mounts entry shape. Only
// structural fields are decoded; seal-wrap and plugin config are ignored.
type mountInfo struct {
	Type                 string `json:"type"`
	Accessor             string `json:"accessor"`
	Description          string `json:"description"`
	Local                bool   `json:"local"`
	RunningPluginVersion string `json:"running_plugin_version"`
	PluginVersion        string `json:"plugin_version"`
	Config               struct {
		DefaultLeaseTTL json.RawMessage `json:"default_lease_ttl"`
		MaxLeaseTTL     json.RawMessage `json:"max_lease_ttl"`
	} `json:"config"`
	Options map[string]string `json:"options"`
}

func (a *httpAdapter) listMounts(ctx context.Context, path string) (map[string]mountInfo, error) {
	var payload struct {
		Data map[string]mountInfo `json:"data"`
	}
	if _, err := a.doRequest(ctx, path, false, &payload); err != nil {
		return nil, err
	}
	return payload.Data, nil
}

// ListAuthMounts returns auth method mount metadata from sys/auth.
func (a *httpAdapter) ListAuthMounts(ctx context.Context) ([]AuthMount, error) {
	mounts, err := a.listMounts(ctx, "sys/auth")
	if err != nil {
		return nil, err
	}
	out := make([]AuthMount, 0, len(mounts))
	for path, info := range mounts {
		out = append(out, AuthMount{
			Path: path, Accessor: info.Accessor, Method: info.Type, Local: info.Local,
			Description:            info.Description,
			DefaultLeaseTTLSeconds: durationSeconds(info.Config.DefaultLeaseTTL),
			MaxLeaseTTLSeconds:     durationSeconds(info.Config.MaxLeaseTTL),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

// ListSecretEngineMounts returns secret-engine mount metadata from sys/mounts.
func (a *httpAdapter) ListSecretEngineMounts(ctx context.Context) ([]SecretEngineMount, error) {
	mounts, err := a.listMounts(ctx, "sys/mounts")
	if err != nil {
		return nil, err
	}
	out := make([]SecretEngineMount, 0, len(mounts))
	for path, info := range mounts {
		out = append(out, SecretEngineMount{
			MountPath: path, MountAccessor: info.Accessor, MountType: info.Type, Local: info.Local,
			KVVersion:              info.Options["version"],
			EngineVersion:          firstNonBlank(info.RunningPluginVersion, info.PluginVersion),
			Description:            info.Description,
			DefaultLeaseTTLSeconds: durationSeconds(info.Config.DefaultLeaseTTL),
			MaxLeaseTTLSeconds:     durationSeconds(info.Config.MaxLeaseTTL),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MountPath < out[j].MountPath })
	return out, nil
}

// engineRoleListSuffix names the LIST endpoint holding an engine's role or
// key NAMES. Only these structural listings are read: never a role or key
// body, certificate, issued credential, or exported key.
var engineRoleListSuffix = map[string]string{
	"pki":      "roles",
	"database": "roles",
	"transit":  "keys",
}

// ListEngineRoleNames lists the configured role or key names of one PKI,
// Transit, or database secret engine mount. Other engine types return nil.
func (a *httpAdapter) ListEngineRoleNames(ctx context.Context, mount SecretEngineMount) ([]string, error) {
	suffix, ok := engineRoleListSuffix[strings.ToLower(strings.TrimSpace(mount.MountType))]
	if !ok {
		return nil, nil
	}
	base := strings.Trim(mount.MountPath, "/")
	if base == "" {
		return nil, nil
	}
	// The mount path comes from sys/mounts: escape it so a hostile name cannot
	// inject a query or fragment that hides a credential endpoint.
	return a.listKeys(ctx, pathEscapePath(base)+"/"+suffix)
}

// ListACLPolicies returns ACL policy metadata. The raw policy body is hashed
// and parsed into metadata-only rules (path, capabilities, parameter key
// names), then discarded. A body the parser rejects is reported with
// ParseFailed and no rules.
func (a *httpAdapter) ListACLPolicies(ctx context.Context) ([]ACLPolicy, error) {
	names, err := a.listKeys(ctx, "sys/policies/acl")
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	out := make([]ACLPolicy, 0, len(names))
	for _, name := range names {
		var payload struct {
			Data struct {
				Name   string `json:"name"`
				Policy string `json:"policy"`
			} `json:"data"`
		}
		ok, err := a.doRequest(ctx, "sys/policies/acl/"+pathEscape(name), false, &payload)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		policy := ACLPolicy{PolicyName: name, PolicyHash: hashPolicyBody(payload.Data.Policy)}
		rules, perr := parsePolicyRules(payload.Data.Policy)
		if perr != nil {
			policy.ParseFailed = true
		} else {
			policy.Rules = rules
		}
		out = append(out, policy)
	}
	return out, nil
}
