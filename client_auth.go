// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
)

// authRoleMethods are the auth methods whose role metadata the collector
// reads. Every one lists roles at auth/<mount>/role and describes a role at
// auth/<mount>/role/<name>; none of those reads returns a credential.
var authRoleMethods = map[string]struct{}{
	"kubernetes": {},
	"aws":        {},
	"gcp":        {},
	"approle":    {},
	"jwt":        {},
	"oidc":       {},
}

// authRolePayload decodes only the structural binding fields of an auth role
// read. It deliberately has no field for an AppRole role_id or secret_id, a
// token, or a bound-claim value: those bytes are never decoded.
type authRolePayload struct {
	Data struct {
		// kubernetes
		BoundSANames      []string        `json:"bound_service_account_names"`
		BoundSANamespaces []string        `json:"bound_service_account_namespaces"`
		Audience          json.RawMessage `json:"audience"`
		AliasNameSource   string          `json:"alias_name_source"`
		// aws
		BoundIAMPrincipalARN       json.RawMessage `json:"bound_iam_principal_arn"`
		BoundIAMRoleARN            json.RawMessage `json:"bound_iam_role_arn"`
		BoundIAMInstanceProfileARN json.RawMessage `json:"bound_iam_instance_profile_arn"`
		// gcp
		BoundServiceAccounts json.RawMessage `json:"bound_service_accounts"`
		// jwt / oidc: claim NAMES only; the values stay raw and unread.
		BoundAudiences json.RawMessage            `json:"bound_audiences"`
		BoundClaims    map[string]json.RawMessage `json:"bound_claims"`
		// all methods
		TokenPolicies []string        `json:"token_policies"`
		Policies      []string        `json:"policies"`
		TokenTTL      json.RawMessage `json:"token_ttl"`
	} `json:"data"`
}

// ListAuthRoles returns role metadata for one auth mount. Mounts of methods
// outside authRoleMethods return nil. The mount comes from the caller's single
// sys/auth read; this method never re-reads sys/auth.
func (a *httpAdapter) ListAuthRoles(ctx context.Context, mount AuthMount) ([]AuthRole, error) {
	method := strings.ToLower(strings.TrimSpace(mount.Method))
	if _, ok := authRoleMethods[method]; !ok {
		return nil, nil
	}
	mountPath := strings.Trim(mount.Path, "/")
	if mountPath == "" {
		return nil, nil
	}
	// The mount path comes from sys/auth: escape it so a hostile name cannot
	// inject a query or fragment that hides a credential endpoint.
	base := "auth/" + pathEscapePath(mountPath) + "/role"
	names, err := a.listKeys(ctx, base)
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	out := make([]AuthRole, 0, len(names))
	for _, name := range names {
		var payload authRolePayload
		ok, err := a.doRequest(ctx, base+"/"+pathEscape(name), false, &payload)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		out = append(out, authRoleFromPayload(mount.Path, name, method, payload))
	}
	return out, nil
}

func authRoleFromPayload(mountPath, name, method string, payload authRolePayload) AuthRole {
	data := payload.Data
	policies := data.TokenPolicies
	if len(policies) == 0 {
		policies = data.Policies
	}
	role := AuthRole{
		MountPath: mountPath, RoleName: name, Method: method,
		TokenPolicyNames: policies,
		TokenTTLSeconds:  durationSeconds(data.TokenTTL),
	}
	switch method {
	case "kubernetes":
		role.BoundServiceAccountNames = data.BoundSANames
		role.BoundServiceAccountNamespaces = data.BoundSANamespaces
		role.BoundAudiences = flexibleStrings(data.Audience)
		role.AliasNameSource = strings.TrimSpace(data.AliasNameSource)
	case "aws":
		role.BoundAWSARNs = append(append(flexibleStrings(data.BoundIAMPrincipalARN),
			flexibleStrings(data.BoundIAMRoleARN)...), flexibleStrings(data.BoundIAMInstanceProfileARN)...)
	case "gcp":
		role.BoundGCPServiceAccounts = flexibleStrings(data.BoundServiceAccounts)
	case "jwt", "oidc":
		role.BoundAudiences = flexibleStrings(data.BoundAudiences)
		for key := range data.BoundClaims {
			role.BoundClaimsKeys = append(role.BoundClaimsKeys, key)
		}
		sort.Strings(role.BoundClaimsKeys)
	}
	return role
}

// flexibleStrings decodes a Vault field that may be a JSON string, a list of
// strings, or a comma-separated string, returning nil when absent.
func flexibleStrings(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		return list
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil && strings.TrimSpace(single) != "" {
		var out []string
		for _, part := range strings.Split(single, ",") {
			if part = strings.TrimSpace(part); part != "" {
				out = append(out, part)
			}
		}
		return out
	}
	return nil
}
