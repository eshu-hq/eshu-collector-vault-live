// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"sort"
)

// ListIdentityEntities returns identity entity metadata. Entity metadata
// values are never decoded.
func (a *httpAdapter) ListIdentityEntities(ctx context.Context) ([]IdentityEntity, error) {
	ids, err := a.listKeys(ctx, "identity/entity/id")
	if err != nil {
		return nil, err
	}
	sort.Strings(ids)
	out := make([]IdentityEntity, 0, len(ids))
	for _, id := range ids {
		var payload struct {
			Data struct {
				Name     string   `json:"name"`
				Aliases  []any    `json:"aliases"`
				GroupIDs []string `json:"group_ids"`
				Policies []string `json:"policies"`
				Disabled bool     `json:"disabled"`
			} `json:"data"`
		}
		ok, err := a.doRequest(ctx, "identity/entity/id/"+pathEscape(id), false, &payload)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		out = append(out, IdentityEntity{
			EntityID: id, EntityName: payload.Data.Name,
			AliasCount: len(payload.Data.Aliases), GroupCount: len(payload.Data.GroupIDs),
			Disabled:    payload.Data.Disabled,
			PolicyNames: payload.Data.Policies,
			GroupIDs:    payload.Data.GroupIDs,
		})
	}
	return out, nil
}

// ListIdentityAliases returns identity alias metadata and mount/entity
// anchors.
func (a *httpAdapter) ListIdentityAliases(ctx context.Context) ([]IdentityAlias, error) {
	ids, err := a.listKeys(ctx, "identity/entity-alias/id")
	if err != nil {
		return nil, err
	}
	sort.Strings(ids)
	out := make([]IdentityAlias, 0, len(ids))
	for _, id := range ids {
		var payload struct {
			Data struct {
				CanonicalID   string `json:"canonical_id"`
				MountAccessor string `json:"mount_accessor"`
				MountPath     string `json:"mount_path"`
				Name          string `json:"name"`
			} `json:"data"`
		}
		ok, err := a.doRequest(ctx, "identity/entity-alias/id/"+pathEscape(id), false, &payload)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		out = append(out, IdentityAlias{
			AliasID: id, EntityID: payload.Data.CanonicalID, MountPath: payload.Data.MountPath,
			MountAccessor: payload.Data.MountAccessor, AliasName: payload.Data.Name,
		})
	}
	return out, nil
}

// ListIdentityGroups returns identity group metadata from identity/group/id
// (LIST, then one read per group ID). Group metadata values are never
// decoded; an external group's alias contributes its name and mount
// accessor only.
func (a *httpAdapter) ListIdentityGroups(ctx context.Context) ([]IdentityGroup, error) {
	ids, err := a.listKeys(ctx, "identity/group/id")
	if err != nil {
		return nil, err
	}
	sort.Strings(ids)
	out := make([]IdentityGroup, 0, len(ids))
	for _, id := range ids {
		var payload struct {
			Data struct {
				Name            string   `json:"name"`
				Type            string   `json:"type"`
				Policies        []string `json:"policies"`
				MemberEntityIDs []string `json:"member_entity_ids"`
				MemberGroupIDs  []string `json:"member_group_ids"`
				Alias           *struct {
					Name          string `json:"name"`
					MountAccessor string `json:"mount_accessor"`
				} `json:"alias"`
			} `json:"data"`
		}
		ok, err := a.doRequest(ctx, "identity/group/id/"+pathEscape(id), false, &payload)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		group := IdentityGroup{
			GroupID: id, GroupName: payload.Data.Name, GroupType: payload.Data.Type,
			PolicyNames:     payload.Data.Policies,
			MemberEntityIDs: payload.Data.MemberEntityIDs,
			MemberGroupIDs:  payload.Data.MemberGroupIDs,
		}
		if alias := payload.Data.Alias; alias != nil {
			group.AliasName = alias.Name
			group.AliasMountAccessor = alias.MountAccessor
		}
		out = append(out, group)
	}
	return out, nil
}
