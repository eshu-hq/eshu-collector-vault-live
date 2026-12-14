// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// policyMaxParameterKeys bounds the allowed_parameters key names kept per
// rule so a pathological policy cannot blow up a fact.
const policyMaxParameterKeys = 64

// legacyPolicyCapabilities expands the pre-0.9 `policy = "..."` shorthand to
// the capability set Vault itself grants for it.
var legacyPolicyCapabilities = map[string][]string{
	"deny":  {"deny"},
	"read":  {"read", "list"},
	"write": {"create", "read", "update", "delete", "list"},
	"sudo":  {"create", "read", "update", "delete", "list", "sudo"},
}

// parsePolicyRules parses a Vault ACL policy body, in either HCL or JSON
// syntax, into metadata-only rules: the path pattern, its capabilities,
// whether denied_parameters is set, and the allowed_parameters key NAMES.
// Parameter values are never retained. A blank or comment-only body yields
// no rules; a malformed body returns an error and no partial rules.
func parsePolicyRules(body string) ([]ACLRule, error) {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return nil, nil
	}
	var root any
	if strings.HasPrefix(trimmed, "{") {
		decoder := json.NewDecoder(bytes.NewReader([]byte(trimmed)))
		decoder.UseNumber()
		if err := decoder.Decode(&root); err != nil {
			return nil, fmt.Errorf("policy: decode json: %w", err)
		}
	} else {
		entries, err := parseHCLPolicy(trimmed)
		if err != nil {
			return nil, err
		}
		return rulesFromHCLEntries(entries)
	}
	top, ok := root.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("policy: json root must be an object")
	}
	paths, present := top["path"]
	if !present {
		return nil, nil
	}
	return rulesFromPathValue(paths)
}

// rulesFromHCLEntries walks top-level HCL entries in source order, keeping
// every `path` block (Vault merges duplicates at evaluation; the collector
// reports each declaration).
func rulesFromHCLEntries(entries []hclEntry) ([]ACLRule, error) {
	var rules []ACLRule
	for _, entry := range entries {
		if entry.key != "path" {
			continue
		}
		if len(entry.labels) > 0 {
			body, ok := hclToGeneric(entry.value).(map[string]any)
			if !ok {
				return nil, fmt.Errorf("policy: path block must be an object")
			}
			rules = append(rules, ruleFromBody(entry.labels[0], body))
			continue
		}
		object, ok := entry.value.([]hclEntry)
		if !ok {
			return nil, fmt.Errorf("policy: path attribute must be an object")
		}
		for _, nested := range object {
			body, ok := hclToGeneric(nested.value).(map[string]any)
			if !ok {
				return nil, fmt.Errorf("policy: path rule must be an object")
			}
			rules = append(rules, ruleFromBody(nested.key, body))
		}
	}
	return rules, nil
}

// rulesFromPathValue handles the JSON `"path"` value: an object keyed by path
// pattern (sorted for determinism) or a list of such objects.
func rulesFromPathValue(value any) ([]ACLRule, error) {
	switch typed := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		rules := make([]ACLRule, 0, len(keys))
		for _, key := range keys {
			body, ok := typed[key].(map[string]any)
			if !ok {
				return nil, fmt.Errorf("policy: path rule must be an object")
			}
			rules = append(rules, ruleFromBody(key, body))
		}
		return rules, nil
	case []any:
		var rules []ACLRule
		for _, item := range typed {
			nested, err := rulesFromPathValue(item)
			if err != nil {
				return nil, err
			}
			rules = append(rules, nested...)
		}
		return rules, nil
	default:
		return nil, fmt.Errorf("policy: path must be an object")
	}
}

// ruleFromBody extracts the metadata-only rule summary from one decoded rule
// body. Unknown attributes (required_parameters, wrapping TTLs, ...) are
// ignored; parameter values are dropped.
func ruleFromBody(path string, body map[string]any) ACLRule {
	rule := ACLRule{Path: path, Capabilities: stringValues(body["capabilities"])}
	if legacy, ok := body["policy"].(string); ok && len(rule.Capabilities) == 0 {
		rule.Capabilities = append([]string(nil), legacyPolicyCapabilities[strings.ToLower(strings.TrimSpace(legacy))]...)
	}
	rule.DeniedParametersPresent = len(objectKeys(body["denied_parameters"])) > 0
	if keys := objectKeys(body["allowed_parameters"]); len(keys) > 0 {
		if len(keys) > policyMaxParameterKeys {
			keys = keys[:policyMaxParameterKeys]
		}
		rule.AllowedParameterKeys = keys
	}
	return rule
}

// stringValues returns the string items of a decoded list, or a one-item
// slice for a bare string (HCL1 tolerated both spellings).
func stringValues(value any) []string {
	switch typed := value.(type) {
	case string:
		return []string{typed}
	case []any:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

// objectKeys returns the sorted key NAMES of a decoded object, merging a list
// of objects (the HCL1 repeated-block decoding). Values are never inspected.
func objectKeys(value any) []string {
	seen := map[string]struct{}{}
	var collect func(any)
	collect = func(v any) {
		switch typed := v.(type) {
		case map[string]any:
			for key := range typed {
				seen[key] = struct{}{}
			}
		case []any:
			for _, item := range typed {
				collect(item)
			}
		}
	}
	collect(value)
	keys := make([]string, 0, len(seen))
	for key := range seen {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
