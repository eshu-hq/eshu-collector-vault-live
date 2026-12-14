// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"reflect"
	"strings"
	"testing"
)

func TestParsePolicyRulesHCL(t *testing.T) {
	t.Parallel()

	body := `
# Application read access.
path "secret/data/app/*" {
  capabilities = ["read", "list"] // trailing comment
  denied_parameters = {
    "ttl" = []
  }
  allowed_parameters = {
    "version" = ["1", "2"]
    "*"       = []
  }
}

/* multi-line
   comment */
path "sys/policies/acl" {
  capabilities = ["list",]
}

path "auth/token/lookup-self" {
  policy = "read"
}
`
	rules, err := parsePolicyRules(body)
	if err != nil {
		t.Fatalf("parsePolicyRules() error = %v", err)
	}
	want := []ACLRule{
		{
			Path: "secret/data/app/*", Capabilities: []string{"read", "list"},
			DeniedParametersPresent: true, AllowedParameterKeys: []string{"*", "version"},
		},
		{Path: "sys/policies/acl", Capabilities: []string{"list"}},
		{Path: "auth/token/lookup-self", Capabilities: []string{"read", "list"}},
	}
	if !reflect.DeepEqual(rules, want) {
		t.Fatalf("rules = %#v\nwant %#v", rules, want)
	}
}

func TestParsePolicyRulesHCLBlockFormsAndHeredoc(t *testing.T) {
	t.Parallel()

	body := "path \"pki/issue/*\" {\n" +
		"  capabilities = [\"create\", \"update\"]\n" +
		"  allowed_parameters {\n" +
		"    common_name = [\"*.example.com\"]\n" +
		"  }\n" +
		"  denied_parameters = {}\n" +
		"}\n" +
		"path = {\n" +
		"  \"transit/encrypt/app\" = { capabilities = [\"update\"] }\n" +
		"}\n" +
		"path <<EOF\nignored/heredoc/label\nEOF\n" +
		"{ capabilities = [\"deny\"] }\n" +
		"path \"legacy/write\" { policy = \"write\" }\n" +
		"path \"legacy/sudo\" { policy = \"sudo\" }\n" +
		"path \"legacy/deny\" { policy = \"deny\" }\n" +
		"path \"escaped/\\\"quote\" { capabilities = [\"READ\"] }\n"
	rules, err := parsePolicyRules(body)
	if err != nil {
		t.Fatalf("parsePolicyRules() error = %v", err)
	}
	got := make(map[string]ACLRule, len(rules))
	for _, rule := range rules {
		got[rule.Path] = rule
	}
	if r := got["pki/issue/*"]; !reflect.DeepEqual(r.AllowedParameterKeys, []string{"common_name"}) || r.DeniedParametersPresent {
		t.Fatalf("pki rule = %#v (empty denied_parameters must not count as present)", r)
	}
	if r := got["transit/encrypt/app"]; !reflect.DeepEqual(r.Capabilities, []string{"update"}) {
		t.Fatalf("label-less path object rule = %#v", r)
	}
	if r := got["ignored/heredoc/label"]; !reflect.DeepEqual(r.Capabilities, []string{"deny"}) {
		t.Fatalf("heredoc label rule = %#v", r)
	}
	if r := got["legacy/write"]; !reflect.DeepEqual(r.Capabilities, []string{"create", "read", "update", "delete", "list"}) {
		t.Fatalf("legacy write = %#v", r)
	}
	if r := got["legacy/sudo"]; len(r.Capabilities) != 6 || r.Capabilities[5] != "sudo" {
		t.Fatalf("legacy sudo = %#v", r)
	}
	if r := got["legacy/deny"]; !reflect.DeepEqual(r.Capabilities, []string{"deny"}) {
		t.Fatalf("legacy deny = %#v", r)
	}
	if _, ok := got[`escaped/"quote`]; !ok {
		t.Fatalf("escaped path missing: %#v", rules)
	}
}

func TestParsePolicyRulesJSON(t *testing.T) {
	t.Parallel()

	body := `{
  "path": {
    "secret/data/b": {"capabilities": ["read"], "denied_parameters": {"x": []}},
    "secret/data/a": {"capabilities": ["list"], "allowed_parameters": {"k2": [], "k1": ["v"]}}
  }
}`
	rules, err := parsePolicyRules(body)
	if err != nil {
		t.Fatalf("parsePolicyRules() error = %v", err)
	}
	want := []ACLRule{
		{Path: "secret/data/a", Capabilities: []string{"list"}, AllowedParameterKeys: []string{"k1", "k2"}},
		{Path: "secret/data/b", Capabilities: []string{"read"}, DeniedParametersPresent: true},
	}
	if !reflect.DeepEqual(rules, want) {
		t.Fatalf("rules = %#v\nwant %#v", rules, want)
	}
	// HCL1 JSON also allows "path" as a list of single-path objects.
	listForm := `{"path": [{"kv/data/x": {"capabilities": "read"}}, {"kv/data/y": {"policy": "deny"}}]}`
	rules, err = parsePolicyRules(listForm)
	if err != nil || len(rules) != 2 || rules[0].Path != "kv/data/x" || rules[0].Capabilities[0] != "read" {
		t.Fatalf("list form rules = %#v err = %v", rules, err)
	}
}

func TestParsePolicyRulesNeverCarriesParameterValues(t *testing.T) {
	t.Parallel()

	const canary = "PARAM-VALUE-CANARY-34"
	for _, body := range []string{
		`path "a/*" { allowed_parameters = { "k" = ["` + canary + `"] } denied_parameters = { "d" = ["` + canary + `"] } }`,
		`{"path": {"a/*": {"allowed_parameters": {"k": ["` + canary + `"]}, "denied_parameters": {"d": ["` + canary + `"]}}}}`,
	} {
		rules, err := parsePolicyRules(body)
		if err != nil {
			t.Fatalf("parsePolicyRules() error = %v", err)
		}
		for _, rule := range rules {
			for _, s := range append(append([]string{rule.Path}, rule.Capabilities...), rule.AllowedParameterKeys...) {
				if strings.Contains(s, canary) {
					t.Fatalf("rule %#v carries a parameter value", rule)
				}
			}
		}
	}
}

func TestParsePolicyRulesEmptyAndMalformed(t *testing.T) {
	t.Parallel()

	if rules, err := parsePolicyRules("   \n# only a comment\n"); err != nil || len(rules) != 0 {
		t.Fatalf("comment-only body = %#v, %v", rules, err)
	}
	for name, body := range map[string]string{
		"unterminated block":   `path "a" { capabilities = ["read"]`,
		"unterminated string":  `path "a { capabilities = ["read"] }`,
		"unterminated comment": `/* path "a" {}`,
		"missing value":        `path "a" { capabilities = }`,
		"bad list":             `path "a" { capabilities = ["read" "list"] }`,
		"stray token":          `path "a" { = }`,
		"bad json":             `{"path": {"a": `,
		"json path not object": `{"path": "a"}`,
		"unterminated heredoc": "path <<EOF\nno end",
		"bare punct":           `]`,
		"bad label":            `path "a" "b" = 1 }`,
	} {
		if _, err := parsePolicyRules(body); err == nil {
			t.Errorf("%s: parsePolicyRules() error = nil, want malformed rejection", name)
		}
	}
}

func TestParsePolicyRulesRejectsHostileNesting(t *testing.T) {
	t.Parallel()

	deep := `path "a" { x = ` + strings.Repeat("[", policyMaxNesting+5) + strings.Repeat("]", policyMaxNesting+5) + ` }`
	if _, err := parsePolicyRules(deep); err == nil {
		t.Fatal("deep nesting accepted; parser must bound recursion")
	}
}

func TestParsePolicyRulesIgnoresUnknownAttributes(t *testing.T) {
	t.Parallel()

	body := `
name = "ignored"
max = 3
enabled = true
path "a/*" {
  capabilities = ["read"]
  required_parameters = ["x"]
  min_wrapping_ttl = "1s"
  max_wrapping_ttl = 90
}
`
	rules, err := parsePolicyRules(body)
	if err != nil || len(rules) != 1 || rules[0].Path != "a/*" {
		t.Fatalf("rules = %#v err = %v", rules, err)
	}
}
