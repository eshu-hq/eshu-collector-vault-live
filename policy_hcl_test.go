// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestParsePolicyRulesManyHeredocsIsLinear proves heredoc lexing scans only
// the heredoc body: a 10,000-heredoc policy parses with allocation bounded by
// the body size, not by heredocs times remaining source (the former
// strings.SplitAfter over the whole tail was quadratic).
func TestParsePolicyRulesManyHeredocsIsLinear(t *testing.T) {
	const heredocs = 10000
	var b strings.Builder
	for i := 0; i < heredocs; i++ {
		fmt.Fprintf(&b, "path \"secret/p%d\" {\n  capabilities = [\"read\"]\n  note = <<EOT\nline one\nline two\nEOT\n}\n", i)
	}
	body := b.String()

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	rules, err := parsePolicyRules(body)
	elapsed := time.Since(start)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatalf("parsePolicyRules() error = %v", err)
	}
	if len(rules) != heredocs {
		t.Fatalf("rules = %d, want %d", len(rules), heredocs)
	}
	allocated := after.TotalAlloc - before.TotalAlloc
	t.Logf("parsed %d heredocs (%d bytes) in %s, %d bytes allocated", heredocs, len(body), elapsed, allocated)
	if limit := uint64(64 * len(body)); allocated > limit {
		t.Fatalf("allocated %d bytes for a %d-byte policy (limit %d): heredoc lexing is super-linear", allocated, len(body), limit)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("parse took %s", elapsed)
	}
}

// TestParsePolicyRulesHeredocEdges keeps heredoc semantics after the linear
// scan: the terminator may be the last line without a newline, the indented
// form trims, and an unterminated heredoc fails.
func TestParsePolicyRulesHeredocEdges(t *testing.T) {
	t.Parallel()

	lex := hclLexer{src: "<<EOT\na\nb\nEOT"}
	tok, err := lex.heredoc()
	if err != nil || tok.text != "a\nb" || lex.pos != len(lex.src) {
		t.Fatalf("heredoc = %q pos %d err %v", tok.text, lex.pos, err)
	}
	lex = hclLexer{src: "<<-EOT\n   x\n  EOT\nrest"}
	tok, err = lex.heredoc()
	if err != nil || tok.text != "x" || lex.src[lex.pos:] != "rest" {
		t.Fatalf("indented heredoc = %q rest %q err %v", tok.text, lex.src[lex.pos:], err)
	}
	for _, src := range []string{"<<EOT\na\n", "<<EOT\n", "<<EOT"} {
		lex = hclLexer{src: src}
		if _, err := lex.heredoc(); err == nil {
			t.Errorf("heredoc(%q) accepted an unterminated body", src)
		}
	}
}

// TestParsePolicyRulesRepeatedParameterBlocks proves repeated HCL1
// allowed_parameters and denied_parameters blocks merge, as Vault's HCL1
// decoding does, instead of the last block silently winning.
func TestParsePolicyRulesRepeatedParameterBlocks(t *testing.T) {
	t.Parallel()

	body := `
path "secret/metadata/app" {
  capabilities = ["update"]
  allowed_parameters {
    "env" = ["prod"]
  }
  allowed_parameters {
    "owner" = []
  }
  denied_parameters {
    "ttl" = []
  }
  denied_parameters {}
}
`
	rules, err := parsePolicyRules(body)
	if err != nil {
		t.Fatalf("parsePolicyRules() error = %v", err)
	}
	if len(rules) != 1 {
		t.Fatalf("rules = %d, want 1", len(rules))
	}
	if want := []string{"env", "owner"}; !reflect.DeepEqual(rules[0].AllowedParameterKeys, want) {
		t.Errorf("AllowedParameterKeys = %v, want %v", rules[0].AllowedParameterKeys, want)
	}
	if !rules[0].DeniedParametersPresent {
		t.Error("DeniedParametersPresent = false, want true (first block names ttl)")
	}
	if want := []string{"update"}; !reflect.DeepEqual(rules[0].Capabilities, want) {
		t.Errorf("Capabilities = %v, want %v", rules[0].Capabilities, want)
	}

	// A repeated attribute (not an object) keeps last-wins attribute
	// semantics, so capabilities never nest into a list of lists.
	rules, err = parsePolicyRules("path \"a\" {\n capabilities = [\"read\"]\n capabilities = [\"list\"]\n}\n")
	if err != nil || len(rules) != 1 || !reflect.DeepEqual(rules[0].Capabilities, []string{"list"}) {
		t.Fatalf("repeated attribute rules = %+v err %v", rules, err)
	}
	// Three repeated blocks all merge.
	rules, err = parsePolicyRules("path \"a\" {\n allowed_parameters { \"x\" = [] }\n allowed_parameters { \"y\" = [] }\n allowed_parameters { \"z\" = [] }\n}\n")
	if err != nil || len(rules) != 1 || !reflect.DeepEqual(rules[0].AllowedParameterKeys, []string{"x", "y", "z"}) {
		t.Fatalf("three blocks rules = %+v err %v", rules, err)
	}
}
