// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"regexp"
	"strings"
	"unicode"
)

// descriptionMaxRunes bounds an emitted mount description.
const descriptionMaxRunes = 256

// emailPattern matches an email-shaped substring. Identity names that match
// are personal identifiers and are never emitted in plaintext.
var emailPattern = regexp.MustCompile(`(?i)[a-z0-9._%+\-]+@[a-z0-9\-]+(\.[a-z0-9\-]+)*\.[a-z]{2,}`)

// gcpWorkloadIdentityPattern matches a Google service-account email, the
// only email-shaped value a GCP auth role binding may carry in plaintext.
var gcpWorkloadIdentityPattern = regexp.MustCompile(`(?i)^[a-z0-9\-]+@[a-z0-9\-.]+\.gserviceaccount\.com$`)

// credentialShapedPatterns match strings that look like credential material:
// Vault tokens, cloud access keys, JWTs, PEM blocks, URL userinfo, key=value
// assignments of sensitive names, provider token prefixes, and long opaque
// runs. A description matching any of them is not emitted.
var credentialShapedPatterns = []*regexp.Regexp{
	regexp.MustCompile(`\bhv[sbr]\.[A-Za-z0-9_\-]{8,}`),
	regexp.MustCompile(`\bs\.[A-Za-z0-9]{24}\b`),
	regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`),
	regexp.MustCompile(`eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}`),
	regexp.MustCompile(`-----BEGIN`),
	regexp.MustCompile(`(?i)[a-z][a-z0-9+.\-]*://[^/\s:@]+:[^/\s@]+@`),
	regexp.MustCompile(`(?i)(password|passwd|secret|token|api[_-]?key|credential|authorization|bearer|private[_-]?key)\s*[:=]`),
	regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/\-]{8,}`),
	regexp.MustCompile(`\b(ghp|gho|ghs|ghu|github_pat|glpat|xox[abprs])[_\-][A-Za-z0-9_\-]{8,}`),
	regexp.MustCompile(`\bsk-[A-Za-z0-9_\-]{16,}`),
	regexp.MustCompile(`[A-Za-z0-9+/=_\-]{40,}`),
}

// looksLikeEmail reports whether value contains an email-shaped substring.
func looksLikeEmail(value string) bool {
	return emailPattern.MatchString(value)
}

// plaintextIdentityName returns the trimmed identity name and true when it
// may be emitted in plaintext: non-blank and not email-shaped. The keyed
// fingerprint of the name is emitted either way.
func plaintextIdentityName(value string) (string, bool) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || looksLikeEmail(trimmed) {
		return "", false
	}
	return trimmed, true
}

// screenDescription returns a bounded, control-character-free mount
// description and true when it is safe to emit. A description that looks
// like it holds credential material or an email address is dropped whole,
// never partially redacted.
func screenDescription(value string) (string, bool) {
	cleaned := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, value)
	cleaned = strings.Join(strings.Fields(cleaned), " ")
	if cleaned == "" || looksLikeEmail(cleaned) {
		return "", false
	}
	for _, pattern := range credentialShapedPatterns {
		if pattern.MatchString(cleaned) {
			return "", false
		}
	}
	if runes := []rune(cleaned); len(runes) > descriptionMaxRunes {
		cleaned = string(runes[:descriptionMaxRunes])
	}
	return cleaned, true
}

// gcpWorkloadIdentities keeps only Google service-account emails and the
// "*" wildcard from a GCP role binding, so a personal address bound by
// mistake is never emitted in plaintext.
func gcpWorkloadIdentities(values []string) []string {
	var out []string
	for _, value := range normalizeKeyList(values) {
		if value == "*" || gcpWorkloadIdentityPattern.MatchString(value) {
			out = append(out, value)
		}
	}
	return out
}
