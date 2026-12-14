// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"errors"
	"net/url"
	"slices"
	"strings"
)

// errForbiddenMalformedPath is returned for a request path that carries a
// query or fragment delimiter, a backslash, an ASCII control character, an
// empty segment (leading, trailing, or "//"), or a second layer of
// percent-encoding. Any of these could make Vault route the request somewhere
// other than the path the guard inspected.
var errForbiddenMalformedPath = errors.New("vault: refusing a malformed request path")

// guardRequestPath rejects malformed paths, traversal, KV data, and
// credential endpoints. It inspects the path as the adapter will send it and
// as Vault will decode it, and refuses a path that still changes when decoded
// a second time, so no layering of percent-encoding can hide a forbidden
// segment from the checks below.
func guardRequestPath(clean string) error {
	if hasForbiddenPathByte(clean) {
		return errForbiddenMalformedPath
	}
	decoded, err := url.PathUnescape(clean)
	if err != nil {
		return errForbiddenPathTraversal
	}
	if again, err := url.PathUnescape(decoded); err == nil && again != decoded {
		return errForbiddenMalformedPath
	}
	if hasForbiddenPathByte(decoded) {
		return errForbiddenMalformedPath
	}
	for _, form := range [...]string{clean, decoded} {
		if err := guardSegments(form); err != nil {
			return err
		}
	}
	return nil
}

// hasForbiddenPathByte reports whether path holds a byte that must never
// appear in a Vault request path: "?" and "#" would start a query or
// fragment, "\" is a separator on some proxies, and control characters have
// no legitimate use.
func hasForbiddenPathByte(path string) bool {
	for i := 0; i < len(path); i++ {
		switch c := path[i]; {
		case c == '?', c == '#', c == '\\', c < 0x20, c == 0x7f:
			return true
		}
	}
	return false
}

// guardSegments applies the positional segment checks to one form of a path.
func guardSegments(path string) error {
	segments := strings.Split(strings.ToLower(path), "/")
	for _, segment := range segments {
		switch segment {
		case "":
			return errForbiddenMalformedPath
		case ".", "..":
			return errForbiddenPathTraversal
		}
	}
	for _, prefix := range credentialPathPrefixes {
		if len(segments) >= len(prefix) && slices.Equal(segments[:len(prefix)], prefix) {
			return errForbiddenCredentialPath
		}
	}
	if kvMetadataIndex(segments) > 0 {
		return nil
	}
	for _, segment := range segments {
		if segment == "data" {
			return errForbiddenDataPath
		}
		if _, bad := credentialSegments[segment]; bad {
			return errForbiddenCredentialPath
		}
	}
	return nil
}

// kvReservedMountRoots are first segments that address Vault system,
// auth, identity, or per-token trees rather than a secret-engine mount, plus
// "metadata" itself, which never names a KV mount whose metadata subtree
// could be read.
var kvReservedMountRoots = map[string]struct{}{
	"auth":      {},
	"sys":       {},
	"cubbyhole": {},
	"identity":  {},
	"metadata":  {},
}

// kvMetadataIndex returns the index of the KV v2 "metadata" operation
// segment in a lowercased path, or -1 when the path is not a KV metadata
// request. Segments after that index are secret names and may legitimately
// be "data", "creds", or any other word.
//
// The mount part, segments[:index], must be non-empty and must not start with
// a reserved root. Past its first segment it must hold no "data" or
// credential segment: Vault routes a request to the longest mounted prefix,
// so for "secret/data/metadata/x" with only "secret/" mounted, Vault would
// serve a KV data read of "metadata/x". A first segment is never a shorter
// mount's sub-path, so a mount literally named "data/" or "creds/" stays
// readable. A mount whose later segment is "data" or a credential word is
// refused, failing closed.
func kvMetadataIndex(segments []string) int {
	if len(segments) < 2 {
		return -1
	}
	if _, reserved := kvReservedMountRoots[segments[0]]; reserved {
		return -1
	}
	for i := 1; i < len(segments); i++ {
		segment := segments[i]
		if segment == "metadata" {
			return i
		}
		if segment == "data" {
			return -1
		}
		if _, bad := credentialSegments[segment]; bad {
			return -1
		}
	}
	return -1
}

// credentialPathPrefixes are Vault API trees that hold tokens, wrapped or
// per-token secrets, leases, or raw storage. The collector never reads them.
var credentialPathPrefixes = [][]string{
	{"cubbyhole"},
	{"auth", "token"},
	{"sys", "wrapping"},
	{"sys", "leases"},
	{"sys", "raw"},
	{"sys", "storage"},
}

// credentialSegments are path segments that address credential issuance or
// disclosure: AppRole role-id/secret-id, dynamic and static creds, key
// export, response unwrapping, and token lookups.
var credentialSegments = map[string]struct{}{
	"role-id":            {},
	"secret-id":          {},
	"secret-id-accessor": {},
	"custom-secret-id":   {},
	"creds":              {},
	"static-creds":       {},
	"export":             {},
	"unwrap":             {},
	"lookup-self":        {},
	"lookup-accessor":    {},
}

// pathEscapePath escapes each segment of a multi-segment Vault path (a mount
// path or a KV key path) while keeping the separators, so a Vault-returned
// name cannot inject a query, fragment, or other special character into a
// request. Empty and traversal segments survive escaping and are refused by
// guardRequestPath.
func pathEscapePath(path string) string {
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		segments[i] = pathEscape(segment)
	}
	return strings.Join(segments, "/")
}

// pathEscape escapes a single Vault path segment for use in a request path.
func pathEscape(segment string) string {
	return url.PathEscape(strings.TrimSuffix(segment, "/"))
}
