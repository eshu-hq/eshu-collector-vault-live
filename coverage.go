// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"errors"
	"net/http"

	sdktransport "github.com/eshu-hq/eshu-sdk/collector/transport"
)

// Coverage-gap classes. Each is the bounded error_class label of one
// secrets_iam_coverage_warning: never a path, a raw error, or a secret.
const (
	gapListFailed              = "list_failed"
	gapPermissionDenied        = "permission_denied"
	gapRefusedPath             = "refused_path"
	gapTruncatedResponseBody   = "truncated_response_body"
	gapTruncatedRecursionDepth = "truncated_recursion_depth"
	gapTruncatedPathLimit      = "truncated_path_limit"
	gapTruncatedNamespaceLimit = "truncated_namespace_limit"
	gapTruncatedRoleLimit      = "truncated_role_limit"
	gapNamespacesUnavailable   = "namespaces_unavailable"
	gapPolicyParseFailed       = "policy_parse_failed"
	gapNamespaceNotFound       = "namespace_not_found"
)

// familyErrorClass decides how one family-level Vault error affects the run.
// It returns the coverage-gap class and whether the error is fatal.
//
// Fatal errors fail the claim so the host retries or stops instead of
// committing a generation that silently lacks data: throttling (429), server
// errors (5xx), request timeouts (408), transport failures (status 0), and an
// invalid token (401). Degradable errors become an explicit coverage
// warning: a per-path 403, a refused metadata path or redirect, a namespace
// Vault reports as not found, an oversized body, a
// server without namespace support, and any other client-side status.
func familyErrorClass(err error) (string, bool) {
	var authErr vaultAuthError
	if errors.As(err, &authErr) {
		if authErr.statusCode == http.StatusUnauthorized {
			return "", true
		}
		return gapPermissionDenied, false
	}
	switch {
	case errors.Is(err, errResponseTooLarge):
		return gapTruncatedResponseBody, false
	case errors.Is(err, errNamespacesUnsupported):
		return gapNamespacesUnavailable, false
	case errors.Is(err, errNamespaceNotFound):
		return gapNamespaceNotFound, false
	case errors.Is(err, errForbiddenDataPath),
		errors.Is(err, errForbiddenPathTraversal),
		errors.Is(err, errForbiddenCredentialPath),
		errors.Is(err, errForbiddenMalformedPath),
		errors.Is(err, errRedirectRefused):
		return gapRefusedPath, false
	}
	var httpErr sdktransport.HTTPError
	if errors.As(err, &httpErr) {
		code := httpErr.StatusCode
		if code == 0 || code == http.StatusRequestTimeout || code == http.StatusTooManyRequests || code >= 500 {
			return "", true
		}
	}
	return gapListFailed, false
}

// isRootAuthDenied reports whether err is a 401 or 403 from the root probe
// (the target namespace's sys/auth read): the token cannot read the one
// endpoint every collection needs, so the claim fails clearly instead of
// committing an empty generation.
func isRootAuthDenied(err error) bool {
	var authErr vaultAuthError
	return errors.As(err, &authErr)
}
