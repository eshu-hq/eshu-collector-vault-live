// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package collector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	sdktransport "github.com/eshu-hq/eshu-sdk/collector/transport"
)

// vaultHTTPTimeout bounds one Vault metadata read.
const vaultHTTPTimeout = 30 * time.Second

// vaultMaxResponseBytes caps one Vault response body. A larger body is a
// truncation, reported as a coverage gap, never decoded partially.
const vaultMaxResponseBytes = 8 << 20

// vaultAuthError marks a 401 or 403 from Vault: the token is invalid or lacks
// the read-only policy for a path. It carries no token, address, or path.
type vaultAuthError struct {
	statusCode int
}

func (e vaultAuthError) Error() string {
	return fmt.Sprintf("vault: authentication failed (%s)", http.StatusText(e.statusCode))
}

// httpAdapter is a read-only, metadata-only Vault REST client. It holds the
// short-lived token supplied by the caller; the collector never persists it.
type httpAdapter struct {
	httpClient *http.Client
	address    string
	token      string
	namespace  string
	// kvMaxDepth and kvMaxPaths override the KV walk bounds when positive;
	// zero selects kvMaxRecursion and kvMaxPathsScan.
	kvMaxDepth int
	kvMaxPaths int
}

// newHTTPAdapter creates a metadata-only Vault adapter. It does not validate
// the token; the first call surfaces an auth error.
func newHTTPAdapter(address, token, namespace string, httpClient *http.Client) (*httpAdapter, error) {
	base, err := url.Parse(strings.TrimSpace(address))
	if err != nil || base.Scheme == "" || base.Host == "" {
		return nil, fmt.Errorf("vault address must be an absolute URL")
	}
	if base.Scheme != "http" && base.Scheme != "https" {
		return nil, fmt.Errorf("vault address scheme must be http or https")
	}
	if strings.TrimSpace(token) == "" {
		return nil, fmt.Errorf("vault token is required")
	}
	if httpClient == nil {
		httpClient = sdktransport.DefaultHTTPClient(vaultHTTPTimeout)
	}
	return &httpAdapter{
		httpClient: httpClient,
		address:    strings.TrimRight(base.String(), "/"),
		token:      strings.TrimSpace(token),
		namespace:  strings.TrimSpace(namespace),
	}, nil
}

// WithNamespace returns a copy of the adapter scoped to an absolute Vault
// namespace path; the token and transport are shared.
func (a *httpAdapter) WithNamespace(namespace string) Client {
	scoped := *a
	scoped.namespace = strings.Trim(strings.TrimSpace(namespace), "/")
	return &scoped
}

// errForbiddenDataPath is returned if any request would touch a KV data path —
// the in-code guarantee that the adapter never reads a secret value.
var errForbiddenDataPath = errors.New("vault: refusing to request a KV /data/ path (metadata-only)")

// errForbiddenPathTraversal is returned if a constructed path contains a "."
// or ".." segment (raw or percent-encoded), which a Vault-returned key name
// could otherwise use to escape the metadata subtree.
var errForbiddenPathTraversal = errors.New("vault: refusing a path with a traversal segment")

// errForbiddenCredentialPath is returned if a request would touch an
// endpoint that issues or reveals credential material: AppRole role-id and
// secret-id, dynamic creds, key export, token, cubbyhole, wrapping, lease,
// and raw-storage paths.
var errForbiddenCredentialPath = errors.New("vault: refusing a credential, token, or lease endpoint (metadata-only)")

// errResponseTooLarge marks a body over vaultMaxResponseBytes. Callers record
// it as a truncated_response_body coverage gap.
var errResponseTooLarge = errors.New("vault: response body exceeds the metadata size limit")

// errNamespacesUnsupported marks a sys/namespaces 404 that carries a Vault
// error ("unsupported path"): the server has no namespace support, as
// distinct from a namespace with no children (a 404 with no errors).
var errNamespacesUnsupported = errors.New("vault: namespaces are not supported by this server")

// errMalformedResponse marks a 200 body that is not the expected JSON shape.
// It is a coverage gap, not a transient failure: retrying the same body
// cannot succeed. It wraps no body bytes.
var errMalformedResponse = errors.New("vault: malformed metadata response")

// vaultResponse is the outcome of one metadata request.
type vaultResponse struct {
	found bool
	// unsupported reports a 404 whose body names an error, as Vault answers
	// for a path no backend serves.
	unsupported bool
}

// doRequest issues one GET against /v1/<path>, optionally as a LIST, and
// decodes the JSON body into out. It reports false, nil for a 404.
func (a *httpAdapter) doRequest(ctx context.Context, path string, list bool, out any) (bool, error) {
	resp, err := a.do(ctx, path, list, out)
	return resp.found, err
}

// do runs one metadata request. Every path guard runs before the request is
// made, on both the escaped and the decoded form of the path, so a hostile
// Vault LIST response cannot redirect the adapter to a secret-value or
// credential endpoint through percent-encoding.
func (a *httpAdapter) do(ctx context.Context, path string, list bool, out any) (vaultResponse, error) {
	clean := strings.TrimLeft(path, "/")
	if err := guardRequestPath(clean); err != nil {
		return vaultResponse{}, err
	}
	endpoint := a.address + "/v1/" + clean
	if list {
		endpoint += "?list=true"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return vaultResponse{}, vaultTransportError("build request", err)
	}
	req.Header.Set("X-Vault-Token", a.token)
	if a.namespace != "" {
		req.Header.Set("X-Vault-Namespace", a.namespace)
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return vaultResponse{}, vaultTransportError("request", err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return vaultResponse{unsupported: notFoundNamesError(resp.Body)}, nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return vaultResponse{}, vaultAuthError{statusCode: resp.StatusCode}
	default:
		return vaultResponse{}, sdktransport.HTTPError{
			Provider:   "vault",
			StatusCode: resp.StatusCode,
			Message:    http.StatusText(resp.StatusCode),
			RetryAfter: sdktransport.ParseRetryAfterHeader(resp.Header.Get("Retry-After")),
		}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, vaultMaxResponseBytes+1))
	if err != nil {
		return vaultResponse{}, vaultTransportError("read body", err)
	}
	if len(body) > vaultMaxResponseBytes {
		return vaultResponse{}, errResponseTooLarge
	}
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			return vaultResponse{}, errMalformedResponse
		}
	}
	return vaultResponse{found: true}, nil
}

// notFoundNamesError reports whether a 404 body carries a non-empty Vault
// "errors" list. Vault answers an empty LIST with a bare 404 and an
// unrouted path with a 404 naming the error.
func notFoundNamesError(body io.Reader) bool {
	var payload struct {
		Errors []string `json:"errors"`
	}
	raw, err := io.ReadAll(io.LimitReader(body, 64<<10))
	if err != nil || json.Unmarshal(raw, &payload) != nil {
		return false
	}
	return len(payload.Errors) > 0
}

// guardRequestPath rejects traversal, KV data, and credential endpoints on
// the raw and the percent-decoded path.
func guardRequestPath(clean string) error {
	decoded, err := url.PathUnescape(clean)
	if err != nil {
		return errForbiddenPathTraversal
	}
	if hasTraversalSegment(clean) || hasTraversalSegment(decoded) {
		return errForbiddenPathTraversal
	}
	if isKVDataPath(clean) || isKVDataPath(decoded) {
		return errForbiddenDataPath
	}
	if isCredentialPath(clean) || isCredentialPath(decoded) {
		return errForbiddenCredentialPath
	}
	return nil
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

// isCredentialPath reports whether a Vault path addresses credential
// material. Like isKVDataPath it is positional: segments after a KV
// "metadata" segment are secret names under a metadata tree and are allowed.
func isCredentialPath(path string) bool {
	segments := strings.Split(strings.ToLower(path), "/")
	for _, prefix := range credentialPathPrefixes {
		if len(segments) >= len(prefix) && slices.Equal(segments[:len(prefix)], prefix) {
			return true
		}
	}
	for _, segment := range segments {
		if segment == "metadata" {
			return false
		}
		if _, bad := credentialSegments[segment]; bad {
			return true
		}
	}
	return false
}

// vaultTransportError wraps a raw HTTP transport failure. It carries no
// token; the address stays inside the wrapped cause, which never reaches
// facts, statuses, or logs (the handler only records the failure class).
func vaultTransportError(_ string, err error) error {
	return sdktransport.HTTPError{Provider: "vault", Message: "request failed", Cause: err}
}

// isKVDataPath reports whether a Vault path addresses a KV secret-data
// operation (which must never be read). It scans segments left to right and
// is positional, not a substring match: a "data" segment seen before any
// "metadata" segment is treated as a KV data operation, while a "metadata"
// segment seen first means any later "data" is just a secret legitimately
// named "data" under .../metadata/... and is allowed.
func isKVDataPath(path string) bool {
	for _, segment := range strings.Split(strings.ToLower(path), "/") {
		switch segment {
		case "metadata":
			return false
		case "data":
			return true
		}
	}
	return false
}

// hasTraversalSegment reports whether any path segment is "." or "..", which
// a Vault-returned key name could use to escape the intended subtree.
// url.PathEscape does not encode dots, so this guard is required in addition
// to per-segment escaping.
func hasTraversalSegment(path string) bool {
	for _, segment := range strings.Split(path, "/") {
		if segment == "." || segment == ".." {
			return true
		}
	}
	return false
}

// listKeys issues a LIST and returns the child keys, or nil if the path is
// absent.
func (a *httpAdapter) listKeys(ctx context.Context, path string) ([]string, error) {
	var payload struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	ok, err := a.doRequest(ctx, path, true, &payload)
	if err != nil || !ok {
		return nil, err
	}
	return payload.Data.Keys, nil
}

// hashPolicyBody returns a stable hash of a raw policy body so the body
// itself never leaves the adapter.
func hashPolicyBody(body string) string {
	if strings.TrimSpace(body) == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(body))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// durationSeconds parses a Vault duration that may be a JSON number (seconds)
// or a Go duration string (for example "3h0m0s"), returning whole seconds.
func durationSeconds(raw json.RawMessage) int {
	if len(raw) == 0 {
		return 0
	}
	var n float64
	if err := json.Unmarshal(raw, &n); err == nil {
		return int(n)
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if d, err := time.ParseDuration(strings.TrimSpace(s)); err == nil {
			return int(d.Seconds())
		}
	}
	return 0
}

// pathEscape escapes a single Vault path segment for use in a request path.
func pathEscape(segment string) string {
	return url.PathEscape(strings.TrimSuffix(segment, "/"))
}

// ListNamespaces lists the direct child namespaces of the adapter's
// namespace. A 404 naming an error means the server has no namespace support
// (errNamespacesUnsupported); a bare 404 means no children.
func (a *httpAdapter) ListNamespaces(ctx context.Context) ([]string, error) {
	var payload struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	resp, err := a.do(ctx, "sys/namespaces", true, &payload)
	if err != nil {
		return nil, err
	}
	if !resp.found {
		if resp.unsupported {
			return nil, errNamespacesUnsupported
		}
		return nil, nil
	}
	return payload.Data.Keys, nil
}
