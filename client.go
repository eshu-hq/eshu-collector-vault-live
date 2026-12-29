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
	"strings"
	"time"

	sdktransport "github.com/eshu-hq/eshu-sdk/collector/transport"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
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

// Error returns a sanitized authentication failure message.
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
	// Copy the caller's client so refusing redirects never mutates a shared
	// value. Following a redirect would replay X-Vault-Token to the Location
	// target (net/http strips only standard auth headers) and would send a
	// path guardRequestPath never inspected.
	guarded := *httpClient
	guarded.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &httpAdapter{
		httpClient: &guarded,
		address:    strings.TrimRight(base.String(), "/"),
		token:      strings.TrimSpace(token),
		namespace:  canonicalNamespace(namespace),
	}, nil
}

// WithNamespace returns a copy of the adapter scoped to an absolute Vault
// namespace path; the token and transport are shared. Every spelling of the
// root namespace sends no X-Vault-Namespace header.
func (a *httpAdapter) WithNamespace(namespace string) Client {
	scoped := *a
	scoped.namespace = canonicalNamespace(namespace)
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

// errNamespaceNotFound marks a 404 whose Vault error says the request's
// namespace does not exist. It is never read as an empty listing: a missing
// child namespace is a coverage gap, and a missing target namespace fails the
// claim as a configuration error.
var errNamespaceNotFound = errors.New("vault: namespace not found")

// errRedirectRefused marks a 3xx response. The adapter never follows a
// redirect, so the token never reaches another host and every requested path
// passes guardRequestPath.
var errRedirectRefused = errors.New("vault: refusing to follow a redirect")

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
	tel := telemetryFromContext(ctx)
	start := time.Now()
	ctx, span := tel.StartAPIRequestSpan(ctx, list)
	statusClass := apiStatus2xx
	spanErr := false
	defer func() {
		tel.RecordAPIRequest(ctx, list, statusClass, time.Since(start))
		boundedStatus := allowAPIStatusClass(statusClass)
		span.SetAttributes(attribute.String("vault_live.status_class", boundedStatus))
		if spanErr {
			span.SetStatus(codes.Error, boundedStatus)
		} else {
			span.SetStatus(codes.Ok, "")
		}
		span.End()
	}()

	clean := strings.TrimLeft(path, "/")
	if err := guardRequestPath(clean); err != nil {
		statusClass = apiStatusRefused
		spanErr = true
		return vaultResponse{}, err
	}
	endpoint := a.address + "/v1/" + clean
	if list {
		endpoint += "?list=true"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		statusClass = apiStatusTransportError
		spanErr = true
		return vaultResponse{}, vaultTransportError("build request", err)
	}
	req.Header.Set("X-Vault-Token", a.token)
	if a.namespace != "" {
		req.Header.Set("X-Vault-Namespace", a.namespace)
	}
	resp, err := a.httpClient.Do(req)
	if err != nil {
		statusClass = apiStatusTransportError
		spanErr = true
		return vaultResponse{}, vaultTransportError("request", err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		statusClass = apiStatus404
		vaultErrors := notFoundErrors(resp.Body)
		if namesMissingNamespace(vaultErrors) {
			spanErr = true
			return vaultResponse{}, errNamespaceNotFound
		}
		return vaultResponse{unsupported: len(vaultErrors) > 0}, nil
	case http.StatusUnauthorized:
		statusClass = apiStatus401
		spanErr = true
		return vaultResponse{}, vaultAuthError{statusCode: resp.StatusCode}
	case http.StatusForbidden:
		statusClass = apiStatus403
		spanErr = true
		return vaultResponse{}, vaultAuthError{statusCode: resp.StatusCode}
	default:
		spanErr = true
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			statusClass = apiStatus3xx
			return vaultResponse{}, errRedirectRefused
		}
		statusClass = httpStatusClass(resp.StatusCode)
		return vaultResponse{}, sdktransport.HTTPError{
			Provider:   "vault",
			StatusCode: resp.StatusCode,
			Message:    http.StatusText(resp.StatusCode),
			RetryAfter: sdktransport.ParseRetryAfterHeader(resp.Header.Get("Retry-After")),
		}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, vaultMaxResponseBytes+1))
	if err != nil {
		statusClass = apiStatusTransportError
		spanErr = true
		return vaultResponse{}, vaultTransportError("read body", err)
	}
	if len(body) > vaultMaxResponseBytes {
		statusClass = apiStatusTooLarge
		spanErr = true
		return vaultResponse{}, errResponseTooLarge
	}
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			statusClass = apiStatusMalformed
			spanErr = true
			return vaultResponse{}, errMalformedResponse
		}
	}
	return vaultResponse{found: true}, nil
}

func httpStatusClass(code int) string {
	switch {
	case code == http.StatusTooManyRequests:
		return apiStatus429
	case code >= 400 && code < 500:
		return apiStatus4xx
	case code >= 500:
		return apiStatus5xx
	default:
		return apiStatusTransportError
	}
}

// notFoundErrors returns the Vault "errors" list of a 404 body, or nil.
// Vault answers an empty LIST with a bare 404 and an unrouted path with a
// 404 naming the error.
func notFoundErrors(body io.Reader) []string {
	var payload struct {
		Errors []string `json:"errors"`
	}
	raw, err := io.ReadAll(io.LimitReader(body, 64<<10))
	if err != nil || json.Unmarshal(raw, &payload) != nil {
		return nil
	}
	return payload.Errors
}

// namesMissingNamespace reports whether a 404 error list says the request's
// namespace does not exist, as Vault Enterprise and OpenBao answer for an
// unknown X-Vault-Namespace.
func namesMissingNamespace(vaultErrors []string) bool {
	for _, message := range vaultErrors {
		if strings.Contains(strings.ToLower(message), "namespace not found") {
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
