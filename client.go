// Package authrelay is the Go SDK for the bloonio_auth relay
// (auth-relay.bloonio.com). It wraps the HMAC-signed HTTP surface as
// typed methods: QR-login, per-tenant passkey enrollment + sign-in +
// management, push-based sudo approval, and webhook verification.
//
// The SDK has no third-party dependencies — only the Go standard
// library — so it audits cleanly and drops into any backend without
// pulling in a transitive dep tree.
//
// Quick start:
//
//	client, err := authrelay.NewClient(authrelay.Settings{
//	    BaseURL:      "https://auth-relay.bloonio.com",
//	    TenantID:     "tnt_…",
//	    TenantSecret: "sk_…",
//	})
//	if err != nil { log.Fatal(err) }
//
//	out, err := client.QRInitiate(ctx, authrelay.QRInitiateInput{
//	    BrowserOrigin: "http://localhost:7014",
//	})
//	if err != nil { log.Fatal(err) }
//	fmt.Println("session_id:", out.SessionID)
//
// See the bloonio_auth docs at https://auth.bloonio.com/docs for the
// full architecture, flow descriptions, and webhook contract.
package authrelay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Default tunables. Override via Settings.
const (
	defaultUserAgent      = "bloonio-auth-relay-client-go/0.1.0"
	defaultRequestTimeout = 10 * time.Second
	defaultPathPrefix     = "/api/v1/relay"

	// maxResponseBytes caps how much of a response body the SDK reads
	// into memory. Larger responses fail with ErrResponseTooLarge.
	maxResponseBytes = 1 << 20 // 1 MiB
)

// Settings configures a Client. BaseURL, TenantID, and TenantSecret are
// required; everything else has sensible defaults.
type Settings struct {
	// BaseURL is the relay's origin, e.g. "https://auth-relay.bloonio.com".
	// Trailing slashes are normalized. The scheme must be https; plain
	// http is accepted only for localhost, 127.0.0.1 and ::1, or with
	// AllowInsecureHTTP.
	BaseURL string

	// AllowInsecureHTTP accepts a plain http BaseURL for any host. Over
	// http the signature headers, poll tokens and response data travel
	// unencrypted, so set it only for a relay reached over a private
	// network you trust. It admits no scheme other than http.
	AllowInsecureHTTP bool

	// TenantID identifies your Application on the relay.
	TenantID string

	// TenantSecret is the signing key paired with TenantID. Never log,
	// commit, or surface this to a browser — it permits HMAC #1 signing
	// of arbitrary calls on your tenant's behalf.
	TenantSecret string

	// PathPrefix overrides the relay path namespace. Defaults to
	// "/api/v1/relay" — the only known surface today.
	PathPrefix string

	// HTTPClient overrides the underlying *http.Client. Defaults to a
	// fresh client with RequestTimeout set on its Timeout field that
	// does not follow redirects. Inject your own to share connection
	// pools or add tracing. A client you supply is used as is: unless
	// its CheckRedirect returns http.ErrUseLastResponse it follows
	// redirects and re-sends the signature and poll-token headers to
	// the redirect target.
	HTTPClient *http.Client

	// RequestTimeout bounds each call's wall-clock duration. Ignored if
	// HTTPClient is supplied (set Timeout on that client instead).
	// Defaults to 10s.
	RequestTimeout time.Duration

	// UserAgent overrides the User-Agent header. Defaults to
	// "bloonio-auth-relay-client-go/<version>".
	UserAgent string

	// Clock is the time source used for HMAC timestamps. nil means
	// time.Now. Inject in tests to freeze the clock.
	Clock func() time.Time
}

// Client is the HMAC-signed relay SDK. Construct via NewClient and reuse
// across goroutines — *Client is safe for concurrent use as long as the
// underlying *http.Client is.
type Client struct {
	baseURL    string // trimmed of trailing /, includes scheme + host
	pathPrefix string
	tenantID   string
	tenantSecret string
	userAgent  string
	httpClient *http.Client
	clock      func() time.Time
}

// NewClient validates Settings and returns a ready-to-use Client.
func NewClient(s Settings) (*Client, error) {
	if s.BaseURL == "" {
		return nil, errors.New("authrelay: Settings.BaseURL is required")
	}
	if s.TenantID == "" {
		return nil, errors.New("authrelay: Settings.TenantID is required")
	}
	if s.TenantSecret == "" {
		return nil, errors.New("authrelay: Settings.TenantSecret is required")
	}
	parsed, err := url.Parse(s.BaseURL)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, fmt.Errorf("authrelay: Settings.BaseURL %q is not a valid absolute URL", s.BaseURL)
	}
	if err := checkBaseURLScheme(parsed, s.AllowInsecureHTTP); err != nil {
		return nil, err
	}

	prefix := s.PathPrefix
	if prefix == "" {
		prefix = defaultPathPrefix
	}
	if !strings.HasPrefix(prefix, "/") {
		prefix = "/" + prefix
	}
	prefix = strings.TrimRight(prefix, "/")

	httpClient := s.HTTPClient
	if httpClient == nil {
		timeout := s.RequestTimeout
		if timeout <= 0 {
			timeout = defaultRequestTimeout
		}
		httpClient = &http.Client{
			Timeout: timeout,
			// Following a redirect would re-send the signature and
			// poll-token headers to whatever host it points at.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	ua := s.UserAgent
	if ua == "" {
		ua = defaultUserAgent
	}

	clock := s.Clock
	if clock == nil {
		clock = time.Now
	}

	return &Client{
		baseURL:      strings.TrimRight(s.BaseURL, "/"),
		pathPrefix:   prefix,
		tenantID:     s.TenantID,
		tenantSecret: s.TenantSecret,
		userAgent:    ua,
		httpClient:   httpClient,
		clock:        clock,
	}, nil
}

// checkBaseURLScheme requires https. Plain http passes only for a
// loopback host or when the caller opted in with AllowInsecureHTTP.
func checkBaseURLScheme(u *url.URL, allowInsecureHTTP bool) error {
	switch u.Scheme { // url.Parse lower-cases the scheme
	case "https":
		return nil
	case "http":
		if allowInsecureHTTP || isLoopbackHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("authrelay: Settings.BaseURL must use https for host %q (plain http is accepted only for localhost, 127.0.0.1 and ::1, or with Settings.AllowInsecureHTTP)", u.Hostname())
	default:
		return fmt.Errorf("authrelay: Settings.BaseURL has unsupported scheme %q, use https", u.Scheme)
	}
}

// isLoopbackHost reports whether host (no port, no brackets) is one of
// the names accepted for plain http.
func isLoopbackHost(host string) bool {
	switch strings.ToLower(host) {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return false
}

// TenantID returns the configured tenant identifier. Useful for log
// scopes; the secret is intentionally not exposed.
func (c *Client) TenantID() string { return c.tenantID }

// envelope mirrors the relay's CustomJSONResponse shape:
//
//	{ "success": bool, "status_code": int, "message": string, "data": <any> }
//
// The SDK unwraps `data` for typed methods and surfaces `message` on
// error.
type envelope struct {
	Success    bool            `json:"success"`
	StatusCode int             `json:"status_code"`
	Message    string          `json:"message"`
	Detail     string          `json:"detail"`
	Data       json.RawMessage `json:"data"`
}

// post sends a signed POST to <baseURL><pathPrefix><path> with JSON body
// `body` and decodes the data payload into `out` (which may be nil for
// fire-and-forget calls). The body is JSON-marshalled with no extra
// whitespace so the signature is byte-stable.
func (c *Client) post(ctx context.Context, path string, body any, out any) error {
	payload, err := encodeBody(body)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, path, nil, payload, nil, out)
}

// get sends a signed GET. HMAC #1 signs over an empty body so the
// signature verifies symmetrically on the relay side. `query` is
// optional URL-encoded query parameters.
func (c *Client) get(ctx context.Context, path string, query url.Values, extraHeaders map[string]string, out any) error {
	return c.do(ctx, http.MethodGet, path, query, nil, extraHeaders, out)
}

// do is the shared transport for post/get. Returns *Error for non-2xx
// responses, or wraps low-level errors with %w for context.
func (c *Client) do(ctx context.Context, method, path string, query url.Values, body []byte, extraHeaders map[string]string, out any) error {
	resp, err := c.send(ctx, method, path, query, body, extraHeaders)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, err := readBody(resp)
	if err != nil {
		return err
	}

	// 3xx included: a redirect that was not followed is not a result.
	if resp.StatusCode >= 300 {
		return relayErrorFrom(resp.StatusCode, raw)
	}

	if out == nil {
		return nil
	}

	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("authrelay: decode envelope: %w", err)
	}

	data := env.Data
	if len(data) == 0 {
		// Some relay endpoints return bare JSON without the envelope.
		data = raw
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("authrelay: decode data into %T: %w", out, err)
	}
	return nil
}

// readBody reads a response body up to maxResponseBytes, so that a
// response of any size cannot exhaust memory.
func readBody(resp *http.Response) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("authrelay: read response: %w", err)
	}
	if len(raw) > maxResponseBytes {
		return nil, ErrResponseTooLarge
	}
	return raw, nil
}

// send is the low-level network call. It signs the request and returns
// the raw *http.Response — the caller is responsible for reading and
// closing the body.
func (c *Client) send(ctx context.Context, method, path string, query url.Values, body []byte, extraHeaders map[string]string) (*http.Response, error) {
	u := c.baseURL + c.pathPrefix + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}

	var reqBody io.Reader
	if body != nil {
		reqBody = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, reqBody)
	if err != nil {
		return nil, fmt.Errorf("authrelay: build request: %w", err)
	}

	headers := c.signedHeaders(body)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("authrelay: %s %s: %w", method, u, err)
	}
	return resp, nil
}

// signedHeaders builds the HMAC #1 header trio for a request body. Pass
// nil body for GETs — the spec signs sha256(empty bytes).
func (c *Client) signedHeaders(body []byte) map[string]string {
	if body == nil {
		body = []byte{}
	}
	ts, sig := Sign(c.tenantSecret, body, c.clock())
	return map[string]string{
		HeaderTenantID:  c.tenantID,
		HeaderTimestamp: ts,
		HeaderSignature: sig,
	}
}

// encodeBody marshals `body` to JSON without extra whitespace. Returns
// nil if body is nil (so the caller can choose to sign over empty bytes).
func encodeBody(body any) ([]byte, error) {
	if body == nil {
		return nil, nil
	}
	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(body); err != nil {
		return nil, fmt.Errorf("authrelay: marshal body: %w", err)
	}
	// encoder appends a trailing newline; the relay's signature is
	// computed over the body verbatim and the Python SDK strips the
	// newline by using `json.dumps(..., separators=(",",":"))`. Mirror
	// that here so signatures match byte-for-byte across SDKs.
	out := buf.Bytes()
	for len(out) > 0 && (out[len(out)-1] == '\n' || out[len(out)-1] == '\r') {
		out = out[:len(out)-1]
	}
	return out, nil
}

// relayErrorFrom builds a *Error from a non-2xx response body. Best
// effort: if the body is non-JSON, we surface the raw string as Message.
func relayErrorFrom(status int, raw []byte) error {
	re := &Error{StatusCode: status, Body: raw}
	var env envelope
	if err := json.Unmarshal(raw, &env); err == nil {
		switch {
		case env.Message != "":
			re.Message = env.Message
		case env.Detail != "":
			re.Message = env.Detail
		}
	}
	if re.Message == "" && status >= 300 && status < 400 {
		re.Message = "redirect not followed"
	}
	if re.Message == "" {
		re.Message = string(bytes.TrimSpace(raw))
	}
	return re
}
