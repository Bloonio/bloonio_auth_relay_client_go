package authrelay

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// TestNewClientRequiresHTTPS checks the BaseURL scheme rule: https
// always, plain http only for a loopback host, nothing else.
func TestNewClientRequiresHTTPS(t *testing.T) {
	cases := []struct {
		name    string
		baseURL string
		wantErr bool
	}{
		{"https", "https://relay.example.com", false},
		{"https with port and slash", "https://relay.example.com:8443/", false},
		{"http localhost", "http://localhost:8080", false},
		{"http localhost upper case", "http://LOCALHOST:8080", false},
		{"http 127.0.0.1", "http://127.0.0.1:8080", false},
		{"http ::1", "http://[::1]:8080", false},
		{"http remote host", "http://relay.example.com", true},
		{"http private address", "http://10.0.0.5:8080", true},
		{"http host that starts with localhost", "http://localhost.example.com", true},
		{"http host that starts with 127.0.0.1", "http://127.0.0.1.example.com", true},
		{"http loopback name in userinfo", "http://localhost:80@relay.example.com", true},
		{"ftp remote host", "ftp://relay.example.com", true},
		{"ftp localhost", "ftp://localhost", true},
		{"ws localhost", "ws://127.0.0.1:8080", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewClient(Settings{
				BaseURL:      tc.baseURL,
				TenantID:     "tnt_test",
				TenantSecret: "sk_test",
			})
			if tc.wantErr {
				if err == nil {
					t.Fatalf("NewClient(%q): got a client, want an error", tc.baseURL)
				}
				if c != nil {
					t.Errorf("NewClient(%q): got a non-nil client with an error", tc.baseURL)
				}
				return
			}
			if err != nil {
				t.Fatalf("NewClient(%q): %v", tc.baseURL, err)
			}
		})
	}
}

// redirectPair starts a server that answers every request with a 307
// to a second server, and reports what the second server received.
func redirectPair(t *testing.T) (origin *httptest.Server, hits func() []http.Header) {
	t.Helper()
	var (
		mu       sync.Mutex
		received []http.Header
	)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		received = append(received, r.Header.Clone())
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"status_code":200,"message":"ok","data":{"status":"approved","session_id":"qrs_other","poll_token":"pt_other"}}`))
	}))
	t.Cleanup(target.Close)

	origin = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.RequestURI(), http.StatusTemporaryRedirect)
	}))
	t.Cleanup(origin.Close)

	return origin, func() []http.Header {
		mu.Lock()
		defer mu.Unlock()
		return append([]http.Header(nil), received...)
	}
}

// TestDefaultClientDoesNotFollowRedirects checks that the client the
// SDK builds never re-sends a signed request to a redirect target, for
// both the POST path and the QR poll GET, and reports the 3xx as *Error.
func TestDefaultClientDoesNotFollowRedirects(t *testing.T) {
	origin, hits := redirectPair(t)

	c, err := NewClient(Settings{
		BaseURL:      origin.URL,
		TenantID:     "tnt_test",
		TenantSecret: "sk_test",
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	_, postErr := c.QRInitiate(context.Background(), QRInitiateInput{BrowserOrigin: "http://localhost:7014"})
	_, pollErr := c.QRPoll(context.Background(), QRPollInput{SessionID: "qrs_abcdefghij", PollToken: "pt_dummy"})
	// A call with no result to decode must not read a redirect as success.
	revoked, revokeErr := c.RevokePairing(context.Background(), RevokePairingInput{UserSocketHash: "ush_dummy"})

	for _, h := range hits() {
		t.Errorf("redirect target received a request (signature header set: %t, poll token header set: %t)",
			h.Get(HeaderSignature) != "", h.Get(HeaderQRPollToken) != "")
	}

	for name, err := range map[string]error{"QRInitiate": postErr, "QRPoll": pollErr, "RevokePairing": revokeErr} {
		re := AsRelayError(err)
		if re == nil {
			t.Errorf("%s: got %v (%T), want *Error", name, err, err)
			continue
		}
		if re.StatusCode != http.StatusTemporaryRedirect {
			t.Errorf("%s: status got %d want %d", name, re.StatusCode, http.StatusTemporaryRedirect)
		}
	}
	if revoked {
		t.Errorf("RevokePairing: reported success on a redirect")
	}
}

// TestSuppliedHTTPClientIsKept checks that a caller's *http.Client is
// used as is: the SDK does not swap it or change its redirect policy.
func TestSuppliedHTTPClientIsKept(t *testing.T) {
	own := &http.Client{}
	c, err := NewClient(Settings{
		BaseURL:      "https://relay.example.com",
		TenantID:     "tnt_test",
		TenantSecret: "sk_test",
		HTTPClient:   own,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if c.httpClient != own {
		t.Errorf("NewClient replaced the supplied HTTPClient")
	}
	if own.CheckRedirect != nil {
		t.Errorf("NewClient changed CheckRedirect on the supplied HTTPClient")
	}
}

// oversizedServer answers every request with status and a body of n bytes.
func oversizedServer(t *testing.T, status, n int) *httptest.Server {
	t.Helper()
	body := bytes.Repeat([]byte("a"), n)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestResponseBodyOverLimitIsRejected checks that a body one byte past
// 1 MiB yields ErrResponseTooLarge on the POST path, on the QR poll
// GET, and on an error status.
func TestResponseBodyOverLimitIsRejected(t *testing.T) {
	const overLimit = 1<<20 + 1

	for _, status := range []int{http.StatusOK, http.StatusBadGateway} {
		srv := oversizedServer(t, status, overLimit)
		c, err := NewClient(Settings{BaseURL: srv.URL, TenantID: "tnt_test", TenantSecret: "sk_test"})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}

		if _, err := c.QRInitiate(context.Background(), QRInitiateInput{BrowserOrigin: "http://localhost:7014"}); !errors.Is(err, ErrResponseTooLarge) {
			t.Errorf("QRInitiate, status %d: got %v, want ErrResponseTooLarge", status, err)
		}
		if _, err := c.QRPoll(context.Background(), QRPollInput{SessionID: "qrs_abcdefghij", PollToken: "pt_dummy"}); !errors.Is(err, ErrResponseTooLarge) {
			t.Errorf("QRPoll, status %d: got %v, want ErrResponseTooLarge", status, err)
		}
	}
}

// TestResponseBodyAtLimitIsRead checks the boundary: a valid body of
// exactly 1 MiB still decodes.
func TestResponseBodyAtLimitIsRead(t *testing.T) {
	const limit = 1 << 20
	prefix := []byte(`{"success":true,"status_code":200,"message":"ok","data":{"session_id":"qrs_abc","poll_token":"`)
	suffix := []byte(`"}}`)
	body := append(append(prefix, bytes.Repeat([]byte("p"), limit-len(prefix)-len(suffix))...), suffix...)
	if len(body) != limit {
		t.Fatalf("test body is %d bytes, want %d", len(body), limit)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)

	c, err := NewClient(Settings{BaseURL: srv.URL, TenantID: "tnt_test", TenantSecret: "sk_test"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	out, err := c.QRInitiate(context.Background(), QRInitiateInput{BrowserOrigin: "http://localhost:7014"})
	if err != nil {
		t.Fatalf("QRInitiate: %v", err)
	}
	if out.SessionID != "qrs_abc" {
		t.Errorf("session_id: got %q", out.SessionID)
	}
}
