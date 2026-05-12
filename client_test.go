package authrelay

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestSignRoundtrip verifies that Sign + Verify form a closed loop:
// signing produces a (timestamp, signature) pair that Verify accepts,
// and tampering with any of (body, secret, signature) flips it to a
// verification failure.
func TestSignRoundtrip(t *testing.T) {
	secret := "sk_test_secret"
	body := []byte(`{"hello":"world"}`)
	fixed := time.UnixMilli(1_700_000_000_000)

	ts, sig := Sign(secret, body, fixed)
	if ts == "" || sig == "" {
		t.Fatalf("Sign returned empty (ts=%q sig=%q)", ts, sig)
	}

	if err := Verify(secret, body, ts, sig, fixed, time.Hour); err != nil {
		t.Fatalf("Verify of valid signature failed: %v", err)
	}

	// Tampered body
	if err := Verify(secret, []byte(`{"hello":"WORLD"}`), ts, sig, fixed, time.Hour); !errors.Is(err, ErrVerifyFailed) {
		t.Errorf("Verify of tampered body: got %v, want ErrVerifyFailed", err)
	}

	// Wrong secret
	if err := Verify("nope", body, ts, sig, fixed, time.Hour); !errors.Is(err, ErrVerifyFailed) {
		t.Errorf("Verify with wrong secret: got %v, want ErrVerifyFailed", err)
	}

	// Tampered signature
	tamperedSig := strings.Repeat("0", len(sig))
	if err := Verify(secret, body, ts, tamperedSig, fixed, time.Hour); !errors.Is(err, ErrVerifyFailed) {
		t.Errorf("Verify of tampered signature: got %v, want ErrVerifyFailed", err)
	}

	// Stale timestamp
	stale := fixed.Add(10 * time.Minute)
	if err := Verify(secret, body, ts, sig, stale, 5*time.Minute); !errors.Is(err, ErrVerifyStale) {
		t.Errorf("Verify with stale timestamp: got %v, want ErrVerifyStale", err)
	}
}

// TestQRInitiateSignsRequest exercises the full transport path: a
// httptest server captures the headers our client emits, validates
// the HMAC signature symmetrically (using the same secret), echoes a
// successful envelope, and we assert the SDK decodes it into a typed
// QRInitiateResult.
func TestQRInitiateSignsRequest(t *testing.T) {
	const tenantSecret = "sk_test"
	const tenantID = "tnt_test"
	const browserOrigin = "http://localhost:7014"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Validate path
		if r.URL.Path != "/api/v1/relay/qr-login/initiate" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.Method != http.MethodPost {
			t.Errorf("unexpected method: %s", r.Method)
		}

		// Validate headers
		if got := r.Header.Get(HeaderTenantID); got != tenantID {
			t.Errorf("tenant id header: got %q want %q", got, tenantID)
		}
		ts := r.Header.Get(HeaderTimestamp)
		sig := r.Header.Get(HeaderSignature)
		if ts == "" || sig == "" {
			t.Fatalf("missing signature headers")
		}

		// Re-verify the HMAC ourselves
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		if err := Verify(tenantSecret, body, ts, sig, time.Time{}, time.Hour); err != nil {
			t.Errorf("server-side signature verify failed: %v", err)
		}

		// Body shape check
		var got struct {
			BrowserOrigin string `json:"browser_origin"`
		}
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatalf("unmarshal body: %v", err)
		}
		if got.BrowserOrigin != browserOrigin {
			t.Errorf("browser_origin: got %q want %q", got.BrowserOrigin, browserOrigin)
		}

		// Echo a realistic envelope.
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
            "success": true,
            "status_code": 200,
            "message": "ok",
            "data": {
                "session_id": "qrs_abc",
                "poll_token": "pt_xyz",
                "qr_payload": "bloonio://qr-login?token=abc",
                "qr_code_str": "iVBORw0KGgoAAAANSUhEUgAA",
                "signature": "sig_abc",
                "expires_at": "2026-05-12T11:03:14Z",
                "expires_at_ts": 1747044194,
                "expires_in": 180
            }
        }`))
	}))
	t.Cleanup(srv.Close)

	c, err := NewClient(Settings{
		BaseURL:      srv.URL,
		TenantID:     tenantID,
		TenantSecret: tenantSecret,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	out, err := c.QRInitiate(context.Background(), QRInitiateInput{
		BrowserOrigin: browserOrigin,
	})
	if err != nil {
		t.Fatalf("QRInitiate: %v", err)
	}
	if out.SessionID != "qrs_abc" || out.PollToken != "pt_xyz" {
		t.Errorf("unexpected decode: %+v", out)
	}
	if out.ExpiresIn != 180 {
		t.Errorf("expires_in: got %d want 180", out.ExpiresIn)
	}
}

// TestRelayErrorOnNon2xx verifies that 4xx responses surface as *Error
// with the right StatusCode + Message extracted from the envelope.
func TestRelayErrorOnNon2xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusPreconditionFailed)
		_, _ = w.Write([]byte(`{
            "success": false,
            "status_code": 412,
            "message": "origin http://evil.com not in qr_login_allowed_origins",
            "data": null
        }`))
	}))
	t.Cleanup(srv.Close)

	c, err := NewClient(Settings{
		BaseURL:      srv.URL,
		TenantID:     "tnt_test",
		TenantSecret: "sk_test",
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	_, err = c.QRInitiate(context.Background(), QRInitiateInput{BrowserOrigin: "http://evil.com"})
	re := AsRelayError(err)
	if re == nil {
		t.Fatalf("expected *Error, got %v (%T)", err, err)
	}
	if re.StatusCode != 412 {
		t.Errorf("status: got %d want 412", re.StatusCode)
	}
	if !strings.Contains(re.Message, "not in qr_login_allowed_origins") {
		t.Errorf("message: got %q", re.Message)
	}
}

// TestVerifyRequestRoundtrip drives the webhook-side helper: we sign a
// payload, attach the headers to an *http.Request, and confirm
// VerifyRequest decodes the envelope.
func TestVerifyRequestRoundtrip(t *testing.T) {
	const secret = "sk_callback"
	body := []byte(`{"event_id":"evt_1","type":"qr_login.approved","created_at":"2026-05-12T11:03:14Z","tenant_id":"tnt_test","data":{}}`)
	ts, sig := Sign(secret, body, time.Time{})

	r := httptest.NewRequest(http.MethodPost, "/relay-callbacks/qr-login", strings.NewReader(string(body)))
	r.Header.Set(HeaderTenantID, "tnt_test")
	r.Header.Set(HeaderTimestamp, ts)
	r.Header.Set(HeaderSignature, sig)

	c, err := NewClient(Settings{
		BaseURL:      "https://relay.bloonio.com",
		TenantID:     "tnt_test",
		TenantSecret: secret,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	evt, err := c.VerifyRequest(r, body, time.Time{}, time.Hour)
	if err != nil {
		t.Fatalf("VerifyRequest: %v", err)
	}
	if evt.EventID != "evt_1" || evt.Type != "qr_login.approved" {
		t.Errorf("decoded event: %+v", evt)
	}
}
