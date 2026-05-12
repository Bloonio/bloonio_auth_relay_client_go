package authrelay

import (
	"encoding/json"
	"net/http"
	"time"
)

// CallbackEvent is the envelope every relay-signed callback carries.
// The Data field is opaque JSON — typed per event Type. Use the
// envelope's `Type` field as your dispatcher key.
type CallbackEvent struct {
	EventID   string          `json:"event_id"`
	Type      string          `json:"type"`
	CreatedAt string          `json:"created_at"`
	TenantID  string          `json:"tenant_id"`
	Data      json.RawMessage `json:"data"`
}

// VerifyAndDecode validates the HMAC #1 signature on a raw callback
// body and decodes the envelope. It is the one-call helper every
// webhook handler should run before doing anything with the body.
//
// `timestamp` and `signature` come from the X-Bloonio-Timestamp and
// X-Bloonio-Signature headers respectively. Pass now.IsZero() to take
// the wall clock; pass maxSkew=0 for DefaultMaxSkew.
//
// Returns ErrVerifyStale or ErrVerifyFailed when the signature/age
// check fails, or a JSON decode error if the body is malformed. Treat
// any non-nil error as a 401 from the caller.
func (c *Client) VerifyAndDecode(body []byte, timestamp, signature string, now time.Time, maxSkew time.Duration) (*CallbackEvent, error) {
	if err := Verify(c.tenantSecret, body, timestamp, signature, now, maxSkew); err != nil {
		return nil, err
	}
	var evt CallbackEvent
	if err := json.Unmarshal(body, &evt); err != nil {
		return nil, err
	}
	return &evt, nil
}

// VerifyRequest is a convenience that reads the timestamp + signature
// headers from an *http.Request and verifies the body. The caller is
// responsible for having read the body separately (e.g.
// `body, _ := io.ReadAll(r.Body)`) — *http.Request bodies are
// one-shot, so the SDK does not consume r.Body for you.
//
// Example:
//
//	body, _ := io.ReadAll(r.Body)
//	evt, err := client.VerifyRequest(r, body, time.Time{}, 0)
//	if err != nil { http.Error(w, "bad signature", 401); return }
//	dispatchByType(evt.Type, evt.Data)
func (c *Client) VerifyRequest(r *http.Request, body []byte, now time.Time, maxSkew time.Duration) (*CallbackEvent, error) {
	return c.VerifyAndDecode(
		body,
		r.Header.Get(HeaderTimestamp),
		r.Header.Get(HeaderSignature),
		now,
		maxSkew,
	)
}
