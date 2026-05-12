package authrelay

import (
	"context"
	"encoding/json"
	"io"
	"net/url"
)

// QRInitiateInput is the request shape for QRInitiate.
type QRInitiateInput struct {
	// BrowserOrigin is the scheme://host[:port] the user's sign-in page
	// is served from. Must be present in the tenant's
	// qr_login_allowed_origins list (set during provisioning).
	BrowserOrigin string `json:"browser_origin"`
}

// QRInitiate mints a fresh QR-login session. Returns a base64 PNG of
// the QR plus the poll-token your backend keeps to short-poll on the
// user's behalf. The QR itself is opaque — render it as
// data:image/png;base64,<QrCodeStr> on the sign-in page.
func (c *Client) QRInitiate(ctx context.Context, in QRInitiateInput) (*QRInitiateResult, error) {
	var out QRInitiateResult
	if err := c.post(ctx, "/qr-login/initiate", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// QRPollInput is the request shape for QRPoll.
type QRPollInput struct {
	SessionID string
	PollToken string
}

// QRPoll short-polls a QR-login session. Returns the parsed result
// (200) or a Status==410 sentinel with nil Data when the session has
// expired / been consumed / a bad poll-token was supplied. Drop the
// session and regenerate on 410.
//
// Recommended cadence: 1.5–2.0s between polls. The session itself
// lives 180s by default.
func (c *Client) QRPoll(ctx context.Context, in QRPollInput) (*QRPollResult, error) {
	q := url.Values{}
	q.Set("session_id", in.SessionID)
	resp, err := c.send(ctx, "GET", "/qr-login/poll", q, nil, map[string]string{
		HeaderQRPollToken: in.PollToken,
	})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode == 410 {
		return &QRPollResult{Status: 410, Raw: raw}, nil
	}
	if resp.StatusCode >= 400 {
		return nil, relayErrorFrom(resp.StatusCode, raw)
	}

	// Unwrap envelope, then decode the data into QRPollResult.
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, err
	}
	data := env.Data
	if len(data) == 0 {
		data = raw
	}
	out := &QRPollResult{Status: resp.StatusCode, Raw: data}
	if err := json.Unmarshal(data, out); err != nil {
		return nil, err
	}
	return out, nil
}
