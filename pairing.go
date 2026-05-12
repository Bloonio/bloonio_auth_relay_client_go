package authrelay

import (
	"context"
	"encoding/json"
	"errors"
)

// PreparePairingInput is the request shape for PreparePairing. At
// least one of UserEmail or UserPhone must be set — the authenticator
// app uses whichever is supplied as the seed identity for the device
// pairing.
type PreparePairingInput struct {
	UserSocketHash string `json:"user_socket_hash"`
	BackendUserID  string `json:"backend_user_id"`
	DisplayName    string `json:"display_name"`
	UserEmail      string `json:"user_email,omitempty"`
	UserPhone      string `json:"user_phone,omitempty"`
	FirstName      string `json:"first_name,omitempty"`
	LastName       string `json:"last_name,omitempty"`
	DisplayLogoURL string `json:"display_logo_url,omitempty"`
}

// PreparePairing tells the relay that a backend user is about to
// initiate a pairing flow. Returns the auth_api response verbatim
// (PairingTicket, QR payload, etc.) as a json.RawMessage — pass it
// through to your sign-in page or proxy it to the authenticator app.
func (c *Client) PreparePairing(ctx context.Context, in PreparePairingInput) (json.RawMessage, error) {
	if in.UserEmail == "" && in.UserPhone == "" {
		return nil, errors.New("authrelay: PreparePairingInput.UserEmail or .UserPhone is required")
	}
	var out json.RawMessage
	if err := c.post(ctx, "/prepare-pairing", in, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// RevokePairingInput is the request shape for RevokePairing.
type RevokePairingInput struct {
	UserSocketHash string `json:"user_socket_hash"`
}

// RevokePairing unpairs the authenticator from the user's account on
// the relay side. Used on logout / device wipe / admin revoke. Returns
// (true, nil) on success, (false, nil) when there was no pairing to
// revoke, or (false, *Error) on any other failure.
func (c *Client) RevokePairing(ctx context.Context, in RevokePairingInput) (bool, error) {
	err := c.post(ctx, "/revoke-pairing", in, nil)
	if err == nil {
		return true, nil
	}
	if re := AsRelayError(err); re != nil && re.StatusCode == 404 {
		return false, nil
	}
	return false, err
}

// DispatchPairInitiateInput is the request shape for
// DispatchPairInitiate. CallbackURLBase is optional — when supplied,
// the relay stamps it on the tenant doc as `callback_urls` so
// subsequent pairing-completed events land at the right tenant URL.
type DispatchPairInitiateInput struct {
	CallbackURLBase string `json:"callback_url_base,omitempty"`
}

// DispatchPairInitiate requests a fresh pairing QR for the
// tenant-broker pairing flow (Phase 2.5). Returns the relay response
// verbatim — typically:
//
//	{ "qr_code_str": "bloonio://pair?qr=...",
//	  "expires_in": 300,
//	  "issuer":     "Bloonio Auth" }
//
// Proxy the response into your own /auth/syc-auth-config response so
// the existing Angular pairing UI keeps working unchanged.
func (c *Client) DispatchPairInitiate(ctx context.Context, in DispatchPairInitiateInput) (json.RawMessage, error) {
	var out json.RawMessage
	if err := c.post(ctx, "/pair/initiate", in, &out); err != nil {
		return nil, err
	}
	return out, nil
}
