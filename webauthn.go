package authrelay

import (
	"context"
	"encoding/json"
)

// ── Enrollment ───────────────────────────────────────────────────────────

// WebauthnRegisterOptionsInput is the request shape for
// WebauthnRegisterOptions.
type WebauthnRegisterOptionsInput struct {
	// RelayUserLinkedID is the tenant-side stable identifier you
	// associate with the user. Opaque to the relay.
	RelayUserLinkedID string `json:"relay_user_linked_id"`
	// Username and DisplayName populate the WebAuthn user entity. The
	// authenticator surfaces these on the consent prompt.
	Username    string `json:"username"`
	DisplayName string `json:"display_name"`
	// BrowserOrigin must be in the tenant's webauthn_origins allowlist.
	BrowserOrigin string `json:"browser_origin"`
}

// WebauthnRegisterOptions starts a passkey enrollment ceremony.
// Forward the returned Options to navigator.credentials.create().
func (c *Client) WebauthnRegisterOptions(ctx context.Context, in WebauthnRegisterOptionsInput) (*WebauthnOptions, error) {
	var out WebauthnOptions
	if err := c.post(ctx, "/webauthn/register/options", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// WebauthnRegisterVerifyInput is the request shape for
// WebauthnRegisterVerify.
type WebauthnRegisterVerifyInput struct {
	// SessionID echoes the one returned by RegisterOptions.
	SessionID string `json:"session_id"`
	// Attestation is the encoded PublicKeyCredential from
	// navigator.credentials.create(). Pass through verbatim — the SDK
	// does not interpret the WebAuthn payload.
	Attestation json.RawMessage `json:"attestation"`
	BrowserOrigin string        `json:"browser_origin"`
	// Nickname is the user-supplied label for this credential. Optional.
	Nickname string `json:"nickname,omitempty"`
}

// WebauthnRegisterVerify completes a passkey enrollment ceremony.
// Returns a WebauthnVerifyResult; Created is true on success.
func (c *Client) WebauthnRegisterVerify(ctx context.Context, in WebauthnRegisterVerifyInput) (*WebauthnVerifyResult, error) {
	var out WebauthnVerifyResult
	if err := c.post(ctx, "/webauthn/register/verify", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ── Authentication ───────────────────────────────────────────────────────

// WebauthnAuthenticateOptionsInput is the request shape for
// WebauthnAuthenticateOptions. Omit RelayUserLinkedID to ask the
// browser for a discoverable credential (passwordless picker).
type WebauthnAuthenticateOptionsInput struct {
	BrowserOrigin     string `json:"browser_origin"`
	RelayUserLinkedID string `json:"relay_user_linked_id,omitempty"`
}

// WebauthnAuthenticateOptions starts a passkey sign-in ceremony.
// Forward the returned Options to navigator.credentials.get().
func (c *Client) WebauthnAuthenticateOptions(ctx context.Context, in WebauthnAuthenticateOptionsInput) (*WebauthnOptions, error) {
	var out WebauthnOptions
	if err := c.post(ctx, "/webauthn/authenticate/options", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// WebauthnAuthenticateVerifyInput is the request shape for
// WebauthnAuthenticateVerify.
type WebauthnAuthenticateVerifyInput struct {
	SessionID     string          `json:"session_id"`
	Assertion     json.RawMessage `json:"assertion"`
	BrowserOrigin string          `json:"browser_origin"`
}

// WebauthnAuthenticateVerify completes a passkey sign-in ceremony.
// On success the LoginBundle field of the result carries the LOGIN
// token shape — same as /auth/login on a password flow.
func (c *Client) WebauthnAuthenticateVerify(ctx context.Context, in WebauthnAuthenticateVerifyInput) (*WebauthnVerifyResult, error) {
	var out WebauthnVerifyResult
	if err := c.post(ctx, "/webauthn/authenticate/verify", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ── Management ───────────────────────────────────────────────────────────

// WebauthnFetchPasskeysInput is the request shape for
// WebauthnFetchPasskeys.
type WebauthnFetchPasskeysInput struct {
	RelayUserLinkedID string `json:"relay_user_linked_id"`
}

// WebauthnFetchPasskeys returns the user's enrolled passkeys for this
// tenant. Scoped by both relay_user_linked_id AND the tenant's own
// rp_id, so other tenants' credentials are never surfaced.
func (c *Client) WebauthnFetchPasskeys(ctx context.Context, in WebauthnFetchPasskeysInput) (*PasskeyListResult, error) {
	var out PasskeyListResult
	if err := c.post(ctx, "/webauthn/fetch/passkeys", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// WebauthnRenamePasskeyInput is the request shape for
// WebauthnRenamePasskey. Pass Nickname="" to clear the label.
type WebauthnRenamePasskeyInput struct {
	PasskeyID         string `json:"passkey_id"`
	RelayUserLinkedID string `json:"relay_user_linked_id"`
	Nickname          string `json:"nickname"`
}

// WebauthnRenamePasskey updates the user-supplied label on one of
// their passkeys.
func (c *Client) WebauthnRenamePasskey(ctx context.Context, in WebauthnRenamePasskeyInput) (*PasskeyItem, error) {
	var out PasskeyItem
	if err := c.post(ctx, "/webauthn/rename/passkey", in, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// WebauthnRevokePasskeyInput is the request shape for
// WebauthnRevokePasskey.
type WebauthnRevokePasskeyInput struct {
	PasskeyID         string `json:"passkey_id"`
	RelayUserLinkedID string `json:"relay_user_linked_id"`
}

// WebauthnRevokePasskey deletes one of the user's enrolled passkeys.
// Idempotent — revoking a non-existent passkey returns success.
func (c *Client) WebauthnRevokePasskey(ctx context.Context, in WebauthnRevokePasskeyInput) error {
	return c.post(ctx, "/webauthn/revoke/passkey", in, nil)
}
