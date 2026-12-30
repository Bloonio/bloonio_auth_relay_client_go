package authrelay

import "encoding/json"

// ValidationField is one row in the approval screen's display block.
// Maps to bloonio_auth_relay_client.core.types.schemas.ValidationField.
type ValidationField struct {
	Label    string   `json:"label"`
	Value    any      `json:"value"`
	DataType DataType `json:"data_type"`
	// Hidden suppresses rendering of this field in the user-visible
	// display block while still binding it into the cryptographic
	// digest the mobile app verifies on approval.
	Hidden bool `json:"hidden,omitempty"`
}

// DisplayBlock is the structured content shown to the user on the
// approval prompt. The mobile renderer reads `Fields` to lay out rows;
// `Title` is the bold lead line; `Summary` is the optional secondary
// caption.
type DisplayBlock struct {
	Title   string            `json:"title"`
	Summary string            `json:"summary,omitempty"`
	Fields  []ValidationField `json:"fields"`
}

// QRInitiateResult is the relay's response to POST /qr-login/initiate.
// Hand the QrCodeStr to your sign-in page to render; keep PollToken on
// the server and short-poll /qr-login/poll with it.
type QRInitiateResult struct {
	SessionID   string `json:"session_id"`
	PollToken   string `json:"poll_token"`
	QRPayload   string `json:"qr_payload"`
	QRCodeStr   string `json:"qr_code_str"` // base64 PNG
	Signature   string `json:"signature"`
	ExpiresAt   string `json:"expires_at"`     // ISO-8601
	ExpiresAtTs int64  `json:"expires_at_ts"`  // epoch seconds
	ExpiresIn   int    `json:"expires_in"`     // seconds remaining
}

// QRPollResult is the SDK-side wrapper around /qr-login/poll. Status
// carries the HTTP status (200 or 410). Data is nil on 410 (session
// expired / consumed / bad token — drop and regenerate). Otherwise
// State is one of pending / scanned / approved. On approved,
// RelayUserLinkedID names the person who approved and TenantSysUserID,
// when set, the account they chose on the phone. The relay returns no
// tokens on a poll: your backend opens its own session.
type QRPollResult struct {
	Status int             `json:"-"`
	State  QRPollState     `json:"status"`
	Raw    json.RawMessage `json:"-"` // full payload for fields not on the typed surface

	// Populated only when State == QRPollApproved. A relay poll sets
	// RelayUserLinkedID and, when an account was chosen on the phone,
	// TenantSysUserID. It does not set the token, expiry and
	// fingerprint fields, which are kept so existing code compiles.
	AccessToken         string `json:"access_token,omitempty"`
	RefreshToken        string `json:"refresh_token,omitempty"`
	RelayUserLinkedID   string `json:"relay_user_linked_id,omitempty"`
	ExpiresAt           string `json:"expires_at,omitempty"`
	SessionFingerprint  string `json:"session_fingerprint,omitempty"`
	// TenantSysUserID is your own id of the account chosen on the
	// phone. Empty when no account was chosen there.
	TenantSysUserID string `json:"tenant_sys_user_id,omitempty"`
}

// PasskeyItem is one row in the user's enrolled passkey list. Returned
// by /webauthn/fetch/passkeys.
type PasskeyItem struct {
	PasskeyID    string `json:"passkey_id"`
	Nickname     string `json:"nickname,omitempty"`
	CreatedAt    string `json:"created_at"`
	LastUsedAt   string `json:"last_used_at,omitempty"`
	Transport    string `json:"transport,omitempty"`
	CredentialID string `json:"credential_id,omitempty"`
}

// PasskeyListResult is the response of /webauthn/fetch/passkeys. The
// relay scopes the list by both relay_user_linked_id AND the tenant's
// own rp_id, so callers only ever see passkeys enrolled at this
// tenant for this user.
type PasskeyListResult struct {
	Items []PasskeyItem `json:"items"`
	Count int           `json:"count"`
}

// WebauthnOptions wraps the relay's options payload for register/options
// and authenticate/options. The shape of `Options` follows the WebAuthn
// spec — pass it through to the browser verbatim. SessionID is the key
// you echo back on the verify call.
type WebauthnOptions struct {
	SessionID string          `json:"session_id"`
	Options   json.RawMessage `json:"options"`
}

// WebauthnVerifyResult is the response shape of the register/verify and
// authenticate/verify endpoints. On `authenticate/verify` the LOGIN
// bundle is populated; on `register/verify` only PasskeyID + Created
// are set.
type WebauthnVerifyResult struct {
	PasskeyID  string          `json:"passkey_id,omitempty"`
	Nickname   string          `json:"nickname,omitempty"`
	Created    bool            `json:"created,omitempty"`
	LoginBundle json.RawMessage `json:"login,omitempty"` // present on authenticate/verify
	Raw        json.RawMessage `json:"-"`
}
