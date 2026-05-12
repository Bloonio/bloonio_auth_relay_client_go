package authrelay

import (
	"context"
	"encoding/json"
	"errors"
)

// SendAuthChallengeInput is the request shape for SendAuthChallenge.
// Maps to the relay's `/send/auth-challenge` body. v1 ships with
// ValidationMode = SingleActor only; the other modes have data-model
// support but the dispatcher rejects them on the relay side.
type SendAuthChallengeInput struct {
	UserSocketHash string         `json:"user_socket_hash"`
	InstructionID  string         `json:"instruction_id"`
	CustomType     SudoActionType `json:"custom_type"`
	ExpectedAction string         `json:"expected_action"`
	BackendURL     string         `json:"backend_url"`
	// TTLSeconds bounds how long the user has to approve. Defaults to
	// 180s server-side when zero. Pass an explicit value to override.
	TTLSeconds int `json:"ttl_seconds"`
	// Description and Display are mutually optional but exactly one of
	// them is usually set: prefer Display for new code (structured
	// renderable block), keep Description only for legacy text-only
	// surfaces. Numbers populates the goldenNumber UI when
	// CustomType = GoldenNumber.
	Description string         `json:"description,omitempty"`
	Display     *DisplayBlock  `json:"display,omitempty"`
	Numbers     []int          `json:"numbers,omitempty"`
	Mode        ValidationMode `json:"mode"`
}

// SendAuthChallenge dispatches a sudo approval challenge to the
// paired authenticator. Returns the relay's response verbatim — caller
// consumes whatever envelope fields are present (event_id, status,
// expires_at, …).
func (c *Client) SendAuthChallenge(ctx context.Context, in SendAuthChallengeInput) (json.RawMessage, error) {
	if in.Mode == "" {
		in.Mode = ValidationModeSingleActor
	}
	if in.Mode != ValidationModeSingleActor {
		return nil, errors.New("authrelay: ValidationMode is v2/v3 — not yet wired up on the relay")
	}
	if in.TTLSeconds == 0 {
		in.TTLSeconds = 180
	}
	var out json.RawMessage
	if err := c.post(ctx, "/send/auth-challenge", in, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// DispatchSudo is the tenant-broker validation primitive (Phase 2). The
// body is the tenant-built SudoDispatchRequest verbatim — caller
// assembles the validator lists, callback URLs, and TTL. The SDK
// signs HMAC #1 and posts.
func (c *Client) DispatchSudo(ctx context.Context, body any) (json.RawMessage, error) {
	var out json.RawMessage
	if err := c.post(ctx, "/sudo/dispatch", body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// SendSecurityAlertInput is the request shape for SendSecurityAlert.
// Distinct from SendAuthChallenge: this fans out a passive
// notification-tray row (no Approve/Deny prompt).
type SendSecurityAlertInput struct {
	UserSocketHash string            `json:"user_socket_hash"`
	Title          string            `json:"title"`
	Body           string            `json:"body"`
	Kind           SecurityAlertKind `json:"kind,omitempty"`
	NotificationID string            `json:"notification_id,omitempty"`
	// TTLSeconds defaults to 86_400 (24h) server-side when zero.
	TTLSeconds int `json:"ttl_seconds,omitempty"`
}

// SendSecurityAlert posts a passive informational push to the user's
// paired authenticator. Use for events the user should know about but
// doesn't need to act on (e.g. "new web sign-in approved").
func (c *Client) SendSecurityAlert(ctx context.Context, in SendSecurityAlertInput) (json.RawMessage, error) {
	if in.Kind == "" {
		in.Kind = AlertKindInfo
	}
	var out json.RawMessage
	if err := c.post(ctx, "/send/security-alert", in, &out); err != nil {
		return nil, err
	}
	return out, nil
}
