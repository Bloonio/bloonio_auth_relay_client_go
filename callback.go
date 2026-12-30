package authrelay

import (
	"encoding/json"
	"errors"
	"fmt"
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
//
// For approval outcomes use VerifyOutcome: their body carries a
// decision that CallbackEvent does not decode.
func (c *Client) VerifyRequest(r *http.Request, body []byte, now time.Time, maxSkew time.Duration) (*CallbackEvent, error) {
	return c.VerifyAndDecode(
		body,
		r.Header.Get(HeaderTimestamp),
		r.Header.Get(HeaderSignature),
		now,
		maxSkew,
	)
}

// OutcomeEvent is the body of an approval outcome callback: the POST
// the relay sends to the validate or the reject callback URL of a
// dispatched approval once it is decided.
type OutcomeEvent struct {
	// EventID is the event_id returned when the approval was dispatched.
	EventID string `json:"event_id"`
	// Decision is OutcomeApproved or OutcomeRejected.
	Decision OutcomeDecision `json:"decision"`
	// DecidedAt is the ISO-8601 instant of the decision.
	DecidedAt string `json:"decided_at"`
	// DecidedByRelayUserLinkedID identifies who decided. May be empty.
	DecidedByRelayUserLinkedID string `json:"decided_by_relay_user_linked_id"`
	OutcomeSignature           string `json:"outcome_signature"`
	// OnValidateData is present on an approved outcome, OnRejectData on
	// a rejected one. Either may be JSON null.
	OnValidateData json.RawMessage `json:"on_validate_data,omitempty"`
	OnRejectData   json.RawMessage `json:"on_reject_data,omitempty"`
}

// ErrOutcomeDecision is returned by VerifyOutcome when a correctly
// signed outcome does not carry the decision the receiving route
// expects. Answer with a 4xx and do not act on the callback.
var ErrOutcomeDecision = errors.New("authrelay: outcome decision is not the one this route expects")

// VerifyAndDecodeOutcome validates the signature and timestamp of an
// approval outcome body exactly as VerifyAndDecode does, decodes it,
// and requires its decision to equal expectDecision.
//
// Both callback URLs receive bodies signed the same way, so the
// decision in the body is what tells an approval from a rejection.
// Pass OutcomeApproved on the route that carries out the approved
// action and OutcomeRejected on the route that cancels it; any other
// expectDecision is an error.
//
// Returns ErrVerifyStale or ErrVerifyFailed when the signature/age
// check fails, ErrOutcomeDecision when the decision is not the
// expected one, or an error when the body is malformed or has no
// event_id. The event is nil whenever the error is non-nil.
func (c *Client) VerifyAndDecodeOutcome(body []byte, timestamp, signature string, expectDecision OutcomeDecision, now time.Time, maxSkew time.Duration) (*OutcomeEvent, error) {
	if expectDecision != OutcomeApproved && expectDecision != OutcomeRejected {
		return nil, fmt.Errorf("authrelay: expectDecision must be OutcomeApproved or OutcomeRejected, got %q", expectDecision)
	}
	if err := Verify(c.tenantSecret, body, timestamp, signature, now, maxSkew); err != nil {
		return nil, err
	}
	var evt OutcomeEvent
	if err := json.Unmarshal(body, &evt); err != nil {
		return nil, fmt.Errorf("authrelay: decode outcome: %w", err)
	}
	if evt.Decision != expectDecision {
		return nil, fmt.Errorf("%w (got %q, want %q)", ErrOutcomeDecision, evt.Decision, expectDecision)
	}
	if evt.EventID == "" {
		return nil, errors.New("authrelay: outcome has no event_id")
	}
	return &evt, nil
}

// VerifyOutcome is the helper for an approval outcome handler. It
// reads the timestamp + signature headers from r, verifies body with
// the client's clock and DefaultMaxSkew, and requires the decision to
// equal expectDecision. As with VerifyRequest, the caller reads the
// body.
//
// Example:
//
//	// route registered as the validate callback URL
//	body, _ := io.ReadAll(r.Body)
//	evt, err := client.VerifyOutcome(r, body, authrelay.OutcomeApproved)
//	if err != nil { http.Error(w, "refused", 401); return }
//	markValidated(evt.EventID)
func (c *Client) VerifyOutcome(r *http.Request, body []byte, expectDecision OutcomeDecision) (*OutcomeEvent, error) {
	return c.VerifyAndDecodeOutcome(
		body,
		r.Header.Get(HeaderTimestamp),
		r.Header.Get(HeaderSignature),
		expectDecision,
		c.clock(),
		0,
	)
}
