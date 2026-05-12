package authrelay

import (
	"encoding/json"
	"errors"
	"fmt"
)

// Error is the structured error returned for every non-2xx response from
// the relay. The HTTP status code is preserved so callers can dispatch on
// it (412 = tenant misconfigured, 429 = rate-limited, 503 = upstream
// unavailable, etc.).
type Error struct {
	// StatusCode is the HTTP status the relay returned.
	StatusCode int
	// Message is the human-readable error string. The relay wraps
	// upstream errors in its CustomJSONResponse envelope and surfaces
	// `message` (preferred) or `detail` (fallback).
	Message string
	// Body is the raw response body as the relay sent it. Inspect for
	// extra structured fields that aren't on the typed surface.
	Body json.RawMessage
}

// Error implements the error interface.
func (e *Error) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("authrelay: relay returned status %d", e.StatusCode)
	}
	return fmt.Sprintf("authrelay: relay returned status %d: %s", e.StatusCode, e.Message)
}

// AsRelayError unwraps any error chain looking for a *Error and returns
// it if found. Returns nil if the chain does not contain one (i.e. the
// error came from the transport, JSON decoding, context, etc., not from
// the relay itself).
func AsRelayError(err error) *Error {
	var re *Error
	if errors.As(err, &re) {
		return re
	}
	return nil
}
