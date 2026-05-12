package authrelay

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"time"
)

// AuthHeaders are the three HTTP headers every signed call carries to the
// relay. They are also the headers the relay sets on its callback POSTs back
// to your tenant — so the same struct round-trips both directions.
type AuthHeaders struct {
	TenantID  string
	Timestamp string // milliseconds since the Unix epoch, decimal-encoded
	Signature string // lowercase hex(hmac_sha256(secret, ts + "." + sha256_hex(body)))
}

// HeaderMap renders the headers into the canonical wire form used by the
// relay middleware: X-Bloonio-Tenant-Id / X-Bloonio-Timestamp / X-Bloonio-Signature.
func (h AuthHeaders) HeaderMap() map[string]string {
	return map[string]string{
		HeaderTenantID:  h.TenantID,
		HeaderTimestamp: h.Timestamp,
		HeaderSignature: h.Signature,
	}
}

// Sign computes the timestamp + HMAC signature for a request body. Pass
// ts.IsZero() to take the current wall clock; otherwise the supplied
// instant is used (useful in tests).
func Sign(tenantSecret string, body []byte, ts time.Time) (timestamp, signature string) {
	if ts.IsZero() {
		ts = time.Now()
	}
	timestamp = strconv.FormatInt(ts.UnixMilli(), 10)
	bodyDigest := sha256.Sum256(body)
	bodyHex := hex.EncodeToString(bodyDigest[:])

	msg := timestamp + "." + bodyHex
	mac := hmac.New(sha256.New, []byte(tenantSecret))
	mac.Write([]byte(msg))
	signature = hex.EncodeToString(mac.Sum(nil))
	return timestamp, signature
}

// SignHeaders is a convenience that returns a fully populated AuthHeaders
// struct ready to attach to an outbound request.
func SignHeaders(tenantID, tenantSecret string, body []byte) AuthHeaders {
	ts, sig := Sign(tenantSecret, body, time.Time{})
	return AuthHeaders{
		TenantID:  tenantID,
		Timestamp: ts,
		Signature: sig,
	}
}

// ErrVerifyFailed is returned by Verify when the supplied signature does
// not match the body under the tenant secret. Treat it as a 401 / drop.
var ErrVerifyFailed = errors.New("authrelay: signature verification failed")

// ErrVerifyStale is returned by Verify when the supplied timestamp is
// outside the allowed skew window. Treat it as a 401 / replay-protection
// trip.
var ErrVerifyStale = errors.New("authrelay: timestamp outside skew window")

// DefaultMaxSkew is the maximum allowed clock drift between the signer
// and the verifier. The relay enforces the same window on its side.
const DefaultMaxSkew = 5 * time.Minute

// Verify is the inverse of Sign: given the raw body, timestamp string, and
// signature received in the headers, return nil if the signature is valid
// and the timestamp is within `maxSkew` of `now`. Pass maxSkew=0 to use
// DefaultMaxSkew. Pass now.IsZero() to use the wall clock.
//
// The check is constant-time on the signature comparison.
func Verify(tenantSecret string, body []byte, timestamp, signature string, now time.Time, maxSkew time.Duration) error {
	if maxSkew <= 0 {
		maxSkew = DefaultMaxSkew
	}
	if now.IsZero() {
		now = time.Now()
	}
	tsMs, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return ErrVerifyStale
	}
	delta := now.Sub(time.UnixMilli(tsMs))
	if delta < 0 {
		delta = -delta
	}
	if delta > maxSkew {
		return ErrVerifyStale
	}

	_, expected := Sign(tenantSecret, body, time.UnixMilli(tsMs))
	if !hmac.Equal([]byte(expected), []byte(signature)) {
		return ErrVerifyFailed
	}
	return nil
}
