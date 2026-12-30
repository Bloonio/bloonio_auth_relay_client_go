package authrelay

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const outcomeTestSecret = "sk_outcome_test"

// Outcome bodies in the wire form: compact JSON, keys sorted.
const (
	approvedOutcomeBody = `{"decided_at":"2026-05-12T11:03:14Z","decided_by_relay_user_linked_id":"ru_1","decision":"approved","event_id":"evt_1","on_validate_data":{"order_id":"o_1"},"outcome_signature":"osig_1"}`
	rejectedOutcomeBody = `{"decided_at":"2026-05-12T11:03:14Z","decided_by_relay_user_linked_id":"ru_1","decision":"rejected","event_id":"evt_1","on_reject_data":{"order_id":"o_1"},"outcome_signature":"osig_1"}`
)

var outcomeTestNow = time.UnixMilli(1_700_000_000_000)

// outcomeClient returns a client whose clock is frozen at outcomeTestNow.
func outcomeClient(t *testing.T) *Client {
	t.Helper()
	c, err := NewClient(Settings{
		BaseURL:      "https://relay.example.com",
		TenantID:     "tnt_test",
		TenantSecret: outcomeTestSecret,
		Clock:        func() time.Time { return outcomeTestNow },
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

// outcomeRequest builds the callback request for body, signed with
// secret at signedAt.
func outcomeRequest(path, body, secret string, signedAt time.Time) *http.Request {
	ts, sig := Sign(secret, []byte(body), signedAt)
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.Header.Set(HeaderTenantID, "tnt_test")
	r.Header.Set(HeaderTimestamp, ts)
	r.Header.Set(HeaderSignature, sig)
	return r
}

// TestVerifyOutcomeDecodes checks that each outcome is accepted on its
// own route and that every field of the body is decoded.
func TestVerifyOutcomeDecodes(t *testing.T) {
	c := outcomeClient(t)

	r := outcomeRequest("/sudo-validated", approvedOutcomeBody, outcomeTestSecret, outcomeTestNow)
	evt, err := c.VerifyOutcome(r, []byte(approvedOutcomeBody), OutcomeApproved)
	if err != nil {
		t.Fatalf("approved outcome on the validated route: %v", err)
	}
	if evt.EventID != "evt_1" || evt.Decision != OutcomeApproved ||
		evt.DecidedAt != "2026-05-12T11:03:14Z" || evt.DecidedByRelayUserLinkedID != "ru_1" ||
		evt.OutcomeSignature != "osig_1" {
		t.Errorf("decoded approved outcome: %+v", evt)
	}
	if string(evt.OnValidateData) != `{"order_id":"o_1"}` || len(evt.OnRejectData) != 0 {
		t.Errorf("approved outcome data: validate=%s reject=%s", evt.OnValidateData, evt.OnRejectData)
	}

	r = outcomeRequest("/sudo-rejected", rejectedOutcomeBody, outcomeTestSecret, outcomeTestNow)
	evt, err = c.VerifyOutcome(r, []byte(rejectedOutcomeBody), OutcomeRejected)
	if err != nil {
		t.Fatalf("rejected outcome on the rejected route: %v", err)
	}
	if evt.Decision != OutcomeRejected || evt.EventID != "evt_1" {
		t.Errorf("decoded rejected outcome: %+v", evt)
	}
	if string(evt.OnRejectData) != `{"order_id":"o_1"}` || len(evt.OnValidateData) != 0 {
		t.Errorf("rejected outcome data: validate=%s reject=%s", evt.OnValidateData, evt.OnRejectData)
	}
}

// TestVerifyOutcomeRejectsWrongDecision checks that a correctly signed
// outcome is refused on a route that expects the other decision, and
// that no event is returned to act on.
func TestVerifyOutcomeRejectsWrongDecision(t *testing.T) {
	c := outcomeClient(t)

	cases := []struct {
		name   string
		body   string
		expect OutcomeDecision
	}{
		{"rejected outcome on the validated route", rejectedOutcomeBody, OutcomeApproved},
		{"approved outcome on the rejected route", approvedOutcomeBody, OutcomeRejected},
		{"no decision in the body", `{"event_id":"evt_1","outcome_signature":"osig_1"}`, OutcomeApproved},
		{"empty decision", `{"decision":"","event_id":"evt_1"}`, OutcomeApproved},
		{"decision in another case", `{"decision":"APPROVED","event_id":"evt_1"}`, OutcomeApproved},
		{"decision with padding", `{"decision":" approved","event_id":"evt_1"}`, OutcomeApproved},
		{"decision of another type", `{"decision":true,"event_id":"evt_1"}`, OutcomeApproved},
		{"unknown decision", `{"decision":"expired","event_id":"evt_1"}`, OutcomeRejected},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := outcomeRequest("/sudo-callback", tc.body, outcomeTestSecret, outcomeTestNow)
			evt, err := c.VerifyOutcome(r, []byte(tc.body), tc.expect)
			if evt != nil {
				t.Errorf("got an event to act on: %+v", evt)
			}
			if err == nil {
				t.Fatalf("got nil error, want a refusal")
			}
			if errors.Is(err, ErrVerifyFailed) || errors.Is(err, ErrVerifyStale) {
				t.Errorf("got %v: the signature is valid, the refusal must come from the decision", err)
			}
		})
	}

	// The two cross-route cases carry the sentinel callers match on.
	r := outcomeRequest("/sudo-validated", rejectedOutcomeBody, outcomeTestSecret, outcomeTestNow)
	if _, err := c.VerifyOutcome(r, []byte(rejectedOutcomeBody), OutcomeApproved); !errors.Is(err, ErrOutcomeDecision) {
		t.Errorf("rejected outcome on the validated route: got %v, want ErrOutcomeDecision", err)
	}
}

// TestVerifyOutcomeRequiresKnownExpectation checks that the expected
// decision must be one of the two constants: an empty or unknown value
// never matches, even when the body carries the same value.
func TestVerifyOutcomeRequiresKnownExpectation(t *testing.T) {
	c := outcomeClient(t)

	cases := []struct {
		name   string
		body   string
		expect OutcomeDecision
	}{
		{"empty expectation, body without decision", `{"event_id":"evt_1"}`, ""},
		{"empty expectation, approved body", approvedOutcomeBody, ""},
		{"unknown expectation, same value in the body", `{"decision":"expired","event_id":"evt_1"}`, "expired"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := outcomeRequest("/sudo-callback", tc.body, outcomeTestSecret, outcomeTestNow)
			evt, err := c.VerifyOutcome(r, []byte(tc.body), tc.expect)
			if err == nil || evt != nil {
				t.Fatalf("got (%+v, %v), want an error and no event", evt, err)
			}
		})
	}
}

// TestVerifyOutcomeChecksSignatureAndWindow checks that the signature
// and timestamp rules are the ones of the existing callback helper.
func TestVerifyOutcomeChecksSignatureAndWindow(t *testing.T) {
	c := outcomeClient(t)
	body := approvedOutcomeBody

	// Body changed after signing: a rejected body under the approved
	// body's signature.
	r := outcomeRequest("/sudo-validated", rejectedOutcomeBody, outcomeTestSecret, outcomeTestNow)
	if _, err := c.VerifyOutcome(r, []byte(body), OutcomeApproved); !errors.Is(err, ErrVerifyFailed) {
		t.Errorf("tampered body: got %v, want ErrVerifyFailed", err)
	}

	// Signed with another secret.
	r = outcomeRequest("/sudo-validated", body, "sk_other", outcomeTestNow)
	if _, err := c.VerifyOutcome(r, []byte(body), OutcomeApproved); !errors.Is(err, ErrVerifyFailed) {
		t.Errorf("wrong secret: got %v, want ErrVerifyFailed", err)
	}

	// Signed outside the window, in the past and in the future.
	for _, signedAt := range []time.Time{
		outcomeTestNow.Add(-DefaultMaxSkew - time.Second),
		outcomeTestNow.Add(DefaultMaxSkew + time.Second),
	} {
		r = outcomeRequest("/sudo-validated", body, outcomeTestSecret, signedAt)
		if _, err := c.VerifyOutcome(r, []byte(body), OutcomeApproved); !errors.Is(err, ErrVerifyStale) {
			t.Errorf("signed at %v: got %v, want ErrVerifyStale", signedAt, err)
		}
	}

	// Signed just inside the window.
	r = outcomeRequest("/sudo-validated", body, outcomeTestSecret, outcomeTestNow.Add(-DefaultMaxSkew+time.Second))
	if _, err := c.VerifyOutcome(r, []byte(body), OutcomeApproved); err != nil {
		t.Errorf("signed inside the window: %v", err)
	}

	// No signature headers.
	r = httptest.NewRequest(http.MethodPost, "/sudo-validated", strings.NewReader(body))
	if evt, err := c.VerifyOutcome(r, []byte(body), OutcomeApproved); err == nil || evt != nil {
		t.Errorf("missing headers: got (%+v, %v), want an error and no event", evt, err)
	}
}

// TestVerifyOutcomeRequiresEventID checks that an outcome that cannot
// be matched to a dispatched event is refused.
func TestVerifyOutcomeRequiresEventID(t *testing.T) {
	c := outcomeClient(t)

	for _, body := range []string{
		`{"decision":"approved","outcome_signature":"osig_1"}`,
		`{"decision":"approved","event_id":null}`,
		`{"decision":"approved","event_id":""}`,
	} {
		r := outcomeRequest("/sudo-validated", body, outcomeTestSecret, outcomeTestNow)
		if evt, err := c.VerifyOutcome(r, []byte(body), OutcomeApproved); err == nil || evt != nil {
			t.Errorf("body %s: got (%+v, %v), want an error and no event", body, evt, err)
		}
	}

	// A signed body that is not a JSON object.
	body := `["approved"]`
	r := outcomeRequest("/sudo-validated", body, outcomeTestSecret, outcomeTestNow)
	if evt, err := c.VerifyOutcome(r, []byte(body), OutcomeApproved); err == nil || evt != nil {
		t.Errorf("non-object body: got (%+v, %v), want an error and no event", evt, err)
	}
}

// TestVerifyAndDecodeOutcome drives the header-free variant with an
// explicit clock and window.
func TestVerifyAndDecodeOutcome(t *testing.T) {
	c := outcomeClient(t)
	body := []byte(rejectedOutcomeBody)
	ts, sig := Sign(outcomeTestSecret, body, outcomeTestNow)

	evt, err := c.VerifyAndDecodeOutcome(body, ts, sig, OutcomeRejected, outcomeTestNow, 0)
	if err != nil {
		t.Fatalf("VerifyAndDecodeOutcome: %v", err)
	}
	if evt.Decision != OutcomeRejected || evt.EventID != "evt_1" {
		t.Errorf("decoded outcome: %+v", evt)
	}

	if _, err := c.VerifyAndDecodeOutcome(body, ts, sig, OutcomeApproved, outcomeTestNow, 0); !errors.Is(err, ErrOutcomeDecision) {
		t.Errorf("wrong route: got %v, want ErrOutcomeDecision", err)
	}
	if _, err := c.VerifyAndDecodeOutcome(body, ts, sig, OutcomeRejected, outcomeTestNow.Add(time.Hour), 0); !errors.Is(err, ErrVerifyStale) {
		t.Errorf("an hour later: got %v, want ErrVerifyStale", err)
	}
}
