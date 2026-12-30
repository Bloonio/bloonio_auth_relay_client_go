package authrelay

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// qrPollServer answers /qr-login/poll with data wrapped in the
// response envelope and checks how the SDK sent the poll.
func qrPollServer(t *testing.T, data string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/relay/qr-login/poll" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		if got := r.URL.Query().Get("session_id"); got != "qrs_abcdefghij" {
			t.Errorf("session_id: got %q", got)
		}
		if got := r.Header.Get(HeaderQRPollToken); got != "pt_dummy" {
			t.Errorf("poll token header: got %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"status_code":200,"message":"ok","data":` + data + `}`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func pollOnce(t *testing.T, srv *httptest.Server) *QRPollResult {
	t.Helper()
	c, err := NewClient(Settings{BaseURL: srv.URL, TenantID: "tnt_test", TenantSecret: "sk_test"})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	out, err := c.QRPoll(context.Background(), QRPollInput{SessionID: "qrs_abcdefghij", PollToken: "pt_dummy"})
	if err != nil {
		t.Fatalf("QRPoll: %v", err)
	}
	return out
}

// TestQRPollApprovedCarriesChosenAccount checks that an approved poll
// exposes who approved and which account was chosen on the phone.
func TestQRPollApprovedCarriesChosenAccount(t *testing.T) {
	srv := qrPollServer(t, `{"status":"approved","relay_user_linked_id":"ru_1","tenant_sys_user_id":"acct_42"}`)
	out := pollOnce(t, srv)

	if out.Status != http.StatusOK || out.State != QRPollApproved {
		t.Fatalf("status %d state %q, want 200 approved", out.Status, out.State)
	}
	if out.RelayUserLinkedID != "ru_1" {
		t.Errorf("RelayUserLinkedID: got %q want %q", out.RelayUserLinkedID, "ru_1")
	}
	if out.TenantSysUserID != "acct_42" {
		t.Errorf("TenantSysUserID: got %q want %q", out.TenantSysUserID, "acct_42")
	}
}

// TestQRPollApprovedWithoutChosenAccount checks that the field stays
// empty when no account was chosen, and while the session is pending.
func TestQRPollApprovedWithoutChosenAccount(t *testing.T) {
	out := pollOnce(t, qrPollServer(t, `{"status":"approved","relay_user_linked_id":"ru_1"}`))
	if out.State != QRPollApproved || out.RelayUserLinkedID != "ru_1" {
		t.Errorf("approved poll: %+v", out)
	}
	if out.TenantSysUserID != "" {
		t.Errorf("TenantSysUserID: got %q, want empty", out.TenantSysUserID)
	}

	out = pollOnce(t, qrPollServer(t, `{"status":"pending"}`))
	if out.State != QRPollPending || out.TenantSysUserID != "" || out.RelayUserLinkedID != "" {
		t.Errorf("pending poll: %+v", out)
	}
}
