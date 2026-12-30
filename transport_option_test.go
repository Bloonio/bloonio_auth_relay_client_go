package authrelay

import "testing"

// TestAllowInsecureHTTP checks the opt-in: it admits plain http for any
// host and still refuses every other scheme.
func TestAllowInsecureHTTP(t *testing.T) {
	cases := []struct {
		name    string
		baseURL string
		wantErr bool
	}{
		{"http remote host", "http://relay.example.com", false},
		{"http private address", "http://10.0.0.5:8080", false},
		{"https", "https://relay.example.com", false},
		{"ftp remote host", "ftp://relay.example.com", true},
		{"ftp localhost", "ftp://localhost", true},
		{"no scheme", "relay.example.com", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewClient(Settings{
				BaseURL:           tc.baseURL,
				TenantID:          "tnt_test",
				TenantSecret:      "sk_test",
				AllowInsecureHTTP: true,
			})
			if tc.wantErr && err == nil {
				t.Fatalf("NewClient(%q): got a client, want an error", tc.baseURL)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("NewClient(%q): %v", tc.baseURL, err)
			}
		})
	}
}
