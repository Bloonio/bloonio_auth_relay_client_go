// Quickstart shows the minimum integration: provision a Client from
// env vars, mint a QR-login session, poll it once, and print the
// outcome. Run with:
//
//	BLOONIO_RELAY_BASE_URL=https://auth-relay.bloonio.com \
//	BLOONIO_RELAY_TENANT_ID=tnt_… \
//	BLOONIO_RELAY_TENANT_SECRET=sk_… \
//	go run ./examples/quickstart
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"time"

	authrelay "github.com/Bloonio/bloonio_auth_relay_client_go"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	client, err := authrelay.NewClient(authrelay.Settings{
		BaseURL:      mustEnv("BLOONIO_RELAY_BASE_URL"),
		TenantID:     mustEnv("BLOONIO_RELAY_TENANT_ID"),
		TenantSecret: mustEnv("BLOONIO_RELAY_TENANT_SECRET"),
	})
	if err != nil {
		log.Fatalf("init client: %v", err)
	}

	// Mint a QR-login session for a localhost dev browser.
	out, err := client.QRInitiate(ctx, authrelay.QRInitiateInput{
		BrowserOrigin: getenvOr("BROWSER_ORIGIN", "http://localhost:7014"),
	})
	if err != nil {
		log.Fatalf("qr-login initiate: %v", err)
	}
	fmt.Printf("session_id: %s\n", trunc(out.SessionID, 20))
	fmt.Printf("expires_in: %d seconds\n", out.ExpiresIn)
	fmt.Printf("qr_code_str length: %d bytes (base64 PNG)\n", len(out.QRCodeStr))

	// One poll — proves the chain. In a real app you'd loop until the
	// state moves to "approved" or the session expires.
	poll, err := client.QRPoll(ctx, authrelay.QRPollInput{
		SessionID: out.SessionID,
		PollToken: out.PollToken,
	})
	if err != nil {
		log.Fatalf("qr-login poll: %v", err)
	}
	switch {
	case poll.Status == 410:
		fmt.Println("poll status: expired (regenerate)")
	case poll.State == authrelay.QRPollApproved:
		fmt.Println("poll status: APPROVED — caller opens its own session for the linked account here")
	default:
		fmt.Printf("poll status: %s (keep polling at ~1.5s intervals)\n", poll.State)
	}
}

func mustEnv(name string) string {
	v := os.Getenv(name)
	if v == "" {
		log.Fatalf("required env var not set: %s", name)
	}
	return v
}

func getenvOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
