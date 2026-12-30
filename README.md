# bloonio-auth-relay-client-go

Go SDK for the [bloonio_auth](https://auth.bloonio.com) relay
(`auth-relay.bloonio.com`).

Add passwordless sign-in, per-tenant passkeys, push-based sudo
approval, and signed webhook delivery to any Go backend in under
twenty lines. Wraps the relay's HMAC-signed HTTP surface as typed
methods. **Zero third-party dependencies** — only the Go standard
library.

> Mirrors the Python SDK
> [`bloonio_auth_relay_client`](https://pypi.org/project/bloonio-auth-relay-client/)
> wire-for-wire. Bodies signed in either SDK verify symmetrically on
> the other.

## Install

```bash
go get github.com/Bloonio/bloonio_auth_relay_client_go
```

Requires Go 1.22+.

## Quick start

```go
package main

import (
    "context"
    "fmt"
    "log"

    authrelay "github.com/Bloonio/bloonio_auth_relay_client_go"
)

func main() {
    client, err := authrelay.NewClient(authrelay.Settings{
        BaseURL:      "https://auth-relay.bloonio.com",
        TenantID:     "tnt_…",
        TenantSecret: "sk_…",
    })
    if err != nil {
        log.Fatal(err)
    }

    out, err := client.QRInitiate(context.Background(), authrelay.QRInitiateInput{
        BrowserOrigin: "http://localhost:7014",
    })
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println("session_id:", out.SessionID)
}
```

Run the full end-to-end example:

```bash
BLOONIO_RELAY_BASE_URL=https://auth-relay.bloonio.com \
BLOONIO_RELAY_TENANT_ID=tnt_… \
BLOONIO_RELAY_TENANT_SECRET=sk_… \
go run ./examples/quickstart
```

## What's covered

| Surface | Method |
| --- | --- |
| QR-login | `QRInitiate`, `QRPoll` |
| Passkey enrollment | `WebauthnRegisterOptions`, `WebauthnRegisterVerify` |
| Passkey sign-in | `WebauthnAuthenticateOptions`, `WebauthnAuthenticateVerify` |
| Passkey management | `WebauthnFetchPasskeys`, `WebauthnRenamePasskey`, `WebauthnRevokePasskey` |
| Pairing (consumer authenticator) | `PreparePairing`, `RevokePairing`, `DispatchPairInitiate` |
| Sudo approval push | `SendAuthChallenge`, `DispatchSudo` |
| Passive notification push | `SendSecurityAlert` |
| Approval outcome verification | `VerifyOutcome`, `VerifyAndDecodeOutcome` |
| Webhook verification | `VerifyRequest`, `VerifyAndDecode` |

Every method takes a `context.Context` first arg and returns
`(*Result, error)`. The `*Error` type carries the relay's
`StatusCode`, `Message`, and raw `Body`; use `authrelay.AsRelayError`
to extract it from any error chain.

## Settings

`authrelay.Settings` is the single config struct. Required fields:

```go
authrelay.Settings{
    BaseURL:      "https://auth-relay.bloonio.com",
    TenantID:     "tnt_…",   // from the console
    TenantSecret: "sk_…",    // from the console; shown once on provision
}
```

Optional fields:

| Field | Default | When to set it |
| --- | --- | --- |
| `PathPrefix` | `/api/v1/relay` | Custom relay deployment |
| `AllowInsecureHTTP` | `false` | Relay reached over plain http on a private network you trust |
| `HTTPClient` | fresh `*http.Client`, redirects off | Share connection pools / add tracing |
| `RequestTimeout` | 10s | Override default per-call timeout |
| `UserAgent` | `bloonio-auth-relay-client-go/<v>` | Identify your service to the relay |
| `Clock` | `time.Now` | Inject a fixed clock in tests |

The client is safe for concurrent use across goroutines.

### Transport

- `BaseURL` must be `https`. Plain `http` is accepted only for
  `localhost`, `127.0.0.1` and `::1`, or for any host when
  `AllowInsecureHTTP` is set. No other scheme is accepted.
- The default client does not follow redirects: a 3xx comes back as
  `*Error`. A client you pass in `HTTPClient` is used as is, so set its
  `CheckRedirect` to return `http.ErrUseLastResponse`; otherwise it
  follows redirects and re-sends the signature and poll-token headers
  to the redirect target.
- At most 1 MiB of a response body is read. A larger response fails
  with `authrelay.ErrResponseTooLarge`.

## QR-login

Two-call flow: mint, then short-poll until the user approves on
their phone.

```go
// 1. mint
out, err := client.QRInitiate(ctx, authrelay.QRInitiateInput{
    BrowserOrigin: "http://localhost:7014",
})
if err != nil { return err }

// hand `out.QRCodeStr` to your sign-in page:
//   data:image/png;base64,<QrCodeStr>

// 2. poll (loop on your side at ~1.5s intervals until approved/410)
poll, err := client.QRPoll(ctx, authrelay.QRPollInput{
    SessionID: out.SessionID,
    PollToken: out.PollToken,
})
switch {
case poll.Status == 410:
    // session expired or bad token — regenerate
case poll.State == authrelay.QRPollApproved:
    // poll.RelayUserLinkedID: the person who approved
    // poll.TenantSysUserID:   the account they chose on the phone, if any
}
```

An approved poll returns no access or refresh token: your backend
opens its own session. Before it does, on the server:

1. Look up your own active accounts linked to `poll.RelayUserLinkedID`.
2. If `poll.TenantSysUserID` is set, keep only the account with that id.
3. Open the session only if exactly one account is left. Refuse when
   there is none; when there are several, no account was chosen on the
   phone, so ask the user to scan again.

Open the session from the result of your own `QRPoll` call, never from
a status the browser reports.

## Passkey enrollment

```go
opts, err := client.WebauthnRegisterOptions(ctx, authrelay.WebauthnRegisterOptionsInput{
    RelayUserLinkedID: "ru_…",
    Username:          "alice@example.com",
    DisplayName:       "Alice Laurent",
    BrowserOrigin:     "https://app.example.com",
})
// hand `opts.Options` to the browser; navigator.credentials.create()
// returns the attestation:

result, err := client.WebauthnRegisterVerify(ctx, authrelay.WebauthnRegisterVerifyInput{
    SessionID:     opts.SessionID,
    Attestation:   attestationBytes, // from the browser
    BrowserOrigin: "https://app.example.com",
    Nickname:      "MacBook Pro",
})
// result.PasskeyID is the new credential's stable ID
```

## Webhook verification

Callbacks the relay delivers to your tenant are signed the same way
as your outbound calls, with your tenant_secret. The SDK's verifier
is constant-time and enforces a 5-minute skew window by default.

### Approval outcomes

A dispatched approval is answered with one POST to the validate or
the reject callback URL you gave at dispatch time. The body carries
`event_id`, `decision` (`approved` or `rejected`), `decided_at`,
`decided_by_relay_user_linked_id`, `outcome_signature` and
`on_validate_data` or `on_reject_data`. It has no `type` field: use
`VerifyOutcome`, which also refuses a body whose decision is not the
one the route expects.

```go
// registered as the validate callback URL
http.HandleFunc("/sudo-validated", func(w http.ResponseWriter, r *http.Request) {
    body, _ := io.ReadAll(r.Body)
    evt, err := client.VerifyOutcome(r, body, authrelay.OutcomeApproved)
    if err != nil {
        // ErrVerifyStale, ErrVerifyFailed or ErrOutcomeDecision — do not act
        http.Error(w, "refused", http.StatusUnauthorized)
        return
    }
    // idempotent: short-circuit if you've already processed evt.EventID
    markValidated(evt.EventID, evt.OnValidateData)
    w.WriteHeader(http.StatusOK)
})
// on the reject callback URL: client.VerifyOutcome(r, body, authrelay.OutcomeRejected)
```

### Other callbacks

`VerifyRequest` checks the signature and timestamp of any other relay
callback (for example `/relay-callbacks/pairing-completed`). It fills
only the `CallbackEvent` fields the body carries; decode the raw body
yourself for the rest. QR-login has no callback: its result comes
from `QRPoll`.

```go
body, _ := io.ReadAll(r.Body)
if _, err := client.VerifyRequest(r, body, time.Time{}, 0); err != nil {
    // ErrVerifyStale or ErrVerifyFailed — drop with 401
    http.Error(w, "bad signature", http.StatusUnauthorized)
    return
}
```

## Error handling

```go
out, err := client.QRInitiate(ctx, in)
if err != nil {
    if re := authrelay.AsRelayError(err); re != nil {
        switch re.StatusCode {
        case 412:
            // origin not in qr_login_allowed_origins — surface to caller
        case 429:
            // rate-limited — back off
        case 503:
            // relay or auth_api unreachable — retry with backoff
        }
        return
    }
    // transport / context / decode error
    return
}
```

## HMAC #1 wire format

Every signed request carries three headers:

```
X-Bloonio-Tenant-Id:  <tenant_id>
X-Bloonio-Timestamp:  <unix_milliseconds>
X-Bloonio-Signature:  hex(hmac_sha256(
    tenant_secret,
    f"{timestamp_ms}.{sha256_hex(body)}"
))
```

The body is JSON, compact (no whitespace), UTF-8 encoded. GET
requests sign over `sha256(empty bytes)` so the relay can verify
symmetrically. See [`signing.go`](signing.go) for the implementation
or [docs/architecture#hmac1-and-hmac2](https://auth.bloonio.com/docs/architecture#hmac1-and-hmac2)
for the full spec.

## Versioning

This SDK follows [semver](https://semver.org). 0.x is pre-1.0 —
breaking changes are tagged in release notes; the wire format itself
is stable across the suite (Python ↔ Go ↔ TypeScript signatures
verify on every relay version we ship).

## Contributing

Issues and PRs welcome. Style:

- `go vet ./...` and `gofmt -s -w .` must pass cleanly.
- Tests under `go test ./...` must pass (run `-race` locally before pushing).
- No new third-party deps without strong justification — the stdlib-only
  property is a feature.
- Mirror the Python SDK's method names and arg names where they match
  semantically. Where Go conventions diverge (no kwargs, `ctx` first,
  Pascal-cased exports), favor idiomatic Go.

## License

See LICENSE.
