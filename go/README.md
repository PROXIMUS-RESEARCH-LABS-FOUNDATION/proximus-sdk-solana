# Proximus Solana SDK

Use this Go client to connect your application to the hosted PROXIMUS API. Create a dashboard API key and follow the [installation guide](https://www.proximus.sh/documentation/sdk-installation).

## Protect an action

Review the action before calling your signer or payment provider. The protected execution helper proceeds only when the action is allowed and all required checks completed. Blocked, incomplete and expired reviews stop execution.

See the [integration guide](https://www.proximus.sh/documentation/security-protected-execution) for examples and supported checks. Each review shows which checks completed and whether the action can proceed.

## Connect

Use an API key with `review:write` on your backend. For monitoring use `monitor:write` and a linked integration UUID. Keep credentials out of browsers, mobile binaries and source control. Set the client's API URL to your own gateway for private database/compute deployments. Database credentials belong to the gateway, never this client.

Only a completed matching `allow` decision can execute through the guarded helpers. `challenge`, `block`, unavailable analysis and network failures pause execution. A review does not charge a card, transfer funds, sign a transaction or guarantee that an application enforces the decision. Your backend must authenticate the caller, verify ownership and derive the actual order/action. Use a fresh request ID for changed actions; retries of the same action reuse its ID. Apply a separate idempotency key to your payment provider.

Amounts use exact strings. Card details, passwords, signing keys and raw customer identifiers do not belong in payloads. Bitcoin/Solana envelopes are validated but not completely decoded or simulated; the signer must independently check outputs, fees and network.

Transport uses HTTPS (loopback HTTP for local tests), rejects redirects, bounds request/response sizes and does not automatically retry payment POSTs. Errors carry stable codes, HTTP status and Retry-After where available. Do not blindly retry a signing/provider operation after an uncertain response.


## Go 1.23+

This alpha is distributed as source, not a published Go module version. Extract the archive and point your application's go.mod at it:

```sh
go mod edit -require=github.com/PROXIMUS-RESEARCH-LABS-FOUNDATION/proximus-sdk-solana/go@v0.0.0
go mod edit -replace=github.com/PROXIMUS-RESEARCH-LABS-FOUNDATION/proximus-sdk-solana/go=./proximus-sdk-solana/go
go mod tidy
```

Inside this module:

```sh
go vet ./...
```

Import `proximus "github.com/PROXIMUS-RESEARCH-LABS-FOUNDATION/proximus-sdk-solana/go"`. Create `NewClient(Options{APIKey: key, BaseURL: url})`, then call the typed review helper with `context.Context`. Cancel the context to abort HTTP. Call `Close()` on shutdown. Guarded execution is available through `ReviewAndExecute` plus domain-specific helpers.

## Run the live example

After configuring the example's required inputs and scoped Sandbox credentials on your backend, run:

```sh
go run ./examples/review
```

A Sandbox review key does not switch a wallet to a blockchain testnet. No real payment or signing callback should be connected while validating the integration.

## Contributing

Examples, documentation improvements and bug reports are welcome. See the repository's [contribution guide](../CONTRIBUTING.md).
