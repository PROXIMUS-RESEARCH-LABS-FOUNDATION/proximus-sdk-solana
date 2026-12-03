# Proximus Solana SDK

Use this Rust client to connect your application to the hosted PROXIMUS API. Create a dashboard API key and follow the [installation guide](https://www.proximus.sh/documentation/sdk-installation).

## Protect an action

Review the action before calling your signer or payment provider. The protected execution helper proceeds only when the action is allowed and all required checks completed. Blocked, incomplete and expired reviews stop execution.

See the [integration guide](https://www.proximus.sh/documentation/security-protected-execution) for examples and supported checks. Each review shows which checks completed and whether the action can proceed.

## Connect

Use an API key with `review:write` on your backend. For monitoring use `monitor:write` and a linked integration UUID. Keep credentials out of browsers, mobile binaries and source control. Set the client's API URL to your own gateway for private database/compute deployments. Database credentials belong to the gateway, never this client.

Only a completed matching `allow` decision can execute through the guarded helpers. `challenge`, `block`, unavailable analysis and network failures pause execution. A review does not charge a card, transfer funds, sign a transaction or guarantee that an application enforces the decision. Your backend must authenticate the caller, verify ownership and derive the actual order/action. Use a fresh request ID for changed actions; retries of the same action reuse its ID. Apply a separate idempotency key to your payment provider.

Amounts use exact strings. Card details, passwords, signing keys and raw customer identifiers do not belong in payloads. Bitcoin/Solana envelopes are validated but not completely decoded or simulated; the signer must independently check outputs, fees and network.

Transport uses HTTPS (loopback HTTP for local tests), rejects redirects, bounds request/response sizes and does not automatically retry payment POSTs. Errors carry stable codes, HTTP status and Retry-After where available. Do not blindly retry a signing/provider operation after an uncertain response.


## Rust

This alpha crate is available as a local archive. Extract it and add a path dependency; it has not been published to crates.io:

```toml
[dependencies]
proximus-sdk-solana = { path = "./proximus-sdk-solana-0.2.0-alpha.4" }
```

```sh
```

Use `proximus_sdk_solana::Client` and the domain input structs. `Client::with_options(key, url, timeout)` selects your gateway. The Rust client uses blocking reqwest with verified TLS. In an async application create, use and drop the client within a blocking worker such as `spawn_blocking`. Do not call it directly on an async runtime thread. `Cancellation` prevents requests and execution when checked; an in-flight HTTP call remains bounded by the configured timeout. Heartbeat stop joins its worker. Rust 1.88+ is declared; use a compatible stable toolchain.

## Run the live example

After configuring the example's required inputs and scoped Sandbox credentials on your backend, run:

```sh
cargo run --example review
```

A Sandbox review key does not switch a wallet to a blockchain testnet. No real payment or signing callback should be connected while validating the integration.

## Contributing

Examples, documentation improvements and bug reports are welcome. See the repository's [contribution guide](../CONTRIBUTING.md).
