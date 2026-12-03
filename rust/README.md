# Proximus Solana SDK

Apache 2.0. Version 0.2.0-alpha.2. This package uses the same hosted or self-hosted review API as the TypeScript SDK. It is an alpha integration client, not an independent security engine or wallet.


## Protected execution in alpha.2

All four language packages include protected execution and native security fee APIs. Use `protectAndExecute` in TypeScript/JavaScript, `protect_and_execute` in Python/Rust or `ProtectAndExecute` in Go. These methods require an exact action binding, matching environment, completed required checks, a live decision and an atomic server execution claim. A replay never invokes the callback. Use the claim execution ID as your payment-provider idempotency key and reconcile uncertain outcomes before retrying.

The default required checks are `action_rules` and `decoded_effects`. Request `isolation_forest`, `hidden_markov` or `threat_intelligence` when your workflow requires them. Missing artifacts or evidence stop protected execution. `withContext` / `with_context` / `WithContext` attaches backend-derived observations without replacing existing chain fields.

The client exposes fee availability, quote and settlement methods. A quote never transfers funds. The application obtains payer consent and uses its existing signer. Missing fee destinations or tariffs return unavailable. Fees currently support configured native EVM, SOL, BTC and NEAR transfers. PSP application fees, token fees, automatic splitting and refunds require separate adapters.

Existing review-only and callback helpers remain compatibility APIs. Use the protected client workflow for server authorization. A legacy self-hosted reference gateway without the new endpoints fails closed and cannot authorize these calls.

See the [complete integration contract](https://www.proximus.sh/documentation/security-protected-execution) for all languages, HTTP/MCP methods, data handling and supported decoding. The 146-entry catalog is coverage metadata, not a claim that every threat detector ran. Runtime model coverage depends on a promoted artifact and matching input features.

## Current SDK and hosted platform scope

Reviewed 2026-11-06 against the alpha source and hosted documentation. Serialized legacy and v0 transaction envelopes with guarded signer callbacks. Complete instruction decoding, lookup-table resolution and signer/account binding remain responsibilities of the wallet integration.

Agent wallet custody, the eligible $50/action automatic spending allowance, manual EVM bridging, workspace RPC overrides, protocol inventory and isolated contract tests are hosted dashboard workflows. They are not additional methods in this package. A dashboard session route is not an API-key SDK endpoint. API clients continue to use the documented review and monitoring contract at `https://api.proximus.sh`.

Use [SDK capabilities](https://www.proximus.sh/documentation/sdk-capabilities) for the language and feature matrix, [this SDK's guide](https://www.proximus.sh/documentation/sdk-solana) for request examples and [SDK installation](https://www.proximus.sh/documentation/sdk-installation) for local alpha downloads. Registry publication is pending. Compare downloaded archives with the release [SHA256SUMS](https://www.proximus.sh/sdk/SHA256SUMS) before installation.

For hosted workflows, see [testing tutorials](https://www.proximus.sh/documentation/testing-tutorial), [protocol testing](https://www.proximus.sh/documentation/protocol-testing), [interactive maps](https://www.proximus.sh/documentation/test-maps), [Agent wallets](https://www.proximus.sh/documentation/agent-wallets) and [RPC settings](https://www.proximus.sh/documentation/environment-variables).

## Connect

Use an API key with `review:write` on your backend. For monitoring use `monitor:write` and a linked integration UUID. Keep credentials out of browsers, mobile binaries and source control. Set the client's API URL to your own gateway for private database/compute deployments. Database credentials belong to the gateway, never this client.

Only a completed matching `allow` decision can execute through the guarded helpers. `challenge`, `block`, unavailable analysis and network failures pause execution. A review does not charge a card, transfer funds, sign a transaction or guarantee that an application enforces the decision. Your backend must authenticate the caller, verify ownership and derive the actual order/action. Use a fresh request ID for changed actions; retries of the same action reuse its ID. Apply a separate idempotency key to your payment provider.

Amounts use exact strings. Card details, passwords, signing keys and raw customer identifiers do not belong in payloads. Bitcoin/Solana envelopes are validated but not completely decoded or simulated; the signer must independently check outputs, fees and network.

Transport uses HTTPS (loopback HTTP for local tests), rejects redirects, bounds request/response sizes and does not automatically retry payment POSTs. Errors carry stable codes, HTTP status and Retry-After where available. Do not blindly retry a signing/provider operation after an uncertain response.

## Local verification and live examples

`fixtures.json` is generated from the TypeScript builders and copied unchanged into all language packages. Tests exercise real loopback HTTP, wire parity, rejection behavior and guarded execution. No test requires hosted credentials. Examples that create an API client are separate live requests. Run them only after supplying your own scoped Sandbox key, reviewing their input and accepting any API credit usage. The test commands do not require the model to be online.

## Rust

This alpha crate is available as a local archive. Extract it and add a path dependency; it has not been published to crates.io:

```toml
[dependencies]
proximus-sdk-solana = { path = "./proximus-sdk-solana-0.2.0-alpha.2" }
```

```sh
cargo test --locked
```

Use `proximus_sdk_solana::Client` and the domain input structs. `Client::with_options(key, url, timeout)` selects your gateway. The Rust client uses blocking reqwest with verified TLS. In an async application create, use and drop the client within a blocking worker such as `spawn_blocking`. Do not call it directly on an async runtime thread. `Cancellation` prevents requests and execution when checked; an in-flight HTTP call remains bounded by the configured timeout. Heartbeat stop joins its worker. Rust 1.88+ is declared; local validation uses Rust 1.94.

## Run the live example

After configuring the example's required inputs and scoped Sandbox credentials on your backend, run:

```sh
cargo run --example review
```

A Sandbox review key does not switch a wallet to a blockchain testnet. No real payment or signing callback should be connected while validating the integration.
