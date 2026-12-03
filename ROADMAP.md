# SDK and self-hosting roadmap

Owner: PROXIMUS Research Labs Foundation

## Architecture

All five SDKs use the same versioned HTTP API. Hosted requests share the existing workspace, API keys, integration records and database. SDKs never connect to the hosted database directly. Customers can select their own API base URL without sending requests to Proximus.

Browser, React Native and native applications call their own authenticated backend. That backend holds a scoped Proximus key, derives payment details from its own records and submits a review. The app keeps signing and payment execution in its existing wallet or payment provider. An allow verdict is a decision about the submitted payload, not proof of settlement or complete protection.

The current release is `0.2.0-alpha.2` (Python `0.2.0a2`), installed from local packages until releases are published. It is an integration foundation, not an audited production security engine or a full wallet implementation.

## Hosted platform status - 2026-11-06

The hosted dashboard now provides Agent wallets, eligible automatic spending, manual EVM bridging, workspace RPC overrides, guided website and protocol testing, fullscreen maps and structured task evidence. These are separate server workflows. They do not complete the SDK parsing, provider-conformance, native-library or self-hosting roadmap below.

Current customer instructions and explicit coverage limits are in the [SDK capability matrix](https://www.proximus.sh/documentation/sdk-capabilities), [protocol guide](https://www.proximus.sh/documentation/protocol-testing) and [Agent wallet guide](https://www.proximus.sh/documentation/agent-wallets). Registry publication remains pending.

## Phase 1 - usable foundations

### Shared contract

- All five SDKs have TypeScript, Go, Python and Rust implementations. TypeScript ships ESM, CommonJS and declarations; Go and Python use standard-library HTTP; Rust uses blocking reqwest with serde.
- Language-specific source, examples, contract/HTTP tests and CI live in each repository. TypeScript remains at the root; the additional packages live in `go/`, `python/` and `rust/`.
- The same action fixtures are checked by all four implementations. Website packaging rejects shared transport or fixture drift.
- Configurable HTTPS API origin, injectable fetch, cancellation, timeouts, bounded JSON, typed errors and explicit request IDs for idempotency.
- No automatic payment retries. Transport retries must reuse the exact request ID and body.
- Validate the returned request ID and verdict. Challenge, block, unavailable, malformed responses and network errors never call protected execution callbacks.
- Exact integer strings for satoshis, wei, lamports and fiat minor units. Never pass money through floating-point arithmetic.
- Framework-independent review callbacks for wallets and frontend applications. Server-side review is authoritative; a client-side guard is a UX aid, not an authorization boundary.
- No seed phrases, private keys, card numbers, CVVs or database secrets in SDK requests.

### Bitcoin - `SDK-bitcoin`

- Explicit Legacy P2PKH, nested SegWit P2SH-P2WPKH, native SegWit P2WPKH and Taproot P2TR wallet metadata.
- Mainnet, testnet, signet and regtest context; standard derivation-purpose helpers.
- PSBT review envelope and guarded signer callback, without taking custody or deriving keys.
- PSBT header/encoding validation in the alpha. Full PSBT parsing, address checksums, script/UTXO validation and binding decoded outputs to a PSBT are phase 2. Applications must perform those checks before signing.

### EVM - `SDK-EVM`

- Transaction and message/typed-data review envelopes, integer chain IDs and strict hex validation.
- EIP-1193 guarded transaction submission with chain/account checks before and after review.
- Explicit contract creation and calldata support. Token approvals are submitted as their actual transaction data; no unverified ABI guesses.

### Solana - `SDK-solana`

- Legacy and version-0 serialized transaction review envelopes, cluster context and public-account metadata.
- Wallet-independent guarded signer callback so applications can use their existing wallet adapter or Wallet Standard implementation.
- Full binary decoding, lookup table resolution, simulation and concrete mobile wallet adapters are phase 2.

### Web2 payments - `SDK-payments-web2`

- Card and bank payment review envelopes with ISO-style currency codes and exact minor units.
- Payment-provider references only, never raw card credentials.
- Guarded execution callback. Stripe/PSP charging, fees, refunds, webhook reconciliation and charge idempotency remain in the merchant backend.

### Security monitor - `SDK-security-monitor`

- Authenticated heartbeats, transaction events and alerts linked to an integration and its API key.
- Explicit lifecycle for heartbeat scheduling, cancellation and error reporting.
- Bounded sandbox review testing with fixture-based expectations, request limits, concurrency limits and cancellation.
- No arbitrary URL scanner. This alpha provides authorized API/policy regression and small load tests, not a vulnerability scanner or a complete penetration-testing service.

### Self-hosted reference gateway

- Run separately on customer compute, with no Proximus callback or telemetry.
- SQLite for local evaluation and PostgreSQL for deployed storage; a customer's Supabase PostgreSQL connection uses the same PostgreSQL adapter.
- Persistent review idempotency and monitoring events, key authentication, payload limits and a replaceable compute adapter.
- Default to unavailable when no compute engine is configured. A deterministic test engine must be explicitly enabled and restricted to sandbox use.
- This is a single-tenant reference gateway for the SDK contract. It does not claim to run the hosted dashboard's Supabase schema, auth, billing or complete security engine.

### Website

- Dashboard documentation: package catalog, install instructions, wallet coverage, client/server integration, monitoring and self-hosting.
- Enterprise pricing: own infrastructure/database/compute, custom deployment and support pricing; existing hosted company pricing remains unchanged.

## Phase 2 - complete integration coverage

1. Extract the identical vendored transport into a separately versioned core after release ownership and repository layout are agreed.
2. Release registry packages with provenance, reproducible builds, version compatibility policy and signed release tags. Complete a dependency and security review first.
3. Bitcoin: audited PSBT v0/v2 decoding, checksum/network validation, script classification, fee/change verification, hardware-wallet and wallet-vendor adapters, multisig and conformance vectors. The four single-key address families do not represent every Bitcoin wallet.
4. EVM: tested ethers/viem integrations, WalletConnect/mobile deep links, ERC-20/721/1155 approvals, typed-data domain binding, account abstraction and chain-specific simulation. Maintain explicit supported-chain capabilities.
5. Solana: legacy/v0 parsing, address lookup tables, durable nonces, program-instruction coverage, Wallet Standard and Mobile Wallet Adapter conformance.
6. Payments: Stripe and bank-provider examples, signed webhook verification, replay handling, refund/dispute lifecycle and end-to-end money movement tests in provider sandboxes.
7. Monitoring: evidence retention controls, signed app-registration challenge, key rotation, richer SDK version reporting, event batching, offline queues, delivery receipts and workload-specific rate limits.
8. Native Swift/iOS/macOS and Kotlin/Android libraries, followed by desktop examples. Initially use the documented HTTP contract and platform fetch adapters. Do not advertise native libraries as shipped before they exist.

## Phase 3 - enterprise self-hosting

1. Package the full API, actual security compute and dashboard with self-hosted Supabase (Postgres, auth and storage), migrations and seeded roles. Audit every external dependency so deployment works without Proximus infrastructure.
2. Publish the compute input/output contract, coverage limitations, model distribution and update process. Obtain the actual engine source/artifacts and define its license separately from the SDK license.
3. Provide production adapters and migration tooling beyond PostgreSQL: SQLite stays local/single-process, other SQL engines require their own tested adapter. A generic SQL connection is not automatically compatible.
4. Add multi-tenant isolation, scoped/revocable keys, mTLS/workload identity, external identity providers, quotas, policy distribution and audit trails to the reference gateway.
5. Kubernetes and Docker deployment profiles, secret rotation, private networking, backups/restore drills, high availability and compute scaling.
6. Define enterprise support, deployment assistance, compute licensing and SLA terms. Keep optional paid services distinct from rights granted by the SDK open-source license.

## Release gates

- Unit and HTTP contract tests: valid and malformed responses, allow/challenge/block, timeout, cancellation, credential handling, duplicate/conflicting IDs and monetary precision.
- Self-host tests against SQLite and PostgreSQL, authentication and integration ownership checks, persistence after restart and no automatic approvals when compute is absent.
- ESM/CommonJS package smoke tests and tarball inspection. Cross-runtime examples must document tested runtimes and untested platforms.
- Website typecheck, existing platform tests, responsive documentation/pricing inspection.
- Before production: external review, provider sandbox verification, real engine conformance, native/device testing and production operations review.

## Standards

- Bitcoin [BIP 44](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki), [49](https://github.com/bitcoin/bips/blob/master/bip-0049.mediawiki), [84](https://github.com/bitcoin/bips/blob/master/bip-0084.mediawiki), [86](https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki) and [174](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki).
- Ethereum [EIP-1193](https://eips.ethereum.org/EIPS/eip-1193).
- [Wallet Standard](https://github.com/wallet-standard/wallet-standard).
- [Self-hosted Supabase](https://supabase.com/docs/guides/self-hosting/docker).
