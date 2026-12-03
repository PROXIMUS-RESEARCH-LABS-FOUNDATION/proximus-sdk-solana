# Changelog

## 0.2.0-alpha.5 - 2026-12-03

- Add matching payment fee estimates and guarded provider execution in Python, Go and Rust.
- Verify exact cross-language amounts, quote expiry, reserve limits and one-time execution with shared fixtures.

- Add `estimatePaymentFees` with exact atomic-unit totals, a decreasing effective service fee, partner fees and a network-cost reserve.
- Add `prepareAndExecutePayment` to compose a payment with an existing provider, review the final action and invoke execution once after authorization. Expired provider quotes, incomplete checks and changed actions stop execution.
- Add `reconcilePaymentGas` to calculate the unused reserve. Collection and refunds remain the payment provider's responsibility.

## 0.2.0-alpha.4

- Require bound decisions and one-time execution claims in every signing and payment helper.
- Add backend authorization and current security capabilities in all four languages.
- Require chain-state coverage by default for Solana protected execution.
- Clarify copyright and integration rights.


## 0.2.0-alpha.3

- Simplified installation and protected execution guidance across all languages.
- Added contributor links and removed internal release notes from package documentation.
- JavaScript packages use the `@proximuslabs` npm scope.

## Documentation refresh - 2026-11-06

- Document the current SDK boundary separately from hosted wallets, RPC settings, testing and maps.
- Link current tutorials and checksum-verified local downloads across all four languages.
- Distinguish offline contract tests from live example requests.
- Keep package versions unchanged. No runtime API or registry release is introduced by this documentation update.

## 0.2.0-alpha.2

- Add Go, Python and Rust implementations alongside the TypeScript SDK.
- Match payment/wallet action envelopes and review decisions across all four languages.
- Add typed inputs, guarded execution, monitoring and bounded sandbox test helpers.
- Add contract fixtures, transport tests, native language CI, examples and local package artifacts.
- Preserve configurable hosted/self-hosted API URLs and Apache 2.0 licensing.

## 0.1.0-alpha.1

- Initial TypeScript integration packages and self-hosted reference gateway.

## 0.2.0-alpha.2

- Add protected execution claims, binding and expiry checks in four languages
- Add fee capability, quote, settlement and execution report methods
- Preserve backend context and add regression coverage for failed authorization
