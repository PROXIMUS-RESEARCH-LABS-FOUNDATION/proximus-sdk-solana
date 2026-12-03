# Contributing

Use Node 22 or newer. Run `npm install`, `npm run build`, `npm test` and `npm pack --dry-run` before submitting a change. Add contract tests for new adapters, include network and monetary-unit semantics, and avoid provider-specific runtime dependencies in the transport.

`src/core.ts` is identical in the six SDK repositories. Transport fixes must be applied and tested in all six until a shared core package is released. No packages are published automatically by CI.

## Copyright and contributions

PROXIMUS Research Labs Foundation maintains these SDKs. Contributions are licensed under Apache 2.0 unless a separate written agreement applies. Submit only code you have the right to contribute. Contributors retain copyright in their contributions unless they sign a separate assignment.
