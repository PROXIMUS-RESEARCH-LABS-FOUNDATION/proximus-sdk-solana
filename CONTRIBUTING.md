# Contributing

Use Node 22 or newer. Run `npm install`, `npm run build`, `npm test` and `npm pack --dry-run` before submitting a change. Add contract tests for new adapters, include network and monetary-unit semantics, and avoid provider-specific runtime dependencies in the transport.

`src/core.ts` is identical in the five alpha repositories. Transport fixes must be applied and tested in all five until a shared core package is released. No packages are published automatically by CI.
