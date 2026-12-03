# Proximus Solana SDK

Use this Python client to connect your application to the hosted PROXIMUS API. Create a dashboard API key and follow the [installation guide](https://www.proximus.sh/documentation/sdk-installation).

## Protect an action

Review the action before calling your signer or payment provider. The protected execution helper proceeds only when the action is allowed and all required checks completed. Blocked, incomplete and expired reviews stop execution.

See the [integration guide](https://www.proximus.sh/documentation/security-protected-execution) for examples and supported checks. Each review shows which checks completed and whether the action can proceed.

## Connect

Use an API key with `review:write` on your backend. For monitoring use `monitor:write` and a linked integration UUID. Keep credentials out of browsers, mobile binaries and source control. Set the client's API URL to your own gateway for private database/compute deployments. Database credentials belong to the gateway, never this client.

Only a completed matching `allow` decision can execute through the guarded helpers. `challenge`, `block`, unavailable analysis and network failures pause execution. A review does not charge a card, transfer funds, sign a transaction or guarantee that an application enforces the decision. Your backend must authenticate the caller, verify ownership and derive the actual order/action. Use a fresh request ID for changed actions; retries of the same action reuse its ID. Apply a separate idempotency key to your payment provider.

Amounts use exact strings. Card details, passwords, signing keys and raw customer identifiers do not belong in payloads. Bitcoin/Solana envelopes are validated but not completely decoded or simulated; the signer must independently check outputs, fees and network.

Transport uses HTTPS (loopback HTTP for local tests), rejects redirects, bounds request/response sizes and does not automatically retry payment POSTs. Errors carry stable codes, HTTP status and Retry-After where available. Do not blindly retry a signing/provider operation after an uncertain response.


## Python 3.10+

```sh
python -m pip install https://www.proximus.sh/sdk/proximus_sdk_solana-0.2.0a5-py3-none-any.whl
```

```python
from proximus_sdk_solana import Client, Action, review_and_execute

client = Client(api_key, base_url="https://api.proximus.sh")
# Construct your typed SolanaPayment, then its action with solana_action().
# client.protect_and_execute(action, execute, execution_id=order_execution_id)
# execute receives the exact action, execution claim and review. Use provider idempotency.
```

Standard library only at runtime. Synchronous I/O; use your async framework's worker-thread boundary. Optional `threading.Event` cancellation is checked before and after requests. The timeout bounds socket I/O, not a strict total wall-clock deadline. Heartbeat stop waits for an in-flight call to finish unless `wait=False`. No automatic retries.

## Run the live example

After configuring the example's required inputs and scoped Sandbox credentials on your backend, run:

```sh
python examples/review.py
```

A Sandbox review key does not switch a wallet to a blockchain testnet. No real payment or signing callback should be connected while validating the integration.

## Contributing

Examples, documentation improvements and bug reports are welcome. See the repository's [contribution guide](../CONTRIBUTING.md).
