# Security

Report suspected vulnerabilities privately to hello@proximus.sh. Do not include credentials, private keys, personal data or exploit traffic in public issues.

This is an unaudited alpha. The SDK submits data for analysis; it does not guarantee detection, custody funds or verify settlement. Keep API keys on trusted servers. Derive authoritative payment data on your server, bind reviews to the exact action, and enforce decisions there. A frontend guard is not a security boundary. Never submit private keys, recovery phrases, raw card numbers or CVVs.

Challenge, block, unavailable and transport failures must pause payment execution. Reuse request IDs for identical retries; use separate PSP idempotency for charging. Tests and load tests are only for environments you own or have explicit authorization to test.
