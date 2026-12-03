import { readFileSync } from "node:fs";
import { test } from "node:test";
import assert from "node:assert/strict";
import * as sdk from "../dist/esm/index.js";
const fixtures = JSON.parse(readFileSync(new URL("./fixtures/language-contract.json", import.meta.url), "utf8"));
const aliases = {request_id:"requestId",wallet_type:"walletType",chain_id:"chainId",transaction_base64:"transactionBase64",amount_minor:"amountMinor",payment_reference:"paymentReference",merchant_reference:"merchantReference",customer_hash:"customerHash"};
function build(input, signature = false) {
 const value = false ? input : Object.fromEntries(Object.entries(input).map(([key,value]) => [aliases[key] ?? key,value]));
 return signature ? sdk.evmSignatureAction(value) : sdk.solanaAction(value);
}
for (const fixture of fixtures.cases) test(`language contract: ${fixture.name}`, () => assert.deepEqual(build(fixture.input, fixture.signature), fixture.expected));
for (const fixture of fixtures.invalid) test(`language rejection: ${fixture.name}`, () => assert.throws(() => build(fixture.input)));
