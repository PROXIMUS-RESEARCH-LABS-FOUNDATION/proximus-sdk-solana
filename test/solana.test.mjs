import { test } from 'node:test';
import assert from 'node:assert/strict';
import { publicKey, solanaAction, reviewAndSignTransaction } from '../dist/esm/index.js';
const input = { requestId: 'sol_1', origin: 'https://wallet.test', cluster: 'devnet', account: '11111111111111111111111111111111', transactionBase64: 'AQID', version: 0, transfers: [{ recipient: '11111111111111111111111111111111', lamports: '18446744073709551615' }] };
test('validates public-key byte length and unsigned 64-bit amounts', () => {
  assert.equal(publicKey(input.account), input.account);
  assert.throws(() => publicKey('1'.repeat(33)));
  assert.equal(solanaAction(input).payload.transfers[0].lamports, '18446744073709551615');
  assert.throws(() => solanaAction({ ...input, transfers: [{ recipient: input.account, lamports: '18446744073709551616' }] }));
  assert.throws(() => solanaAction({ ...input, transactionBase64: 'bad!' }));
  assert.throws(() => solanaAction({ ...input, version: 1 }));
});
test('legacy and v0 support leaves signing to supplied wallet and denies block', async () => {
  for (const version of ['legacy', 0]) {
    let calls = 0;
    const review = verdict => async action => ({ ok: true, request_id: action.request_id, environment: 'sandbox', analysis_status: 'completed', verdict, risk_score: 0 });
    await assert.rejects(reviewAndSignTransaction({ ...input, version }, review('block'), async () => calls++));
    assert.equal(calls, 0);
    await reviewAndSignTransaction({ ...input, version }, review('allow'), async (bytes, v) => { assert.equal(bytes, 'AQID'); assert.equal(v, version); calls++; });
    assert.equal(calls, 1);
  }
});
