import {authorization} from './authorization.mjs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { createClient, reviewAndExecute, ProximusError, integer, validateAction } from '../dist/esm/index.js';
const action = { request_id: 'test_1', network: 'bank', action_type: 'card_payment', origin: 'https://merchant.test', payload: { amount_minor: '1000' } };
const decision = (id = action.request_id, verdict = 'allow') => ({ ok: true, request_id: id, analysis_status: 'completed', verdict, risk_score: 0.1, environment: 'sandbox' });
const options = fetch => ({ apiKey: 'prox_test_local_secret', baseUrl: 'http://127.0.0.1:3000', fetch });
test('CommonJS and ESM exports load', () => { assert.equal(typeof createRequire(import.meta.url)('../dist/cjs/index.js').createClient, 'function'); });
test('sends exact body, auth and idempotency to configured endpoint without redirects', async () => {
  let sent;
  const client = createClient(options(async (url, init) => { sent = { url, init }; return Response.json(decision()); }));
  await client.review(action); await client.review(action);
  assert.equal(sent.url, 'http://127.0.0.1:3000/v1/review/action');
  assert.deepEqual(JSON.parse(sent.init.body), action);
  assert.equal(sent.init.headers['Idempotency-Key'], 'test_1');
  assert.equal(sent.init.headers.Authorization, 'Bearer prox_test_local_secret');
  assert.equal(sent.init.redirect, 'error'); assert.equal(sent.init.credentials, 'omit');
  assert.ok(!JSON.stringify(client).includes('secret'));
});
test('blocks dangerous base URLs and insecure remote origins', () => {
  for (const baseUrl of ['http://remote.example', 'https://user:pass@example.com', 'https://example.com/?key=secret', 'https://example.com/#fragment']) assert.throws(() => createClient({ ...options(fetch), baseUrl }), ProximusError);
});
test('error status and retry-after are retained without leaking response or key', async () => {
  const client = createClient(options(async () => new Response('secret response', { status: 429, headers: { 'retry-after': '3' } })));
  await assert.rejects(client.review(action), e => e.status === 429 && e.retryAfter === '3' && !e.message.includes('secret'));
});
test('a timeout or cancellation never yields a decision', async () => {
  const client = createClient({ ...options(() => new Promise(() => {})), timeoutMs: 10 });
  await assert.rejects(client.review(action), e => e.code === 'TIMEOUT');
  let called = false; const controller = new AbortController(); controller.abort();
  const cancelled = createClient(options(async () => { called = true; return Response.json(decision()); }));
  await assert.rejects(cancelled.review(action, { signal: controller.signal }), e => e.code === 'ABORTED');
  assert.equal(called, false);
});
test('allow-only execution and matching request IDs', async () => {
  let executed = 0;
  for (const verdict of ['block', 'challenge']) await assert.rejects(reviewAndExecute(action, async () => decision('test_1', verdict), async () => executed++));
  await assert.rejects(reviewAndExecute(action, async () => decision('different'), async () => executed++));
  await assert.rejects(reviewAndExecute(action, async () => ({ ...decision(), analysis_status: 'unavailable' }), async () => executed++));
  assert.equal(executed, 0);
  const result = await reviewAndExecute(action, async a => authorization(a), async () => ++executed);
  assert.equal(result.result, 1);
});
test('execution receives an immutable snapshot despite mutation of original input', async () => {
  const original = structuredClone(action);
  await reviewAndExecute(original, async () => { original.payload.amount_minor = '9999'; return authorization(action); }, async reviewed => {
    assert.equal(reviewed.payload.amount_minor, '1000');
    assert.throws(() => { reviewed.payload.amount_minor = '9999'; }, TypeError);
  });
});
test('rejects malformed, oversized and cross-request responses', async () => {
  const values = [{ ...decision(), risk_score: 2 }, { ...decision(), verdict: 'safe' }, decision('other'), { ...decision(), environment: 'live' }];
  for (const value of values) await assert.rejects(createClient(options(async () => Response.json(value))).review(action), e => e.code === 'INVALID_RESPONSE');
  await assert.rejects(createClient(options(async () => new Response('x'.repeat(1048577)))).review(action), e => e.code === 'INVALID_RESPONSE');
});
test('amounts and request validation preserve precision', () => {
  assert.equal(integer('9007199254740993123', 'amount'), '9007199254740993123');
  for (const bad of [0.1, 10, '-1', '1e9', '00', '2.3']) assert.throws(() => integer(bad, 'amount'));
  assert.throws(() => validateAction({ ...action, network: 'solana' }));
  assert.throws(() => validateAction({ ...action, context: [] }));
  assert.throws(() => validateAction({ ...action, unknown: true }));
  assert.throws(() => validateAction({ ...action, request_id: '../x' }));
  assert.throws(() => validateAction({ ...action, payload: { huge: 'x'.repeat(65536) } }));
});
test('refuses a secret-key client in browsers', () => {
  globalThis.window = {};
  try { assert.throws(() => createClient(options(fetch)), e => e.code === 'SERVER_ONLY'); }
  finally { delete globalThis.window; }
});

test('default uses the canonical hosted hostname without redirecting a secret', async () => {
  let target;
  const client = createClient({ apiKey: 'prox_test_local_secret', fetch: async url => { target = url; return Response.json(decision()); } });
  await client.review(action);
  assert.equal(target, 'https://api.proximus.sh/v1/review/action');
});

test('review-only or malformed execution claims never invoke a callback', async () => {
 let calls=0;
 const invalid=[decision(), ...[r=>delete r.execution_claim,r=>r.execution_claim.replayed=true,r=>r.execution_claim.execute=false,r=>r.execution_claim.action_digest='b'.repeat(64),r=>r.execution_claim.expires_at_ms=0,r=>r.binding.missing_checks=['decoded_effects'],r=>r.binding.action.payload.amount_minor='2'].map(m=>{const r=authorization(action);m(r);return r;})];
 for (const r of invalid) await assert.rejects(reviewAndExecute(action,async()=>r,async()=>calls++));
 assert.equal(calls,0);
});
test('backend authorization can reach wallet once and replay cannot',async()=>{
 let claimed=false,expiry;const c=createClient(options(async(url,init)=>{
 const body=JSON.parse(init.body);
 if(url.endsWith('/review/action')){const r=authorization(body);expiry=r.binding.expires_at_ms;delete r.execution_claim;return Response.json(r);}
 const r=authorization(body.action).execution_claim;r.expires_at_ms=expiry;r.expires_at=new Date(expiry).toISOString();r.replayed=claimed;r.execute=!claimed;claimed=true;return Response.json(r);
 }));
 let calls=0;await reviewAndExecute(action,a=>c.authorize(a),async()=>calls++);
 await assert.rejects(reviewAndExecute(action,a=>c.authorize(a),async()=>calls++));assert.equal(calls,1);
});
