import test from 'node:test';
import assert from 'node:assert/strict';
import { estimatePaymentFees, paymentSecurityFeeFraction, reconcilePaymentGas, prepareAndExecutePayment } from '../dist/esm/index.js';
import { authorization } from './authorization.mjs';
const input = { paymentAtomic:'100000000', paymentUsdMicros:'100000000', partnerFeeAtomic:'500000', networkReserveAtomic:'200000', mode:'on_top' };
const action = {request_id:'payment_final_1',network:'bank',action_type:'card_payment',origin:'https://shop.example',payload:{amount_minor:'10170',currency:'USD',payment_reference:'payment_1',merchant_reference:'merchant_1'}};
const prepare = async () => ({action,expiresAtMs:Date.now()+60000});

test('price targets, one disclosed maximum and fixed-total payments use exact integers', () => {
 for (const [payment,fee] of [['10','300000'],['100','1000000'],['1000','4000000'],['10000','12000000'],['100000','115000000']]) {
  const fraction=paymentSecurityFeeFraction(BigInt(payment)*1000000n);
  assert.equal(fraction.numerator,BigInt(fee)*fraction.denominator);
 }
 const quote=estimatePaymentFees(input);
 assert.equal(quote.proximus_fee_atomic,'1000000');
 assert.equal(quote.recipient_atomic,'100000000');
 assert.equal(quote.maximum_total_atomic,'101700000');
 assert.ok(Object.isFrozen(quote));
 assert.equal(estimatePaymentFees({...input,mode:'included'}).recipient_atomic,'98300000');
 const refund=reconcilePaymentGas(quote,120000n);
 assert.equal(refund.refund_atomic,'80000');
 assert.equal(refund.actual_total_atomic,'101620000');
 assert.throws(()=>reconcilePaymentGas(quote,200001n),{code:'NETWORK_RESERVE_EXCEEDED'});
 assert.throws(()=>reconcilePaymentGas({...quote,maximum_total_atomic:'1'},0n),{code:'VALIDATION'});
 for(const field of ['paymentAtomic','paymentUsdMicros','partnerFeeAtomic','networkReserveAtomic']) {
  for(const value of [1,NaN,'-1','1.2','01']) assert.throws(()=>estimatePaymentFees({...input,[field]:value}));
 }
 assert.throws(()=>estimatePaymentFees({...input,paymentAtomic:'1',mode:'included',partnerFeeAtomic:'0',networkReserveAtomic:'0'}));
});
test('fees rise and effective rates fall between and beyond the target values', () => {
 let previousFee=0,previousRate=5;
 for(let i=0;i<100;i++) {
  const micros=BigInt(Math.round(1e4*10**(i/9)));
  const fee=paymentSecurityFeeFraction(micros);
  const usd=Number(micros)/1e6,dollars=Number(fee.numerator)/Number(fee.denominator)/1e6;
  assert.ok(dollars>previousFee);
  assert.ok(dollars/usd*100<previousRate);
  previousFee=dollars;previousRate=dollars/usd*100;
 }
 for(const anchor of [10,100,1000,10000,100000]) {
  const fees=[-1n,0n,1n].map(delta=>paymentSecurityFeeFraction(BigInt(anchor)*1000000n+delta));
  assert.ok(fees[0].numerator*fees[1].denominator<=fees[1].numerator*fees[0].denominator);
  assert.ok(fees[1].numerator*fees[2].denominator<=fees[2].numerator*fees[1].denominator);
 }
 const huge=estimatePaymentFees({...input,paymentAtomic:(10n**60n).toString(),paymentUsdMicros:(10n**50n).toString()});
 assert.equal(BigInt(huge.maximum_total_atomic),10n**60n+BigInt(huge.proximus_fee_atomic)+700000n);
});
test('preparation finishes before review and only the complete authorized action reaches execution', async () => {
 const events=[];
 const result=await prepareAndExecutePayment(input,async fees=>{
  events.push('prepare');assert.equal(fees.maximum_total_atomic,'101700000');
  return prepare();
 },async a=>{
  events.push('review');assert.equal(a.payload.amount_minor,'10170');
  assert.equal(a.context.payment_fee_estimate.proximus_fee_atomic,'1000000');
  assert.throws(()=>{a.payload.amount_minor='1'});
  return authorization(a);
 },async(a,claim,fees)=>{
  events.push('execute');assert.equal(a.context.payment_fee_estimate.maximum_total_atomic,fees.maximum_total_atomic);
  assert.equal(claim.execution_id,a.request_id);return 'provider_reference';
 });
 assert.deepEqual(events,['prepare','review','execute']);
 assert.equal(result.result,'provider_reference');
});
test('blocked, stale, changed and replayed authorizations never call the wallet', async () => {
 let executions=0;
 for(const mutate of [r=>r.verdict='block',r=>r.binding.executable=false,r=>r.binding.action.payload.amount_minor='1',r=>r.binding.action.context.payment_fee_estimate.proximus_fee_atomic='0',r=>r.execution_claim.replayed=true,r=>r.execution_claim.environment='production']) {
  await assert.rejects(prepareAndExecutePayment(input,prepare,async a=>{const r=authorization(a);mutate(r);return r},async()=>{executions++}));
 }
 assert.equal(executions,0);
});
test('expired routes, cancellation and uncertain submission never trigger a retry', async () => {
 let reviewed=0,executed=0;
 await assert.rejects(prepareAndExecutePayment(input,async()=>({action,expiresAtMs:0}),async a=>{reviewed++;return authorization(a)},async()=>{executed++}),{code:'EXPIRED_QUOTE'});
 assert.equal(reviewed,0);
 const deadline=Date.now()+1000;
 await assert.rejects(prepareAndExecutePayment(input,async()=>({action,expiresAtMs:deadline}),async a=>{
  const result=authorization(a);Date.now=()=>deadline+1;return result;
 },async()=>{executed++}),{code:'EXPIRED_QUOTE'}).finally(()=>{Date.now=realNow});
 assert.equal(executed,0);
 const controller=new AbortController();controller.abort();
 await assert.rejects(prepareAndExecutePayment(input,async()=>{throw new Error('must not prepare')},async a=>authorization(a),async()=>{executed++},{signal:controller.signal}),{code:'ABORTED'});
 await assert.rejects(prepareAndExecutePayment(input,prepare,async a=>authorization(a),async()=>{executed++;throw new Error('provider connection lost')}),/provider connection lost/);
 assert.equal(executed,1);
});
const realNow=Date.now;
