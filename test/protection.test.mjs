import test from "node:test";
import assert from "node:assert/strict";
import {createClient,requireExecutable,withContext} from "../dist/esm/index.js";
const action={request_id:"protected_order",network:"bank",action_type:"card_payment",origin:"https://shop.example",payload:{amount_minor:"9007199254740993",currency:"EUR",payment_reference:"payment_1",merchant_reference:"merchant_1"}};
const bind=a=>({ok:true,request_id:a.request_id,analysis_status:"completed",verdict:"allow",risk_score:0,environment:"production",binding:{version:"proximus-decision-v1",action:a,environment:"production",action_digest:"a".repeat(64),executable:true,required_checks:a.protection.required_checks,missing_checks:[],expires_at_ms:Date.now()+120000}});
test("protected execution binds the action and never repeats a claimed callback",async()=>{
 let callbacks=0,claimed=false;
 let expiry;
 const stableClient=createClient({apiKey:"prox_live_fixture",fetch:async(url,request)=>{
  const body=JSON.parse(request.body);
  if(url.endsWith("/review/action")){const review=bind(body);expiry=review.binding.expires_at_ms;return Response.json(review)}
  const replayed=claimed;claimed=true;return Response.json({ok:true,execution_id:body.execution_id,request_id:body.action.request_id,environment:"production",action_digest:"a".repeat(64),execute:!replayed,replayed,expires_at:new Date(expiry).toISOString(),expires_at_ms:expiry});
 }});
 await stableClient.protectAndExecute(action,async(a,claim)=>{callbacks++;assert.equal(a.payload.amount_minor,"9007199254740993");assert.equal(claim.execution_id,action.request_id);assert.ok(Object.isFrozen(a));});
 await assert.rejects(stableClient.protectAndExecute(action,async()=>callbacks++),{code:"EXECUTION_NOT_AUTHORIZED"});
 assert.equal(callbacks,1);
});
test("wrong environment, changed action, expired or missing coverage cannot execute",()=>{
 const a={...action,protection:{expected_environment:"production",max_age_seconds:120,required_checks:["action_rules","decoded_effects"]}};
 requireExecutable(a,bind(a));
 for(const mutate of [r=>delete r.binding,r=>r.binding.executable=false,r=>r.binding.missing_checks=["decoded_effects"],r=>r.binding.expires_at_ms=0,r=>r.binding.environment="sandbox",r=>r.binding.action.payload.amount_minor="1",r=>r.binding.required_checks=["action_rules"]]){const r=structuredClone(bind(a));mutate(r);assert.throws(()=>requireExecutable(a,r));}
 assert.throws(()=>withContext({...action,context:{chain_id:"1"}},{chain_id:"56"}));
});

test("explicit model requirements on an action are preserved", async () => {
 let called=false;
 const c=createClient({apiKey:"prox_live_fixture",fetch:async(url,request)=>{
  const body=JSON.parse(request.body);assert.deepEqual(body.protection.required_checks,["action_rules","decoded_effects","hidden_markov"]);
  const review=bind(body);review.verdict="challenge";review.binding.executable=false;review.binding.missing_checks=["hidden_markov"];return Response.json(review);
 }});
 await assert.rejects(c.protectAndExecute({...action,protection:{expected_environment:"production",max_age_seconds:60,required_checks:["action_rules","decoded_effects","hidden_markov"]}},async()=>{called=true}));
 assert.equal(called,false);
});
