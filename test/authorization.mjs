export function authorization(action, verdict = 'allow') {
 const bound = structuredClone(action);
 bound.protection ??= { expected_environment: 'sandbox', max_age_seconds: 120, required_checks: ['action_rules','decoded_effects'] };
 const environment=bound.protection.expected_environment, expiry=Date.now()+120000;
 return {ok:true,request_id:bound.request_id,analysis_status:'completed',verdict,risk_score:0,environment,
 binding:{version:'proximus-decision-v1',action:bound,environment,action_digest:'a'.repeat(64),executable:true,required_checks:bound.protection.required_checks,missing_checks:[],expires_at_ms:expiry},
 execution_claim:{ok:true,execution_id:bound.request_id,request_id:bound.request_id,environment,action_digest:'a'.repeat(64),execute:true,replayed:false,expires_at_ms:expiry,expires_at:new Date(expiry).toISOString()}};
}
