// SPDX-License-Identifier: Apache-2.0
use crate::core::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProtectionRequirements {
    pub expected_environment: String,
    pub max_age_seconds: u32,
    pub required_checks: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExecutionClaim {
    pub ok: bool,
    pub execution_id: String,
    pub request_id: String,
    pub environment: String,
    pub action_digest: String,
    pub expires_at: String,
    pub expires_at_ms: u64,
    pub replayed: bool,
    pub execute: bool,
}
pub fn require_executable(action: &Action, review: &Review) -> Result<()> {
    review.validate(&action.request_id)?;
    review.require_allow()?;
    let b = review
        .details
        .get("binding")
        .ok_or_else(|| error("NOT_EXECUTABLE", "Missing decision binding."))?;
    let requirements = action
        .protection
        .as_ref()
        .ok_or_else(|| error("NOT_EXECUTABLE", "Protection requirements missing."))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| error("CONFIGURATION", "System clock unavailable."))?
        .as_millis() as u64;
    let expires = b["expires_at_ms"].as_u64().unwrap_or(0);
    if b["version"] != "proximus-decision-v1"
        || b["executable"] != true
        || b["environment"] != requirements.expected_environment
        || b["environment"] != review.environment
        || b["action"] != serde_json::to_value(action).map_err(|_| invalid("Invalid action."))?
        || b["missing_checks"] != json!([])
        || b["required_checks"] != json!(requirements.required_checks)
        || expires <= now
        || expires > now + 300000
        || !b["action_digest"].as_str().is_some_and(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        })
    {
        return Err(error(
            "NOT_EXECUTABLE",
            "Decision is stale, incomplete or does not bind this action.",
        ));
    }
    Ok(())
}
impl Client {
    pub fn protect(
        &self,
        action: &Action,
        requirements: Option<ProtectionRequirements>,
        cancel: &Cancellation,
    ) -> Result<(Action, Review)> {
        let environment = if self.is_sandbox_key() {
            "sandbox"
        } else {
            "production"
        };
        let mut stable = action.clone();
        let req = requirements
            .or_else(|| stable.protection.clone())
            .unwrap_or(ProtectionRequirements {
                expected_environment: environment.into(),
                max_age_seconds: 120,
                required_checks: vec!["action_rules".into(), "decoded_effects".into()],
            });
        if req.expected_environment != environment {
            return Err(error(
                "ENVIRONMENT_MISMATCH",
                "API key and action environments differ.",
            ));
        };
        stable.protection = Some(req);
        let review = self.review(&stable, cancel)?;
        Ok((stable, review))
    }
    pub fn protect_and_execute<T>(
        &self,
        action: &Action,
        execution_id: &str,
        requirements: Option<ProtectionRequirements>,
        execute: impl FnOnce(&Action, &ExecutionClaim, &Review) -> Result<T>,
        cancel: &Cancellation,
    ) -> Result<(Review, T)> {
        let (stable, review) = self.protect(action, requirements, cancel)?;
        require_executable(&stable, &review)?;
        let id = if execution_id.is_empty() {
            stable.request_id.as_str()
        } else {
            execution_id
        };
        identifier(id)?;
        let value = self.request(
            "POST",
            "/v1/security/executions/claim",
            Some(&json!({"action":stable,"execution_id":id})),
            None,
            cancel,
        )?;
        let claim: ExecutionClaim = serde_json::from_value(value)
            .map_err(|_| error("INVALID_RESPONSE", "Invalid execution claim."))?;
        if !claim.ok
            || !claim.execute
            || claim.replayed
            || claim.execution_id != id
            || claim.request_id != stable.request_id
            || claim.environment != review.environment
            || json!(claim.action_digest) != review.details["binding"]["action_digest"]
            || json!(claim.expires_at_ms) != review.details["binding"]["expires_at_ms"]
        {
            return Err(error(
                "EXECUTION_NOT_AUTHORIZED",
                "Execution already claimed or not authorized. Reconcile with the provider.",
            ));
        }
        require_executable(&stable, &review)?;
        cancel.check()?;
        let result = execute(&stable, &claim, &review)?;
        Ok((review, result))
    }
    pub fn report_execution(
        &self,
        id: &str,
        status: &str,
        reference: Option<&str>,
        cancel: &Cancellation,
    ) -> Result<Value> {
        identifier(id)?;
        if !matches!(status, "submitted" | "failed" | "unknown") {
            return Err(invalid("Invalid execution status."));
        };
        let mut body = json!({"execution_id":id,"status":status});
        if let Some(r) = reference {
            body["transaction_reference"] = json!(r)
        };
        self.request(
            "POST",
            "/v1/security/executions/report",
            Some(&body),
            None,
            cancel,
        )
    }
    pub fn fee_capabilities(&self, cancel: &Cancellation) -> Result<Value> {
        self.request("GET", "/v1/security/fees/capabilities", None, None, cancel)
    }
    pub fn quote_fee(&self, id: &str, rail: &str, cancel: &Cancellation) -> Result<Value> {
        identifier(id)?;
        if !matches!(rail, "near" | "solana" | "evm" | "bitcoin") {
            return Err(invalid("Invalid fee rail."));
        };
        self.request(
            "POST",
            "/v1/security/fees/quote",
            Some(&json!({"review_request_id":id,"rail":rail})),
            None,
            cancel,
        )
    }
    pub fn settle_fee(&self, id: &str, reference: &str, cancel: &Cancellation) -> Result<Value> {
        self.request(
            "POST",
            "/v1/security/fees/settle",
            Some(&json!({"quote_id":id,"transaction_reference":reference})),
            None,
            cancel,
        )
    }
}

pub fn with_context(action: &Action, context: serde_json::Map<String, Value>) -> Result<Action> {
    let mut stable = action.clone();
    let existing = stable.context.get_or_insert_with(Default::default);
    for (key, value) in context {
        if let Some(previous) = existing.get(&key) {
            if previous != &value {
                return Err(error(
                    "ACTION_CHANGED",
                    "Context would replace a bound field.",
                ));
            }
        };
        existing.insert(key, value);
    }
    stable.validate()?;
    Ok(stable)
}
