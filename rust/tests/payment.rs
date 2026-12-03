use proximus_sdk_solana::*;
use serde_json::{json, Value};
use std::cell::Cell;
use std::time::{SystemTime, UNIX_EPOCH};
fn input() -> PaymentFeeInput {
    PaymentFeeInput {
        payment_atomic: "100000000".into(),
        payment_usd_micros: "100000000".into(),
        partner_fee_atomic: "500000".into(),
        network_reserve_atomic: "200000".into(),
        mode: "on_top".into(),
    }
}
#[test]
fn shared_payment_contract() {
    let fixture: Value = serde_json::from_str(include_str!("payment-fixtures.json")).unwrap();
    for f in fixture["fractions"].as_array().unwrap() {
        let got = payment_security_fee_fraction(f["usd"].as_str().unwrap()).unwrap();
        assert_eq!(
            json!(got),
            json!({"numerator":f["numerator"],"denominator":f["denominator"]}),
            "{}",
            f["usd"]
        );
    }
    for f in fixture["estimates"].as_array().unwrap() {
        let i = &f["input"];
        let input = PaymentFeeInput {
            payment_atomic: i["paymentAtomic"].as_str().unwrap().into(),
            payment_usd_micros: i["paymentUsdMicros"].as_str().unwrap().into(),
            partner_fee_atomic: i["partnerFeeAtomic"].as_str().unwrap().into(),
            network_reserve_atomic: i["networkReserveAtomic"].as_str().unwrap().into(),
            mode: i["mode"].as_str().unwrap().into(),
        };
        assert_eq!(
            json!(estimate_payment_fees(&input).unwrap()),
            f["expected"],
            "{}",
            input.payment_usd_micros
        );
    }
}
#[test]
fn validation_and_reserve() {
    let q = estimate_payment_fees(&input()).unwrap();
    assert_eq!(q.maximum_total_atomic, "101700000");
    let gas = reconcile_payment_gas(&q, "120000").unwrap();
    assert_eq!(gas.refund_atomic, "80000");
    assert_eq!(gas.actual_total_atomic, "101620000");
    assert_eq!(
        reconcile_payment_gas(&q, "200001").unwrap_err().code,
        "NETWORK_RESERVE_EXCEEDED"
    );
    let mut bad = q;
    bad.maximum_total_atomic = "1".into();
    assert!(reconcile_payment_gas(&bad, "0").is_err());
    for value in ["-1", "01", "1.2", "", &"9".repeat(79)] {
        let mut i = input();
        i.payment_atomic = value.into();
        assert!(estimate_payment_fees(&i).is_err());
    }
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}
fn action() -> Action {
    serde_json::from_value(json!({"request_id":"order","network":"bank","action_type":"card_payment","origin":"https://shop.example","payload":{"amount_minor":"10170"}})).unwrap()
}
fn authorize(a: &Action) -> Result<Review> {
    let mut bound = json!(a);
    bound["protection"] = json!({"expected_environment":"production","max_age_seconds":120,"required_checks":["action_rules","decoded_effects"]});
    let expiry = now() + 120000;
    Ok(serde_json::from_value(json!({"ok":true,"request_id":a.request_id,"analysis_status":"completed","verdict":"allow","risk_score":0,"environment":"production","binding":{"version":"proximus-decision-v1","executable":true,"action":bound,"environment":"production","action_digest":"a".repeat(64),"missing_checks":[],"required_checks":["action_rules","decoded_effects"],"expires_at_ms":expiry},"execution_claim":{"ok":true,"execute":true,"replayed":false,"execution_id":a.request_id,"request_id":a.request_id,"environment":"production","action_digest":"a".repeat(64),"expires_at_ms":expiry,"expires_at":"2099-01-01T00:00:00Z"}})).unwrap())
}
#[test]
fn guarded_execution() {
    let calls = Cell::new(0);
    let cancel = Cancellation::default();
    let prepare = |_: &PaymentFeeEstimate| {
        Ok(PreparedPayment {
            action: action(),
            expires_at_ms: now() + 60000,
        })
    };
    let execute = |_: &Action, _: &ExecutionClaim, _: &PaymentFeeEstimate| {
        calls.set(calls.get() + 1);
        Ok("submitted")
    };
    let result =
        prepare_and_execute_payment(&input(), prepare, authorize, execute, &cancel).unwrap();
    assert_eq!(result.result, "submitted");
    assert_eq!(calls.get(), 1);
    calls.set(0);
    for kind in ["block", "replay", "changed"] {
        let bad = |a: &Action| {
            let r = authorize(a)?;
            let mut v = json!(r);
            match kind {
                "block" => v["verdict"] = json!("block"),
                "replay" => v["execution_claim"]["replayed"] = json!(true),
                _ => v["binding"]["action"]["payload"]["amount_minor"] = json!("1"),
            };
            Ok(serde_json::from_value(v).unwrap())
        };
        assert!(prepare_and_execute_payment(&input(), prepare, bad, execute, &cancel).is_err());
    }
    assert_eq!(calls.get(), 0);
    assert!(prepare_and_execute_payment(
        &input(),
        |_| Ok(PreparedPayment {
            action: action(),
            expires_at_ms: 0
        }),
        authorize,
        execute,
        &cancel
    )
    .is_err());
    let uncertain = |_: &Action, _: &ExecutionClaim, _: &PaymentFeeEstimate| -> Result<()> {
        calls.set(calls.get() + 1);
        Err(Error {
            code: "PROVIDER",
            message: "connection lost".into(),
            status: None,
            retry_after: None,
        })
    };
    assert!(prepare_and_execute_payment(&input(), prepare, authorize, uncertain, &cancel).is_err());
    assert_eq!(calls.get(), 1);
    cancel.cancel();
    assert!(prepare_and_execute_payment(&input(), prepare, authorize, execute, &cancel).is_err());
    assert_eq!(calls.get(), 1);
}
