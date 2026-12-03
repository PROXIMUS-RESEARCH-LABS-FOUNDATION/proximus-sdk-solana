use proximus_sdk_solana::*;
use serde_json::json;
use std::time::{SystemTime, UNIX_EPOCH};
#[test]
fn protected_binding() {
    let action:Action=serde_json::from_value(json!({"request_id":"order","network":"bank","action_type":"card_payment","origin":"https://shop.example","payload":{"amount_minor":"9007199254740993"},"protection":{"expected_environment":"production","max_age_seconds":120,"required_checks":["action_rules","decoded_effects"]}})).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let data = json!({"ok":true,"request_id":"order","analysis_status":"completed","verdict":"allow","risk_score":0,"environment":"production","binding":{"version":"proximus-decision-v1","action":action,"action_digest":"a".repeat(64),"environment":"production","executable":true,"expires_at_ms":now+120000,"required_checks":["action_rules","decoded_effects"],"missing_checks":[]}});
    let review: Review = serde_json::from_value(data.clone()).unwrap();
    require_executable(&action, &review).unwrap();
    for (field, value) in [
        ("executable", json!(false)),
        ("environment", json!("sandbox")),
        ("expires_at_ms", json!(0)),
        ("missing_checks", json!(["decoded_effects"])),
        ("action", json!({})),
    ] {
        let mut bad = data.clone();
        bad["binding"][field] = value;
        let review: Review = serde_json::from_value(bad).unwrap();
        assert!(require_executable(&action, &review).is_err());
    }
}
