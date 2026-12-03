use proximus_sdk_solana::*;
use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::mpsc,
    thread,
    time::Duration,
};
fn fixtures() -> Value {
    serde_json::from_str(include_str!("fixtures.json")).unwrap()
}
fn build(input: Value, signature: bool) -> Result<Action> {
    let _ = signature;
    let input: SolanaPayment = serde_json::from_value(input).map_err(|_| Error {
        code: "VALIDATION",
        status: None,
        retry_after: None,
        message: "Invalid fixture".into(),
    })?;
    solana_action(&input)
}
fn first_action() -> Action {
    build(fixtures()["cases"][0]["input"].clone(), false).unwrap()
}
fn decision(a: &Action, verdict: Verdict) -> Review {
    serde_json::from_value(json!({"ok":true,"request_id":a.request_id,"analysis_status":"completed","verdict":verdict,"risk_score":0.1,"environment":"sandbox"})).unwrap()
}
#[test]
fn shared_fixtures() {
    let f = fixtures();
    for c in f["cases"].as_array().unwrap() {
        let a = build(c["input"].clone(), c["signature"] == true).unwrap();
        assert_eq!(
            serde_json::to_value(a).unwrap(),
            c["expected"],
            "{}",
            c["name"]
        )
    }
    for c in f["invalid"].as_array().unwrap() {
        assert!(build(c["input"].clone(), false).is_err(), "{}", c["name"])
    }
}
#[test]
fn execution_gates() {
    let a = first_action();
    for v in [Verdict::Allow, Verdict::Challenge, Verdict::Block] {
        let mut called = false;
        let result = review_and_execute(
            &a,
            |a| Ok(authorization(a, v)),
            |_, _| {
                called = true;
                Ok("sent")
            },
            &Cancellation::new(),
        );
        assert_eq!(called, v == Verdict::Allow);
        assert_eq!(result.is_ok(), v == Verdict::Allow)
    }
    assert!(review_and_execute(
        &a,
        |a| {
            let mut r = decision(a, Verdict::Allow);
            r.request_id = "wrong".into();
            Ok(r)
        },
        |_, _| -> Result<()> { panic!("mismatched decision executed") },
        &Cancellation::new()
    )
    .is_err())
}
#[test]
fn cancelled_before_reviewer() {
    let cancel = Cancellation::new();
    cancel.cancel();
    let result: Result<(Review, ())> = review_and_execute(
        &first_action(),
        |_| panic!("called reviewer"),
        |_, _| panic!("executed"),
        &cancel,
    );
    assert_eq!(result.unwrap_err().code, "ABORTED")
}
#[test]
fn cancelled_after_reviewer() {
    let cancel = Cancellation::new();
    let result: Result<(Review, ())> = review_and_execute(
        &first_action(),
        |a| {
            cancel.cancel();
            Ok(decision(a, Verdict::Allow))
        },
        |_, _| panic!("executed"),
        &cancel,
    );
    assert_eq!(result.unwrap_err().code, "ABORTED")
}
#[test]
fn configuration_and_size() {
    for base in [
        "http://example.com",
        "https://user:secret@example.com",
        "https://example.com?x=y",
        "https://example.com#x",
    ] {
        assert!(Client::with_options("prox_test_fixture", base, Duration::from_secs(1)).is_err())
    }
    let mut a = first_action();
    a.payload.insert("large".into(), json!("x".repeat(65536)));
    assert!(a.validate().is_err())
}
// One-response loopback fixture server; it never contacts the hosted service.
fn server(
    status: u16,
    body: String,
    delay: Duration,
) -> (String, mpsc::Receiver<String>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    let worker = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut request = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = socket.read(&mut chunk).unwrap();
            if n == 0 {
                break;
            }
            request.extend_from_slice(&chunk[..n]);
            if let Some(end) = request.windows(4).position(|v| v == b"\r\n\r\n") {
                let headers = String::from_utf8_lossy(&request[..end]).to_lowercase();
                let length = headers
                    .lines()
                    .find_map(|l| {
                        l.strip_prefix("content-length:")
                            .and_then(|v| v.trim().parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                if request.len() >= end + 4 + length {
                    break;
                }
            }
        }
        let _ = tx.send(String::from_utf8(request).unwrap());
        thread::sleep(delay);
        let response=format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nLocation: /redirected\r\nRetry-After: 12\r\nConnection: close\r\n\r\n{body}",body.len());
        let _ = socket.write_all(response.as_bytes());
    });
    (format!("http://{address}"), rx, worker)
}
#[test]
fn transport_headers_and_decision() {
    let a = first_action();
    let (base, rx, worker) = server(
        200,
        serde_json::to_string(&decision(&a, Verdict::Allow)).unwrap(),
        Duration::ZERO,
    );
    let client = Client::with_options("prox_test_fixture", &base, Duration::from_secs(2)).unwrap();
    assert_eq!(
        client.review(&a, &Cancellation::new()).unwrap().verdict,
        Verdict::Allow
    );
    let request = rx.recv().unwrap();
    let headers = request.split("\r\n\r\n").next().unwrap().to_lowercase();
    assert!(headers.starts_with("post /v1/review/action"));
    assert!(headers.contains("authorization: bearer prox_test_fixture"));
    assert!(headers.contains(&format!("idempotency-key: {}", a.request_id)));
    assert!(!headers.contains("cookie:"));
    let body: Value = serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(body, serde_json::to_value(a).unwrap());
    worker.join().unwrap()
}
#[test]
fn invalid_responses() {
    let a = first_action();
    let mut missing = serde_json::to_value(decision(&a, Verdict::Allow)).unwrap();
    missing.as_object_mut().unwrap().remove("risk_score");
    let mut mismatch = decision(&a, Verdict::Allow);
    mismatch.request_id = "wrong".into();
    for body in [
        "not json".into(),
        "x".repeat(1048577),
        missing.to_string(),
        serde_json::to_string(&mismatch).unwrap(),
    ] {
        let (base, _, worker) = server(200, body, Duration::ZERO);
        let client =
            Client::with_options("prox_test_fixture", &base, Duration::from_secs(2)).unwrap();
        let result: Result<(Review, ())> = review_and_execute(
            &a,
            |a| client.review(a, &Cancellation::new()),
            |_, _| panic!("invalid response executed"),
            &Cancellation::new(),
        );
        assert!(result.is_err());
        worker.join().unwrap()
    }
}
#[test]
fn redirects_rate_limits_and_timeout() {
    for status in [302, 429] {
        let (base, _, worker) = server(status, "{}".into(), Duration::ZERO);
        let client =
            Client::with_options("prox_test_fixture", &base, Duration::from_secs(1)).unwrap();
        let e = client
            .review(&first_action(), &Cancellation::new())
            .unwrap_err();
        assert_eq!(e.status, Some(status));
        assert_eq!(e.retry_after.as_deref(), Some("12"));
        worker.join().unwrap()
    }
    let (base, _, worker) = server(200, "{}".into(), Duration::from_millis(80));
    let client =
        Client::with_options("prox_test_fixture", &base, Duration::from_millis(20)).unwrap();
    assert_eq!(
        client
            .review(&first_action(), &Cancellation::new())
            .unwrap_err()
            .code,
        "TIMEOUT"
    );
    worker.join().unwrap()
}
#[test]
fn stored_review() {
    let (base, rx, worker) = server(
        200,
        json!({"ok":true,"review":{"request_id":"stored_01"}}).to_string(),
        Duration::ZERO,
    );
    let client = Client::with_options("prox_test_fixture", &base, Duration::from_secs(1)).unwrap();
    assert_eq!(
        client
            .get_review("stored_01", &Cancellation::new())
            .unwrap()["request_id"],
        "stored_01"
    );
    assert!(rx.recv().unwrap().starts_with("GET /v1/reviews/stored_01"));
    worker.join().unwrap()
}

#[test]
fn signer_versions() {
    for c in fixtures()["cases"].as_array().unwrap() {
        let p: SolanaPayment = serde_json::from_value(c["input"].clone()).unwrap();
        let (_, signed) = review_and_sign_transaction(
            &p,
            |a| Ok(authorization(a, Verdict::Allow)),
            |tx, version| {
                assert_eq!(tx, p.transaction_base64);
                assert_eq!(version, p.version);
                Ok("signed")
            },
            &Cancellation::new(),
        )
        .unwrap();
        assert_eq!(signed, "signed");
    }
}

fn authorization(a: &Action, verdict: Verdict) -> Review {
    let mut bound = a.clone();
    bound.protection.get_or_insert(ProtectionRequirements {
        expected_environment: "sandbox".into(),
        max_age_seconds: 120,
        required_checks: vec!["action_rules".into(), "decoded_effects".into()],
    });
    let expiry = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 120000;
    let mut r = decision(a, verdict);
    r.details.insert("binding".into(),json!({"version":"proximus-decision-v1","action":bound,"environment":"sandbox","action_digest":"a".repeat(64),"executable":true,"required_checks":bound.protection.as_ref().unwrap().required_checks,"missing_checks":[],"expires_at_ms":expiry}));
    r.details.insert("execution_claim".into(),json!({"ok":true,"execution_id":a.request_id,"request_id":a.request_id,"environment":"sandbox","action_digest":"a".repeat(64),"execute":true,"replayed":false,"expires_at_ms":expiry,"expires_at":""}));
    r
}
#[test]
fn review_only_cannot_execute() {
    let a = first_action();
    let result: Result<(Review, ())> = review_and_execute(
        &a,
        |a| Ok(decision(a, Verdict::Allow)),
        |_, _| panic!("review-only response executed"),
        &Cancellation::new(),
    );
    assert!(result.is_err());
    for (field, value) in [
        ("execute", json!(false)),
        ("replayed", json!(true)),
        ("action_digest", json!("bad")),
        ("expires_at_ms", json!(0)),
        ("request_id", json!("wrong")),
    ] {
        let mut r = authorization(&a, Verdict::Allow);
        r.details.get_mut("execution_claim").unwrap()[field] = value;
        let result: Result<(Review, ())> = review_and_execute(
            &a,
            |_| Ok(r),
            |_, _| panic!("invalid claim executed"),
            &Cancellation::new(),
        );
        assert!(result.is_err());
    }
}
