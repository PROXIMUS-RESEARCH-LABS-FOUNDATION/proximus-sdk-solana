import copy
import json
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))
from proximus_sdk_solana import *

FIXTURES = json.loads((Path(__file__).parent / "fixtures.json").read_text())


def build(value, signature=False):
    value = copy.deepcopy(value)
    value["transfers"] = [SolanaTransfer(**t) for t in value.get("transfers", [])]
    return solana_action(SolanaPayment(**value))


def authorization(action, verdict="allow"):
    bound = copy.deepcopy(action.to_dict())
    bound.setdefault("protection", {"expected_environment":"sandbox","max_age_seconds":120,"required_checks":["action_rules","decoded_effects"]})
    env=bound["protection"]["expected_environment"]; expiry=int(time.time()*1000)+120000
    return Review.parse({"ok":True,"request_id":action.request_id,"analysis_status":"completed","verdict":verdict,"risk_score":0,"environment":env,
      "binding":{"version":"proximus-decision-v1","action":bound,"environment":env,"action_digest":"a"*64,"executable":True,"required_checks":bound["protection"]["required_checks"],"missing_checks":[],"expires_at_ms":expiry},
      "execution_claim":{"ok":True,"execution_id":action.request_id,"request_id":action.request_id,"environment":env,"action_digest":"a"*64,"execute":True,"replayed":False,"expires_at_ms":expiry}}, action.request_id)

class ContractTests(unittest.TestCase):
    def test_cross_language_fixtures(self):
        for case in FIXTURES["cases"]:
            with self.subTest(case=case["name"]):
                self.assertEqual(
                    build(case["input"], case.get("signature", False)).to_dict(),
                    case["expected"],
                )

    def test_invalid_inputs(self):
        for case in FIXTURES["invalid"]:
            with (
                self.subTest(case=case["name"]),
                self.assertRaises((ProximusError, ValueError, TypeError)),
            ):
                build(case["input"])

    def test_execution_gate_and_matching_id(self):
        action = build(FIXTURES["cases"][0]["input"])
        for verdict in ("allow", "challenge", "block"):
            calls = []
            reviewer = lambda a: authorization(a, verdict)
            if verdict == "allow":
                review, result = review_and_execute(
                    action, reviewer, lambda a, r: calls.append(a.request_id) or "sent"
                )
                self.assertEqual(result, "sent")
                self.assertEqual(calls, [action.request_id])
            else:
                with self.assertRaises(ProximusError) as caught:
                    review_and_execute(
                        action, reviewer, lambda *_: calls.append("sent")
                    )
                self.assertEqual(caught.exception.code, "DECISION_REQUIRED")
                self.assertFalse(calls)
        with self.assertRaises(ProximusError):
            review_and_execute(
                action,
                lambda _: Review.parse(
                    {
                        "ok": True,
                        "request_id": "other",
                        "analysis_status": "completed",
                        "verdict": "allow",
                        "risk_score": 0.1,
                        "environment": "sandbox",
                    },
                    "other",
                ),
                lambda *_: self.fail("executed mismatched decision"),
            )

    def test_review_only_and_invalid_claims_cannot_execute(self):
        action=build(FIXTURES["cases"][0]["input"])
        review=authorization(action)
        for field,value in [("execute",False),("replayed",True),("action_digest","bad"),("expires_at_ms",0),("request_id","other")]:
            bad=copy.deepcopy(review)
            bad.raw["execution_claim"][field]=value
            with self.assertRaises(ProximusError):
                review_and_execute(action,lambda _:bad,lambda *_:self.fail("invalid claim executed"))
        review.raw.pop("binding")
        with self.assertRaises(ProximusError):
            review_and_execute(action,lambda _:review,lambda *_:self.fail("review-only response executed"))

    def test_reviewer_mutation(self):
        action = build(FIXTURES["cases"][0]["input"])

        def reviewer(a):
            a.payload["tampered"] = True
            return Review.parse(
                {
                    "ok": True,
                    "request_id": a.request_id,
                    "analysis_status": "completed",
                    "verdict": "allow",
                    "risk_score": 0,
                    "environment": "sandbox",
                },
                a.request_id,
            )

        with self.assertRaises(ProximusError) as caught:
            review_and_execute(
                action, reviewer, lambda *_: self.fail("executed modified action")
            )
        self.assertEqual(caught.exception.code, "ACTION_CHANGED")
        self.assertNotIn("tampered", action.payload)

    def test_cancellation_and_configuration(self):
        stop = threading.Event()
        stop.set()
        with self.assertRaises(ProximusError):
            review_and_execute(
                build(FIXTURES["cases"][0]["input"]),
                lambda _: self.fail("called reviewer"),
                lambda *_: None,
                cancel=stop,
            )
        for base in (
            "http://example.com",
            "https://user:secret@example.com",
            "https://example.com?q=x",
            "https://example.com#x",
        ):
            with self.subTest(base=base), self.assertRaises(ProximusError):
                Client("prox_test_fixture", base_url=base)

    def test_oversized_payload(self):
        action = build(FIXTURES["cases"][0]["input"])
        action.payload["large"] = "x" * 65536
        with self.assertRaises(ProximusError):
            action.validated()


class TransportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.received = []
        cls.mode = "ok"

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                self.do_POST()

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                request = json.loads(body) if body else {}
                cls.received.append((self.path, dict(self.headers), request))
                status = (
                    302
                    if cls.mode == "redirect"
                    else 429
                    if cls.mode == "rate_limit"
                    else 200
                )
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Retry-After", "12")
                self.send_header("Location", "/redirected")
                self.end_headers()
                response = {
                    "ok": True,
                    "request_id": request.get("request_id"),
                    "analysis_status": "completed",
                    "verdict": "allow",
                    "risk_score": 0.1,
                    "environment": "sandbox",
                }
                if cls.mode == "mismatch":
                    response["request_id"] = "other"
                if cls.mode == "missing_score":
                    del response["risk_score"]
                if cls.mode == "nan_score":
                    response["risk_score"] = float("nan")
                if cls.mode == "pending":
                    response["analysis_status"] = "pending"
                if cls.mode == "stored":
                    response = {
                        "ok": True,
                        "review": {"request_id": self.path.rsplit("/", 1)[-1]},
                    }
                data = (
                    b"not json"
                    if cls.mode == "bad_json"
                    else b"x" * 1048577
                    if cls.mode == "huge"
                    else json.dumps(response).encode()
                )
                if cls.mode == "timeout":
                    time.sleep(0.08)
                try:
                    self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError):
                    pass

        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def setUp(self):
        type(self).mode = "ok"
        type(self).received.clear()

    def client(self, **kwargs):
        return Client("prox_test_fixture", base_url=self.base, **kwargs)

    def test_headers_decision_and_exact_amount(self):
        action = build(FIXTURES["cases"][0]["input"])
        self.assertEqual(self.client().review(action).verdict, "allow")
        path, headers, body = self.received[-1]
        self.assertEqual(path, "/v1/review/action")
        headers = {k.lower(): v for k, v in headers.items()}
        self.assertEqual(headers["authorization"], "Bearer prox_test_fixture")
        self.assertEqual(headers["user-agent"], "proximus-sdk-" + headers["x-proximus-sdk"])
        self.assertEqual(headers["idempotency-key"], action.request_id)
        self.assertEqual(body, action.to_dict())
        self.assertNotIn("cookie", headers)

    def test_redirects_and_rate_limits_are_not_retried(self):
        for mode, status in [("redirect", 302), ("rate_limit", 429)]:
            type(self).mode = mode
            self.received.clear()
            with self.assertRaises(ProximusError) as caught:
                self.client().review(build(FIXTURES["cases"][0]["input"]))
            self.assertEqual(caught.exception.status, status)
            self.assertEqual(caught.exception.retry_after, "12")
            self.assertEqual(len(self.received), 1)

    def test_invalid_response_cannot_execute(self):
        for mode in (
            "mismatch",
            "missing_score",
            "nan_score",
            "pending",
            "bad_json",
            "huge",
        ):
            type(self).mode = mode
            with self.subTest(mode=mode), self.assertRaises(ProximusError):
                review_and_execute(
                    build(FIXTURES["cases"][0]["input"]),
                    self.client().review,
                    lambda *_: self.fail("invalid response executed"),
                )

    def test_timeout(self):
        type(self).mode = "timeout"
        with self.assertRaises(ProximusError) as caught:
            self.client(timeout=0.02).review(build(FIXTURES["cases"][0]["input"]))
        self.assertEqual(caught.exception.code, "TIMEOUT")

    def test_get_review(self):
        type(self).mode = "stored"
        self.assertEqual(
            self.client().get_review("stored_01")["request_id"], "stored_01"
        )


class DomainTests(unittest.TestCase):
    def test_version_and_signer(self):
        for fixture in FIXTURES["cases"]:
            value = copy.deepcopy(fixture["input"])
            value["transfers"] = [SolanaTransfer(**t) for t in value["transfers"]]
            calls = []
            review_and_sign_transaction(
                SolanaPayment(**value),
                lambda a: authorization(a),
                lambda tx, version: calls.append((tx, version)),
            )
            self.assertEqual(calls, [(value["transaction_base64"], value["version"])])


if __name__ == "__main__":
    unittest.main()
