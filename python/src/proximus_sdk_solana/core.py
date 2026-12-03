# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 PROXIMUS Research Labs Foundation
from __future__ import annotations

import base64
import copy
import json
import math
import re
import socket
import threading
import urllib.error
import urllib.parse
import urllib.request
import uuid
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Literal, TypeVar

VERSION = "0.2.0-alpha.5"
Verdict = Literal["allow", "challenge", "block"]
T = TypeVar("T")


class ProximusError(Exception):
    def __init__(
        self,
        message: str,
        code: str,
        status: int | None = None,
        retry_after: str | None = None,
    ):
        super().__init__(message)
        self.code, self.status, self.retry_after = code, status, retry_after


class DecisionError(ProximusError):
    def __init__(self, review: Review):
        super().__init__(
            f"Protected action paused: {review.verdict}.", "DECISION_REQUIRED"
        )
        self.review = review


def invalid(message: str) -> Any:
    raise ProximusError(message, "VALIDATION")


def identifier(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value):
        invalid("Invalid request or event ID.")
    return value


def text(value: str, label: str, maximum: int = 256) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        invalid(f"Invalid {label}.")
    return value


def integer(value: str, label: str, maximum: int | None = None) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"0|[1-9][0-9]{0,77}", value):
        invalid(f"Use an exact non-negative integer string for {label}.")
    if maximum is not None and int(value) > maximum:
        invalid(f"{label} exceeds its maximum.")
    return value


def one_of(value: str, allowed: tuple[str, ...], label: str) -> str:
    if value not in allowed:
        invalid(f"Invalid {label}.")
    return value


def origin(value: str) -> str:
    try:
        if (
            not isinstance(value, str)
            or len(value) > 2048
            or any(ord(c) < 32 for c in value)
        ):
            invalid("Invalid application origin.")
        url = urllib.parse.urlsplit(value)
        if (
            url.scheme not in ("https", "http")
            or not url.hostname
            or url.username is not None
            or url.password is not None
        ):
            invalid("Invalid application origin.")
        _ = url.port
    except (ValueError, TypeError):
        invalid("Invalid application origin.")
    return value


def encode(value: Any, maximum: int = 65536) -> bytes:
    def visit(item: Any, depth: int = 0) -> None:
        if depth > 32:
            invalid("JSON nesting exceeds 32 levels.")
        if item is None or type(item) in (str, bool, int):
            return
        if type(item) is float and math.isfinite(item):
            return
        if type(item) is list:
            for child in item:
                visit(child, depth + 1)
            return
        if type(item) is dict and all(isinstance(k, str) for k in item):
            for child in item.values():
                visit(child, depth + 1)
            return
        invalid("Use plain JSON and exact strings for money.")

    visit(value)
    try:
        data = json.dumps(
            value, ensure_ascii=False, allow_nan=False, separators=(",", ":")
        ).encode("utf-8")
    except (ValueError, UnicodeError, OverflowError):
        invalid("Invalid JSON encoding.")
    if len(data) > maximum:
        invalid(f"Request exceeds {maximum} bytes.")
    return data


def base64_bytes(value: str, label: str, maximum: int = 32768) -> bytes:
    if not isinstance(value, str) or not value or len(value) > ((maximum + 2) // 3) * 4:
        invalid(f"Invalid {label}.")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, UnicodeError):
        invalid(f"Invalid base64 {label}.")
    if len(decoded) > maximum or base64.b64encode(decoded).decode() != value:
        invalid(f"Invalid base64 {label}.")
    return decoded


@dataclass
class Action:
    request_id: str
    network: str
    action_type: str
    origin: str
    payload: dict[str, Any]
    account: str | None = None
    context: dict[str, Any] | None = None
    user_ref_hash: str | None = None
    protection: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        result = {
            "request_id": self.request_id,
            "network": self.network,
            "action_type": self.action_type,
            "origin": self.origin,
            "payload": self.payload,
        }
        for key in ("account", "context", "user_ref_hash", "protection"):
            value = getattr(self, key)
            if value is not None:
                result[key] = value
        return copy.deepcopy(result)

    def validated(self) -> Action:
        identifier(self.request_id)
        origin(self.origin)
        networks = {
            "wallet_approval": ("bitcoin", "evm", "solana"),
            "wallet_signature": ("bitcoin", "evm", "solana"),
            "card_payment": ("bank",),
            "bank_transfer": ("bank",),
            "account_recovery": ("bank", "web"),
            "web_session": ("web",),
            "agent_action": ("agent",),
        }
        if self.network not in networks.get(self.action_type, ()):
            invalid("Unsupported action/network combination.")
        if type(self.payload) is not dict or (
            self.context is not None and type(self.context) is not dict
        ):
            invalid("Payload and context must be objects.")
        if self.account is not None:
            text(self.account, "account")
        if self.user_ref_hash is not None and (
            not isinstance(self.user_ref_hash, str)
            or not re.fullmatch(r"[a-fA-F0-9]{64}", self.user_ref_hash)
        ):
            invalid("Invalid user reference hash.")
        encode(self.to_dict())
        return copy.deepcopy(self)


@dataclass(frozen=True)
class Review:
    request_id: str
    verdict: Verdict
    risk_score: float
    environment: str
    raw: dict[str, Any] = field(repr=False)

    @classmethod
    def parse(cls, data: Any, expected_id: str) -> Review:
        if (
            not isinstance(data, dict)
            or data.get("ok") is not True
            or data.get("analysis_status") != "completed"
            or data.get("request_id") != expected_id
            or data.get("verdict") not in ("allow", "challenge", "block")
            or data.get("environment") not in ("sandbox", "production")
            or type(data.get("risk_score")) not in (int, float)
            or not 0 <= data["risk_score"] <= 1
        ):
            raise ProximusError(
                "The API did not return a valid matching decision.", "INVALID_RESPONSE"
            )
        return cls(
            data["request_id"],
            data["verdict"],
            data["risk_score"],
            data["environment"],
            copy.deepcopy(data),
        )

    def require_allow(self) -> None:
        Review.parse(self.raw, self.request_id)
        if (
            self.verdict != self.raw.get("verdict")
            or self.environment != self.raw.get("environment")
            or self.risk_score != self.raw.get("risk_score")
        ):
            raise ProximusError("The decision has been modified.", "INVALID_RESPONSE")
        if self.verdict != "allow":
            raise DecisionError(self)


Reviewer = Callable[[Action], Review]


def cancelled(cancel: threading.Event | None) -> None:
    if cancel is not None and cancel.is_set():
        raise ProximusError("Request cancelled.", "ABORTED")


def review_and_execute(
    action: Action,
    reviewer: Reviewer,
    execute: Callable[[Action, Review], T],
    *,
    cancel: threading.Event | None = None,
) -> tuple[Review, T]:
    stable = action.validated()
    cancelled(cancel)
    submitted = copy.deepcopy(stable)
    result = reviewer(submitted)
    if submitted.to_dict() != stable.to_dict():
        raise ProximusError("Reviewer changed the action.", "ACTION_CHANGED")
    if not isinstance(result, Review):
        raise ProximusError("Invalid reviewer response.", "INVALID_RESPONSE")
    checked = Review.parse(result.raw, stable.request_id)
    authorized = authorized_action(stable, checked)
    cancelled(cancel)
    return checked, execute(authorized, checked)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        return None


class Client:
    """Server-side HTTP client. Never embed a secret key in a distributed app."""

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str = "https://api.proximus.sh",
        timeout: float = 15.0,
    ):
        text(api_key, "API key", 512)
        if any(c.isspace() or ord(c) < 33 or ord(c) > 126 for c in api_key):
            invalid("Invalid API key.")
        try:
            url = urllib.parse.urlsplit(base_url)
            local = url.hostname in ("localhost", "127.0.0.1", "::1")
            if (
                not url.hostname
                or (url.scheme != "https" and not (local and url.scheme == "http"))
                or url.username is not None
                or url.password is not None
                or url.query
                or url.fragment
                or any(c.isspace() for c in base_url)
            ):
                raise ValueError()
            _ = url.port
        except (ValueError, TypeError):
            raise ProximusError(
                "Use HTTPS, or HTTP on loopback for local development.", "CONFIGURATION"
            ) from None
        if (
            type(timeout) not in (int, float)
            or not math.isfinite(timeout)
            or not 0 < timeout <= 120
        ):
            raise ProximusError("Timeout must be 0-120 seconds.", "CONFIGURATION")
        self._api_key, self.base_url, self.timeout = (
            api_key,
            base_url.rstrip("/"),
            float(timeout),
        )
        self._opener = urllib.request.build_opener(_NoRedirect())

    def request(
        self,
        path: str,
        *,
        method: str = "GET",
        body: Any = None,
        request_id: str | None = None,
        cancel: threading.Event | None = None,
    ) -> Any:
        if (
            not re.fullmatch(r"/v1/[A-Za-z0-9_/-]+", path)
            or ".." in path
            or method not in ("GET", "POST")
        ):
            invalid("Invalid API request.")
        cancelled(cancel)
        encoded = encode(body) if body is not None else None
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Accept": "application/json",
            "X-Proximus-SDK": f"python/{VERSION}",
            "User-Agent": f"proximus-sdk-python/{VERSION}",
        }
        if encoded is not None:
            headers["Content-Type"] = "application/json"
        if request_id is not None:
            headers["Idempotency-Key"] = identifier(request_id)
        request = urllib.request.Request(
            self.base_url + path, data=encoded, headers=headers, method=method
        )
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                if not 200 <= response.status < 300:
                    raise ProximusError(
                        f"Proximus API returned HTTP {response.status}.",
                        "HTTP_ERROR",
                        response.status,
                        response.headers.get("Retry-After"),
                    )
                content = response.read(1048577)
                if len(content) > 1048576:
                    raise ProximusError(
                        "API response exceeds 1 MiB.", "INVALID_RESPONSE"
                    )
            cancelled(cancel)
            try:
                return json.loads(
                    content, parse_constant=lambda _: invalid("Invalid JSON number.")
                )
            except (ValueError, UnicodeError, RecursionError, ProximusError):
                raise ProximusError(
                    "Invalid API JSON response.", "INVALID_RESPONSE"
                ) from None
        except urllib.error.HTTPError as error:
            error.close()
            raise ProximusError(
                f"Proximus API returned HTTP {error.code}.",
                "HTTP_ERROR",
                error.code,
                error.headers.get("Retry-After"),
            ) from None
        except (TimeoutError, socket.timeout):
            raise ProximusError(
                "Request timed out; retry with the same ID.", "TIMEOUT"
            ) from None
        except urllib.error.URLError as error:
            code = (
                "TIMEOUT"
                if isinstance(error.reason, (TimeoutError, socket.timeout))
                else "NETWORK_ERROR"
            )
            raise ProximusError(
                "Network request failed; retry with the same ID.", code
            ) from None
        except (OSError, ValueError):
            raise ProximusError(
                "Network request failed; retry with the same ID.", "NETWORK_ERROR"
            ) from None

    def review(
        self, action: Action, *, cancel: threading.Event | None = None
    ) -> Review:
        stable = action.validated()
        return Review.parse(
            self.request(
                "/v1/review/action",
                method="POST",
                body=stable.to_dict(),
                request_id=stable.request_id,
                cancel=cancel,
            ),
            stable.request_id,
        )

    def get_review(
        self, request_id: str, *, cancel: threading.Event | None = None
    ) -> dict[str, Any]:
        result = self.request(f"/v1/reviews/{identifier(request_id)}", cancel=cancel)
        if (
            not isinstance(result, dict)
            or result.get("ok") is not True
            or not isinstance(result.get("review"), dict)
            or result["review"].get("request_id") != request_id
        ):
            raise ProximusError("Invalid stored review response.", "INVALID_RESPONSE")
        return result["review"]

    def protect(self, action: Action, *, requirements=None, cancel=None):
        stable = action.validated()
        environment = "sandbox" if self._api_key.startswith("prox_test_") else "production"
        stable.protection = {"expected_environment": environment, "max_age_seconds": 120, "required_checks": ["action_rules", "decoded_effects"] + (["external_state"] if stable.network == "solana" else []), **(stable.protection or {}), **(requirements or {})}
        if stable.protection["expected_environment"] != environment:
            raise ProximusError("API key and action environments differ.", "ENVIRONMENT_MISMATCH")
        return stable, self.review(stable, cancel=cancel)

    def protect_and_execute(self, action: Action, execute, *, execution_id=None, requirements=None, cancel=None):
        stable, review = self.protect(action, requirements=requirements, cancel=cancel)
        require_executable(stable, review)
        execution_id = identifier(execution_id or stable.request_id)
        claim = self.request("/v1/security/executions/claim", method="POST", body={"action": stable.to_dict(), "execution_id": execution_id}, cancel=cancel)
        if not isinstance(claim, dict) or claim.get("ok") is not True or claim.get("execute") is not True or claim.get("replayed") is not False or claim.get("execution_id") != execution_id or claim.get("request_id") != stable.request_id or claim.get("environment") != review.environment or claim.get("action_digest") != review.raw["binding"]["action_digest"] or claim.get("expires_at_ms") != review.raw["binding"]["expires_at_ms"]:
            raise ProximusError("Execution already claimed or not authorized. Reconcile with the provider.", "EXECUTION_NOT_AUTHORIZED")
        require_executable(stable, review)
        cancelled(cancel)
        return review, execute(copy.deepcopy(stable), copy.deepcopy(claim), review)

    def authorize(self, action: Action, *, execution_id=None, requirements=None, cancel=None):
        def result(stable, claim, review):
            return Review.parse({**review.raw, "execution_claim": claim}, stable.request_id)
        _, authorized = self.protect_and_execute(action, result, execution_id=execution_id, requirements=requirements, cancel=cancel)
        return authorized

    def capabilities(self, *, cancel=None):
        return self.request("/v1/security/capabilities", cancel=cancel)

    def report_execution(self, execution_id, status, transaction_reference=None, *, cancel=None):
        one_of(status, ("submitted", "failed", "unknown"), "execution status")
        body = {"execution_id": identifier(execution_id), "status": status}
        if transaction_reference is not None:
            body["transaction_reference"] = text(transaction_reference, "transaction reference")
        return self.request("/v1/security/executions/report", method="POST", body=body, cancel=cancel)

    def fee_capabilities(self, *, cancel=None):
        return self.request("/v1/security/fees/capabilities", cancel=cancel)

    def quote_fee(self, review_request_id, rail, *, cancel=None):
        one_of(rail, ("near", "solana", "evm", "bitcoin"), "fee rail")
        return self.request("/v1/security/fees/quote", method="POST", body={"review_request_id": identifier(review_request_id), "rail": rail}, cancel=cancel)

    def settle_fee(self, quote_id, transaction_reference, *, cancel=None):
        return self.request("/v1/security/fees/settle", method="POST", body={"quote_id": text(quote_id, "quote ID"), "transaction_reference": text(transaction_reference, "transaction reference")}, cancel=cancel)


def require_executable(action: Action, review: Review) -> None:
    Review.parse(review.raw, action.request_id)
    review.require_allow()
    b = review.raw.get("binding")
    now = time.time() * 1000
    if not action.protection or not isinstance(b, dict) or b.get("version") != "proximus-decision-v1" or b.get("executable") is not True or b.get("environment") != action.protection["expected_environment"] or review.environment != b.get("environment") or b.get("action") != action.to_dict() or b.get("missing_checks") != [] or b.get("required_checks") != action.protection["required_checks"] or not isinstance(b.get("action_digest"), str) or not re.fullmatch(r"[a-f0-9]{64}", b["action_digest"]) or type(b.get("expires_at_ms")) is not int or not now < b["expires_at_ms"] <= now + 300000:
        raise ProximusError("Decision is stale, incomplete or does not bind this action.", "NOT_EXECUTABLE")


def request_id() -> str:
    return str(uuid.uuid4())


def with_context(action: Action, context: dict[str, Any]) -> Action:
    stable = action.validated()
    for key, value in context.items():
        if stable.context and key in stable.context and stable.context[key] != value:
            raise ProximusError("Context would replace a bound field.", "ACTION_CHANGED")
    stable.context = {**(stable.context or {}), **copy.deepcopy(context)}
    return stable.validated()


def authorized_action(original: Action, review: Review) -> Action:
    review.require_allow()
    binding = review.raw.get("binding")
    if not isinstance(binding, dict) or not isinstance(binding.get("action"), dict):
        raise ProximusError("Use a backend execution authorization, not a review-only response.", "NOT_EXECUTABLE")
    bound = Action(**copy.deepcopy(binding["action"])).validated()
    comparison = bound.to_dict()
    if original.protection is None:
        comparison.pop("protection", None)
    if comparison != original.to_dict():
        raise ProximusError("Authorization belongs to another action.", "ACTION_CHANGED")
    require_executable(bound, review)
    claim = review.raw.get("execution_claim")
    if not isinstance(claim, dict) or claim.get("ok") is not True or claim.get("execute") is not True or claim.get("replayed") is not False or claim.get("request_id") != bound.request_id or claim.get("environment") != review.environment or claim.get("action_digest") != binding["action_digest"] or claim.get("expires_at_ms") != binding["expires_at_ms"] or not isinstance(claim.get("execution_id"), str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", claim["execution_id"]):
        raise ProximusError("A fresh one-time execution authorization is required.", "EXECUTION_NOT_AUTHORIZED")
    return bound
