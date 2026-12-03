# SPDX-License-Identifier: Apache-2.0
from dataclasses import dataclass, field
from .core import (
    Action,
    Client,
    Reviewer,
    base64_bytes,
    integer,
    invalid,
    one_of,
    review_and_execute,
)

ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def public_key(value: str) -> str:
    if (
        not isinstance(value, str)
        or not 32 <= len(value) <= 44
        or any(c not in ALPHABET for c in value)
    ):
        invalid("Invalid Solana public key.")
    number = 0
    for char in value:
        number = number * 58 + ALPHABET.index(char)
    if (number.bit_length() + 7) // 8 + len(value) - len(value.lstrip("1")) != 32:
        invalid("Invalid Solana public key length.")
    return value


@dataclass
class SolanaTransfer:
    recipient: str
    lamports: str


@dataclass
class SolanaPayment:
    request_id: str
    origin: str
    cluster: str
    account: str
    transaction_base64: str
    version: str | int
    transfers: list[SolanaTransfer] = field(default_factory=list)


def solana_action(payment: SolanaPayment) -> Action:
    one_of(
        payment.cluster, ("mainnet-beta", "devnet", "testnet", "localnet"), "cluster"
    )
    if not (
        payment.version == "legacy"
        or type(payment.version) is int
        and payment.version in (0, 1)
    ):
        invalid("Use legacy, version 0 or version 1.")
    base64_bytes(payment.transaction_base64, "transaction", 16384)
    if len(payment.transfers) > 128:
        invalid("Too many transfers.")
    transfers = [
        {
            "recipient": public_key(t.recipient),
            "lamports": integer(t.lamports, "lamports", 2**64 - 1),
        }
        for t in payment.transfers
    ]
    return Action(
        payment.request_id,
        "solana",
        "wallet_signature",
        payment.origin,
        {
            "transaction_base64": payment.transaction_base64,
            "transaction_version": payment.version,
            "transfers": transfers,
        },
        account=public_key(payment.account),
        context={"cluster": payment.cluster},
    ).validated()


def review_and_sign_transaction(
    payment: SolanaPayment, reviewer: Reviewer, sign, *, cancel=None
):
    return review_and_execute(
        solana_action(payment),
        reviewer,
        lambda action, _: sign(
            action.payload["transaction_base64"], action.payload["transaction_version"]
        ),
        cancel=cancel,
    )


class SolanaClient(Client):
    def review_transaction(self, payment: SolanaPayment, *, cancel=None):
        return self.review(solana_action(payment), cancel=cancel)
