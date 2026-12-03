# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 PROXIMUS Research Labs Foundation
"""Exact payment estimates and guarded provider execution. No automatic transfer."""
from dataclasses import dataclass
from decimal import Decimal, localcontext, ROUND_HALF_EVEN
from fractions import Fraction
import copy
import re
import time
from .core import ProximusError, Action, Review, cancelled, with_context, review_and_execute

PAYMENT_SECURITY_PRICING_VERSION = 'payment-security-power-2026-12-03-v1'
PAYMENT_SECURITY_MAX_USD_MICROS = 10**78 - 1
PAYMENT_SECURITY_FEE_ANCHORS = ((10, '0.30'), (100, '1'), (1000, '4'), (10000, '12'), (100000, '115'))


def _amount(value, positive=False):
    if type(value) is int:
        result = value
    elif type(value) is str and re.fullmatch(r'0|[1-9][0-9]{0,77}', value):
        result = int(value)
    else:
        raise ProximusError('Use an unsigned integer or canonical integer string.', 'VALIDATION')
    if result < int(positive) or result > PAYMENT_SECURITY_MAX_USD_MICROS:
        raise ProximusError('Invalid payment amount.', 'VALIDATION')
    return result


def payment_security_fee_fraction(usd_micros):
    usd = _amount(usd_micros)
    if usd <= 10000000:
        fee = Fraction(750000 * usd, 15000000 + usd)
    else:
        with localcontext() as ctx:
            ctx.prec = 110
            ctx.rounding = ROUND_HALF_EVEN
            dollars = Decimal(usd) / 1000000
            result = None
            for (low, low_fee), (high, high_fee) in zip(PAYMENT_SECURITY_FEE_ANCHORS, PAYMENT_SECURITY_FEE_ANCHORS[1:]):
                if dollars > high:
                    continue
                if dollars == high:
                    return {'numerator': str(int(Decimal(high_fee)*1000000)), 'denominator': '1'}
                exponent = (Decimal(high_fee)/Decimal(low_fee)).ln() / (Decimal(high)/Decimal(low)).ln()
                result = Decimal(low_fee) * (dollars/low) ** exponent
                break
            if result is None:
                result = Decimal(115) * (dollars/100000) ** Decimal('0.8')
            fee = Fraction(int((result * Decimal(10)**42).to_integral_value()), 10**36)
    return {'numerator': str(fee.numerator), 'denominator': str(fee.denominator)}


@dataclass(frozen=True)
class PaymentFeeInput:
    payment_atomic: str | int
    payment_usd_micros: str | int
    partner_fee_atomic: str | int = '0'
    network_reserve_atomic: str | int = '0'
    mode: str = 'on_top'


def estimate_payment_fees(input: PaymentFeeInput):
    payment, usd = _amount(input.payment_atomic, True), _amount(input.payment_usd_micros, True)
    partner, gas = _amount(input.partner_fee_atomic), _amount(input.network_reserve_atomic)
    if input.mode not in ('on_top', 'included'):
        raise ProximusError('Unsupported payment fee mode.', 'VALIDATION')
    fee = payment_security_fee_fraction(usd)
    numerator, denominator = payment * int(fee['numerator']), usd * int(fee['denominator'])
    proximus = (numerator + denominator - 1) // denominator
    total = payment + proximus + partner + gas if input.mode == 'on_top' else payment
    recipient = payment if input.mode == 'on_top' else payment - proximus - partner - gas
    if recipient <= 0 or total > PAYMENT_SECURITY_MAX_USD_MICROS:
        raise ProximusError('Fees exceed the available payment amount or supported precision.', 'VALIDATION')
    return {'pricing_version': PAYMENT_SECURITY_PRICING_VERSION, 'mode': input.mode,
            'payment_atomic': str(payment), 'recipient_atomic': str(recipient), 'proximus_fee_atomic': str(proximus),
            'partner_fee_atomic': str(partner), 'network_reserve_atomic': str(gas), 'maximum_total_atomic': str(total),
            'service_fee_fraction_atomic': {'numerator': str(numerator), 'denominator': str(denominator)}}


def reconcile_payment_gas(quote, actual_network_cost_atomic):
    if quote.get('pricing_version') != PAYMENT_SECURITY_PRICING_VERSION or quote.get('mode') not in ('on_top', 'included'):
        raise ProximusError('Invalid payment estimate.', 'VALIDATION')
    payment, recipient, total = (_amount(quote[k], True) for k in ('payment_atomic', 'recipient_atomic', 'maximum_total_atomic'))
    proximus, partner, reserve = (_amount(quote[k]) for k in ('proximus_fee_atomic', 'partner_fee_atomic', 'network_reserve_atomic'))
    actual = _amount(actual_network_cost_atomic)
    if total != recipient + proximus + partner + reserve or (total != payment if quote['mode'] == 'included' else recipient != payment):
        raise ProximusError('Payment estimate totals do not match.', 'VALIDATION')
    if actual > reserve:
        raise ProximusError('Network cost exceeds the approved reserve. No additional debit is authorized.', 'NETWORK_RESERVE_EXCEEDED')
    return {'network_cost_atomic': str(actual), 'refund_atomic': str(reserve-actual), 'actual_total_atomic': str(total-reserve+actual)}


@dataclass(frozen=True)
class PreparedPayment:
    action: Action
    expires_at_ms: int


def prepare_and_execute_payment(input: PaymentFeeInput, prepare, reviewer, execute, *, cancel=None):
    """Prepare unsigned action, authorize exact bytes and execute once. Never retries execution."""
    cancelled(cancel)
    fees = estimate_payment_fees(input)
    prepared = prepare(copy.deepcopy(fees))
    cancelled(cancel)
    if not isinstance(prepared, PreparedPayment):
        raise ProximusError('Invalid prepared payment.', 'VALIDATION')
    deadline = prepared.expires_at_ms
    def check_deadline():
        if type(deadline) is not int or deadline > 9007199254740991 or deadline <= int(time.time()*1000):
            raise ProximusError('Payment quote expired. Prepare and review a new payment.', 'EXPIRED_QUOTE')
    check_deadline()
    action = with_context(prepared.action, {'payment_fee_estimate': fees, 'payment_quote_expires_at_ms': deadline})
    def run(authorized, review):
        check_deadline()
        return execute(authorized, copy.deepcopy(review.raw['execution_claim']), copy.deepcopy(fees))
    review, result = review_and_execute(action, reviewer, run, cancel=cancel)
    return {'fees': fees, 'review': review, 'result': result}
