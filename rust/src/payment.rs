// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PROXIMUS Research Labs Foundation
use crate::core::*;
use crate::protection::{with_context, ExecutionClaim};
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::time::{SystemTime, UNIX_EPOCH};

pub const PAYMENT_SECURITY_PRICING_VERSION: &str = "payment-security-power-2026-12-03-v1";
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PaymentFraction {
    pub numerator: String,
    pub denominator: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentFeeInput {
    pub payment_atomic: String,
    pub payment_usd_micros: String,
    pub partner_fee_atomic: String,
    pub network_reserve_atomic: String,
    pub mode: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PaymentFeeEstimate {
    pub pricing_version: String,
    pub mode: String,
    pub payment_atomic: String,
    pub recipient_atomic: String,
    pub proximus_fee_atomic: String,
    pub partner_fee_atomic: String,
    pub network_reserve_atomic: String,
    pub maximum_total_atomic: String,
    pub service_fee_fraction_atomic: PaymentFraction,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PaymentGasReconciliation {
    pub network_cost_atomic: String,
    pub refund_atomic: String,
    pub actual_total_atomic: String,
}
fn n(value: u64) -> BigUint {
    BigUint::from(value)
}
fn pow10(exponent: u32) -> BigUint {
    n(10).pow(exponent)
}
fn amount(value: &str, positive: bool) -> Result<BigUint> {
    if value.is_empty()
        || value.len() > 78
        || !value.bytes().all(|c| c.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
        || (positive && value == "0")
    {
        return Err(invalid("Use a canonical unsigned integer string."));
    }
    BigUint::parse_bytes(value.as_bytes(), 10).ok_or_else(|| invalid("Invalid payment amount."))
}
fn fraction(numerator: BigUint, denominator: BigUint) -> PaymentFraction {
    let (mut a, mut b) = (numerator.clone(), denominator.clone());
    while b != n(0) {
        let remainder = &a % &b;
        a = b;
        b = remainder;
    }
    PaymentFraction {
        numerator: (&numerator / &a).to_string(),
        denominator: (&denominator / &a).to_string(),
    }
}
// 150-place fixed-point arithmetic with range reduction. Positive arguments only.
fn log_series(x: &BigUint, q: &BigUint) -> BigUint {
    let z = (x - q) * q / (x + q);
    let z2 = &z * &z / q;
    let (mut term, mut sum, mut i) = (z, n(0), 1u64);
    while term != n(0) {
        sum += &term / i;
        term = term * &z2 / q;
        i += 2;
    }
    sum * 2u32
}
fn log_fixed(x: &BigUint, q: &BigUint) -> BigUint {
    let (mut x, mut k) = (x.clone(), 0u32);
    let two = q * 2u32;
    while x >= two {
        x /= 2u32;
        k += 1;
    }
    log_series(&x, q) + log_series(&two, q) * k
}
fn exp_fixed(x: &BigUint, q: &BigUint) -> BigUint {
    let (mut x, mut k) = (x.clone(), 0u32);
    let limit = q / 8u32;
    while x > limit {
        x /= 2u32;
        k += 1;
    }
    let (mut sum, mut term, mut i) = (q.clone(), q.clone(), 1u64);
    while term != n(0) {
        term = term * &x / (q * i);
        sum += &term;
        i += 1;
    }
    for _ in 0..k {
        sum = &sum * &sum / q;
    }
    sum
}
pub fn payment_security_fee_fraction(usd_micros: &str) -> Result<PaymentFraction> {
    let usd = amount(usd_micros, false)?;
    if usd <= n(10000000) {
        return Ok(fraction(n(750000) * &usd, n(15000000) + usd));
    }
    let q = pow10(150);
    let anchors = [
        (10000000u64, 300000u64),
        (100000000, 1000000),
        (1000000000, 4000000),
        (10000000000, 12000000),
        (100000000000, 115000000),
    ];
    let mut fee = None;
    for pair in anchors.windows(2) {
        let (lower, upper) = (pair[0], pair[1]);
        if usd > n(upper.0) {
            continue;
        }
        if usd == n(upper.0) {
            return Ok(PaymentFraction {
                numerator: upper.1.to_string(),
                denominator: "1".into(),
            });
        }
        let exponent = log_fixed(&(n(upper.1) * &q / n(lower.1)), &q) * &q
            / log_fixed(&(n(upper.0) * &q / n(lower.0)), &q);
        fee = Some(
            n(lower.1)
                * exp_fixed(
                    &(log_fixed(&(&usd * &q / n(lower.0)), &q) * exponent / &q),
                    &q,
                ),
        );
        break;
    }
    let fee = fee.unwrap_or_else(|| {
        n(115000000)
            * exp_fixed(
                &(log_fixed(&(&usd * &q / n(100000000000)), &q) * 4u32 / 5u32),
                &q,
            )
    });
    let scale = pow10(36);
    let raw = fee * &scale;
    let (mut rounded, remainder) = (&raw / &q, &raw % &q);
    let twice = &remainder * 2u32;
    if twice > q || (twice == q && &rounded % 2u32 == n(1)) {
        rounded += 1u32;
    }
    Ok(fraction(rounded, scale))
}
pub fn estimate_payment_fees(input: &PaymentFeeInput) -> Result<PaymentFeeEstimate> {
    let payment = amount(&input.payment_atomic, true)?;
    let usd = amount(&input.payment_usd_micros, true)?;
    let partner = amount(&input.partner_fee_atomic, false)?;
    let gas = amount(&input.network_reserve_atomic, false)?;
    if input.mode != "on_top" && input.mode != "included" {
        return Err(invalid("Unsupported payment fee mode."));
    }
    let f = payment_security_fee_fraction(&input.payment_usd_micros)?;
    let numerator = &payment * BigUint::parse_bytes(f.numerator.as_bytes(), 10).unwrap();
    let denominator = &usd * BigUint::parse_bytes(f.denominator.as_bytes(), 10).unwrap();
    let fee = (&numerator + &denominator - 1u32) / &denominator;
    let fees = &fee + &partner + &gas;
    if input.mode == "included" && fees >= payment {
        return Err(invalid("Fees exceed the available payment amount."));
    }
    let (total, recipient) = if input.mode == "on_top" {
        (&payment + &fees, payment.clone())
    } else {
        (payment.clone(), &payment - &fees)
    };
    if total >= pow10(78) {
        return Err(invalid("Payment exceeds supported precision."));
    }
    Ok(PaymentFeeEstimate {
        pricing_version: PAYMENT_SECURITY_PRICING_VERSION.into(),
        mode: input.mode.clone(),
        payment_atomic: payment.to_string(),
        recipient_atomic: recipient.to_string(),
        proximus_fee_atomic: fee.to_string(),
        partner_fee_atomic: partner.to_string(),
        network_reserve_atomic: gas.to_string(),
        maximum_total_atomic: total.to_string(),
        service_fee_fraction_atomic: PaymentFraction {
            numerator: numerator.to_string(),
            denominator: denominator.to_string(),
        },
    })
}
pub fn reconcile_payment_gas(
    quote: &PaymentFeeEstimate,
    actual_network_cost_atomic: &str,
) -> Result<PaymentGasReconciliation> {
    if quote.pricing_version != PAYMENT_SECURITY_PRICING_VERSION
        || (quote.mode != "on_top" && quote.mode != "included")
    {
        return Err(invalid("Invalid payment estimate."));
    }
    let payment = amount(&quote.payment_atomic, true)?;
    let recipient = amount(&quote.recipient_atomic, true)?;
    let total = amount(&quote.maximum_total_atomic, true)?;
    let fee = amount(&quote.proximus_fee_atomic, false)?;
    let partner = amount(&quote.partner_fee_atomic, false)?;
    let reserve = amount(&quote.network_reserve_atomic, false)?;
    let actual = amount(actual_network_cost_atomic, false)?;
    if total != &recipient + fee + partner + &reserve
        || (quote.mode == "included" && total != payment)
        || (quote.mode == "on_top" && recipient != payment)
    {
        return Err(invalid("Payment estimate totals do not match."));
    }
    if actual > reserve {
        return Err(error(
            "NETWORK_RESERVE_EXCEEDED",
            "Network cost exceeds the approved reserve. No additional debit is authorized.",
        ));
    }
    Ok(PaymentGasReconciliation {
        network_cost_atomic: actual.to_string(),
        refund_atomic: (&reserve - &actual).to_string(),
        actual_total_atomic: (total - reserve + actual).to_string(),
    })
}
pub struct PreparedPayment {
    pub action: Action,
    pub expires_at_ms: u64,
}
pub struct PaymentExecution<T> {
    pub fees: PaymentFeeEstimate,
    pub review: Review,
    pub result: T,
}
fn check_deadline(deadline: u64) -> Result<()> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| error("CONFIGURATION", "System clock unavailable."))?
        .as_millis();
    if deadline as u128 <= now || deadline > 9007199254740991 {
        return Err(error(
            "EXPIRED_QUOTE",
            "Payment quote expired. Prepare and review a new payment.",
        ));
    }
    Ok(())
}
pub fn prepare_and_execute_payment<T>(
    input: &PaymentFeeInput,
    prepare: impl FnOnce(&PaymentFeeEstimate) -> Result<PreparedPayment>,
    reviewer: impl FnOnce(&Action) -> Result<Review>,
    execute: impl FnOnce(&Action, &ExecutionClaim, &PaymentFeeEstimate) -> Result<T>,
    cancel: &Cancellation,
) -> Result<PaymentExecution<T>> {
    cancel.check()?;
    let fees = estimate_payment_fees(input)?;
    let prepared = prepare(&fees)?;
    cancel.check()?;
    check_deadline(prepared.expires_at_ms)?;
    let context =
        json!({"payment_fee_estimate":fees,"payment_quote_expires_at_ms":prepared.expires_at_ms})
            .as_object()
            .unwrap()
            .clone();
    let action = with_context(&prepared.action, context)?;
    let (review, result) = review_and_execute(
        &action,
        reviewer,
        |authorized, review| {
            check_deadline(prepared.expires_at_ms)?;
            let claim: ExecutionClaim = serde_json::from_value(
                review
                    .details
                    .get("execution_claim")
                    .cloned()
                    .unwrap_or_default(),
            )
            .map_err(|_| error("EXECUTION_NOT_AUTHORIZED", "Missing execution claim."))?;
            execute(authorized, &claim, &fees)
        },
        cancel,
    )?;
    Ok(PaymentExecution {
        fees,
        review,
        result,
    })
}
