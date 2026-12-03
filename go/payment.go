// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 PROXIMUS Research Labs Foundation
package proximus

import (
	"context"
	"encoding/json"
	"math/big"
	"time"
)

const PaymentSecurityPricingVersion = "payment-security-power-2026-12-03-v1"

type PaymentFraction struct {
	Numerator   string `json:"numerator"`
	Denominator string `json:"denominator"`
}
type PaymentFeeInput struct{ PaymentAtomic, PaymentUsdMicros, PartnerFeeAtomic, NetworkReserveAtomic, Mode string }
type PaymentFeeEstimate struct {
	PricingVersion           string          `json:"pricing_version"`
	Mode                     string          `json:"mode"`
	PaymentAtomic            string          `json:"payment_atomic"`
	RecipientAtomic          string          `json:"recipient_atomic"`
	ProximusFeeAtomic        string          `json:"proximus_fee_atomic"`
	PartnerFeeAtomic         string          `json:"partner_fee_atomic"`
	NetworkReserveAtomic     string          `json:"network_reserve_atomic"`
	MaximumTotalAtomic       string          `json:"maximum_total_atomic"`
	ServiceFeeFractionAtomic PaymentFraction `json:"service_fee_fraction_atomic"`
}
type PaymentGasReconciliation struct {
	NetworkCostAtomic string `json:"network_cost_atomic"`
	RefundAtomic      string `json:"refund_atomic"`
	ActualTotalAtomic string `json:"actual_total_atomic"`
}

func pInt(n int64) *big.Int       { return big.NewInt(n) }
func pPow(n int64) *big.Int       { return new(big.Int).Exp(pInt(10), pInt(n), nil) }
func pAdd(a, b *big.Int) *big.Int { return new(big.Int).Add(a, b) }
func pSub(a, b *big.Int) *big.Int { return new(big.Int).Sub(a, b) }
func pMul(a, b *big.Int) *big.Int { return new(big.Int).Mul(a, b) }
func pDiv(a, b *big.Int) *big.Int { return new(big.Int).Quo(a, b) }
func pAmount(raw string, positive bool) (*big.Int, error) {
	if !match(`^(0|[1-9][0-9]{0,77})$`, raw) {
		return nil, invalid("Use a canonical unsigned integer string.")
	}
	n, _ := new(big.Int).SetString(raw, 10)
	if positive && n.Sign() == 0 {
		return nil, invalid("Payment must be positive.")
	}
	return n, nil
}

// 150 decimal places retain more than 50 guard digits at the supported maximum.
// ln uses range reduction and the convergent atanh series. exp uses range reduction
// and its Taylor series. No binary floating-point or architecture-specific math.
func pLogSeries(x, q *big.Int) *big.Int {
	z := pDiv(pMul(pSub(x, q), q), pAdd(x, q))
	z2 := pDiv(pMul(z, z), q)
	term := new(big.Int).Set(z)
	sum := pInt(0)
	for i := int64(1); term.Sign() != 0; i += 2 {
		sum.Add(sum, pDiv(term, pInt(i)))
		term = pDiv(pMul(term, z2), q)
	}
	return pMul(sum, pInt(2))
}
func pLog(x, q *big.Int) *big.Int {
	x = new(big.Int).Set(x)
	k := int64(0)
	two := pMul(q, pInt(2))
	for x.Cmp(two) >= 0 {
		x.Quo(x, pInt(2))
		k++
	}
	return pAdd(pLogSeries(x, q), pMul(pLogSeries(two, q), pInt(k)))
}
func pExp(x, q *big.Int) *big.Int {
	x = new(big.Int).Set(x)
	k := 0
	limit := pDiv(q, pInt(8))
	for x.Cmp(limit) > 0 {
		x.Quo(x, pInt(2))
		k++
	}
	sum := new(big.Int).Set(q)
	term := new(big.Int).Set(q)
	for i := int64(1); term.Sign() != 0; i++ {
		term = pDiv(pMul(term, x), pMul(q, pInt(i)))
		sum.Add(sum, term)
	}
	for ; k > 0; k-- {
		sum = pDiv(pMul(sum, sum), q)
	}
	return sum
}
func pFraction(n, d *big.Int) PaymentFraction {
	g := new(big.Int).GCD(nil, nil, n, d)
	return PaymentFraction{pDiv(n, g).String(), pDiv(d, g).String()}
}
func PaymentSecurityFeeFraction(usdMicros string) (PaymentFraction, error) {
	usd, e := pAmount(usdMicros, false)
	if e != nil {
		return PaymentFraction{}, e
	}
	if usd.Cmp(pInt(10000000)) <= 0 {
		return pFraction(pMul(pInt(750000), usd), pAdd(pInt(15000000), usd)), nil
	}
	q := pPow(150)
	anchors := [][2]int64{{10000000, 300000}, {100000000, 1000000}, {1000000000, 4000000}, {10000000000, 12000000}, {100000000000, 115000000}}
	var fee *big.Int
	for i := 1; i < len(anchors); i++ {
		upper, lower := anchors[i], anchors[i-1]
		if usd.Cmp(pInt(upper[0])) > 0 {
			continue
		}
		if usd.Cmp(pInt(upper[0])) == 0 {
			return PaymentFraction{pInt(upper[1]).String(), "1"}, nil
		}
		exponent := pDiv(pMul(pLog(pDiv(pMul(pInt(upper[1]), q), pInt(lower[1])), q), q), pLog(pDiv(pMul(pInt(upper[0]), q), pInt(lower[0])), q))
		fee = pMul(pInt(lower[1]), pExp(pDiv(pMul(pLog(pDiv(pMul(usd, q), pInt(lower[0])), q), exponent), q), q))
		break
	}
	if fee == nil {
		exponent := pDiv(pMul(q, pInt(4)), pInt(5))
		fee = pMul(pInt(115000000), pExp(pDiv(pMul(pLog(pDiv(pMul(usd, q), pInt(100000000000)), q), exponent), q), q))
	}
	scale := pPow(36)
	n, r := new(big.Int), new(big.Int)
	n.QuoRem(pMul(fee, scale), q, r)
	twice := pMul(r, pInt(2))
	if twice.Cmp(q) > 0 || (twice.Cmp(q) == 0 && n.Bit(0) == 1) {
		n.Add(n, pInt(1))
	}
	return pFraction(n, scale), nil
}
func EstimatePaymentFees(input PaymentFeeInput) (PaymentFeeEstimate, error) {
	var out PaymentFeeEstimate
	values := []string{input.PaymentAtomic, input.PaymentUsdMicros, input.PartnerFeeAtomic, input.NetworkReserveAtomic}
	n := make([]*big.Int, 4)
	for i, v := range values {
		var e error
		n[i], e = pAmount(v, i < 2)
		if e != nil {
			return out, e
		}
	}
	if input.Mode != "on_top" && input.Mode != "included" {
		return out, invalid("Unsupported payment fee mode.")
	}
	f, e := PaymentSecurityFeeFraction(input.PaymentUsdMicros)
	if e != nil {
		return out, e
	}
	fn, _ := new(big.Int).SetString(f.Numerator, 10)
	fd, _ := new(big.Int).SetString(f.Denominator, 10)
	numerator, denominator := pMul(n[0], fn), pMul(n[1], fd)
	fee := pDiv(pSub(pAdd(numerator, denominator), pInt(1)), denominator)
	fees := pAdd(pAdd(fee, n[2]), n[3])
	total, recipient := pAdd(n[0], fees), new(big.Int).Set(n[0])
	if input.Mode == "included" {
		total = new(big.Int).Set(n[0])
		recipient = pSub(n[0], fees)
	}
	if recipient.Sign() <= 0 || total.Cmp(pPow(78)) >= 0 {
		return out, invalid("Fees exceed the payment amount or supported precision.")
	}
	return PaymentFeeEstimate{PaymentSecurityPricingVersion, input.Mode, n[0].String(), recipient.String(), fee.String(), n[2].String(), n[3].String(), total.String(), PaymentFraction{numerator.String(), denominator.String()}}, nil
}
func ReconcilePaymentGas(quote PaymentFeeEstimate, actualRaw string) (PaymentGasReconciliation, error) {
	var out PaymentGasReconciliation
	if quote.PricingVersion != PaymentSecurityPricingVersion || (quote.Mode != "on_top" && quote.Mode != "included") {
		return out, invalid("Invalid payment estimate.")
	}
	n := make([]*big.Int, 7)
	for i, v := range []string{quote.PaymentAtomic, quote.RecipientAtomic, quote.MaximumTotalAtomic, quote.ProximusFeeAtomic, quote.PartnerFeeAtomic, quote.NetworkReserveAtomic, actualRaw} {
		var e error
		n[i], e = pAmount(v, i < 3)
		if e != nil {
			return out, e
		}
	}
	if n[2].Cmp(pAdd(pAdd(n[1], n[3]), pAdd(n[4], n[5]))) != 0 || (quote.Mode == "included" && n[2].Cmp(n[0]) != 0) || (quote.Mode == "on_top" && n[1].Cmp(n[0]) != 0) {
		return out, invalid("Payment estimate totals do not match.")
	}
	if n[6].Cmp(n[5]) > 0 {
		return out, fail("NETWORK_RESERVE_EXCEEDED", "Network cost exceeds the approved reserve. No additional debit is authorized.")
	}
	return PaymentGasReconciliation{n[6].String(), pSub(n[5], n[6]).String(), pAdd(pSub(n[2], n[5]), n[6]).String()}, nil
}

type PreparedPayment struct {
	Action      Action
	ExpiresAtMs int64
}
type PaymentExecution[T any] struct {
	Fees   PaymentFeeEstimate
	Review Review
	Result T
}

func PrepareAndExecutePayment[T any](ctx context.Context, input PaymentFeeInput, prepare func(context.Context, PaymentFeeEstimate) (PreparedPayment, error), reviewer Reviewer, execute func(context.Context, Action, ExecutionClaim, PaymentFeeEstimate) (T, error)) (PaymentExecution[T], error) {
	var out PaymentExecution[T]
	if e := ctx.Err(); e != nil {
		return out, e
	}
	fees, e := EstimatePaymentFees(input)
	if e != nil {
		return out, e
	}
	prepared, e := prepare(ctx, fees)
	if e != nil {
		return out, e
	}
	if e = ctx.Err(); e != nil {
		return out, e
	}
	deadline := func() error {
		if prepared.ExpiresAtMs <= time.Now().UnixMilli() || prepared.ExpiresAtMs > 9007199254740991 {
			return fail("EXPIRED_QUOTE", "Payment quote expired. Prepare and review a new payment.")
		}
		return nil
	}
	if e = deadline(); e != nil {
		return out, e
	}
	action, e := WithContext(prepared.Action, map[string]any{"payment_fee_estimate": fees, "payment_quote_expires_at_ms": prepared.ExpiresAtMs})
	if e != nil {
		return out, e
	}
	review, result, e := ReviewAndExecute(ctx, action, reviewer, func(ctx context.Context, a Action, r Review) (T, error) {
		var zero T
		if e := deadline(); e != nil {
			return zero, e
		}
		var claim ExecutionClaim
		if e := json.Unmarshal(r.Details["execution_claim"], &claim); e != nil {
			return zero, fail("EXECUTION_NOT_AUTHORIZED", "Missing execution claim.")
		}
		return execute(ctx, a, claim, fees)
	})
	return PaymentExecution[T]{fees, review, result}, e
}
