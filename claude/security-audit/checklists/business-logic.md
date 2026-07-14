# Business Logic Security Checklist

## Objective
Identify flaws in business logic workflows, multi-step processes, financial calculations, state transitions, and incentive structures that can be subverted.

## Scope
Workflow definitions, state machines, financial calculations, discount/promotion logic, multi-step forms, transaction orchestration, user interaction sequences.

## Methodology

1. Understand the business domain and what constitutes "normal" behavior
2. Map all valid workflows and state transitions
3. Identify economic incentives and where users can gain advantage
4. Test for workflow sequencing violations
5. Check for race conditions in financial operations
6. Verify limits on rate, quantity, and frequency of operations

## Checks

### Workflow / State Machine
- [ ] State transitions validated server-side (not just UI-disabled buttons)
- [ ] Cannot skip steps or go backwards in workflow
- [ ] Concurrent workflow invocations handled safely
- [ ] Workflow timeouts enforced (stale sessions completing old flows)
- [ ] Idempotency keys for critical mutations

### Financial Logic
- [ ] Rounding handled correctly (no penny rounding attacks)
- [ ] Negative quantities or prices rejected
- [ ] Discount stacking prevented or explicitly capped
- [ ] Coupon/promo codes single-use and bound to account
- [ ] Currency conversion rates validated and timely
- [ ] Fee calculations auditable and deterministic
- [ ] Refunds cannot exceed original payment

### Rate / Quantity Limits
- [ ] Purchase quantity limits enforced server-side
- [ ] API rate limits per-user, not per-IP only
- [ ] Bulk operations limited in size
- [ ] Account creation rate limited (sybil attacks)
- [ ] Voting/rating limits per-user enforced

### Race Conditions
- [ ] Coupon redemption atomic (no double-use)
- [ ] Inventory decrement atomic (no overselling)
- [ ] Balance transfers atomic (no double-spend)
- [ ] Account registration race conditions prevented
- [ ] Optimistic/pessimistic locking on critical resources

### User Manipulation
- [ ] Cannot modify requests to bypass pricing
- [ ] Cannot replay requests to duplicate actions
- [ ] Cannot set arbitrary values via mass assignment
- [ ] Cannot access other users' carts or orders via IDOR
- [ ] Gift card / voucher balance manipulation prevented

### Abuse Prevention
- [ ] Automated account registration prevented (CAPTCHA or equivalent)
- [ ] Content scraping rate limited
- [ ] Search functionality cannot be abused for data extraction
- [ ] Feedback loops (user can rate own content) prevented
- [ ] Invitation/referral systems gated and limited
- [ ] Web scraping detected and mitigated

### Escrow / Dispute
- [ ] Funds held in escrow until conditions met
- [ ] Dispute resolution has timeouts
- [ ] Chargeback handling ish consistent
- [ ] Manual override actions logged and approved

### Critical Business Rules
- [ ] KYC/AML requirements verified
- [ ] Age restrictions enforced
- [ ] Geographic restrictions enforced (licensing, sanctions)
- [ ] Terms of service acceptance recorded
- [ ] GDPR consent withdrawal processed

## Evidence Required
- Workflow/state machine definitions
- Transaction handling code
- Financial calculation logic
- Promotion/discount implementation
- Rate limiting configuration
- Locking/concurrency mechanisms

## Expected Outcome
- Identified workflow bypasses and state transition violations
- Financial logic vulnerabilities
- Race condition and TOCTOU findings
- Abuse and fraud risk assessment
