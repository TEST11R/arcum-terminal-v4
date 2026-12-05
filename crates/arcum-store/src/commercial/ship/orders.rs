//! Ship-commercial budget reservation and acquisition state. The independent
//! capacity RACK is never mutated in this commit. Unknown remote outcomes
//! preserve holds. No payment processor, provider send, or automatic reclaim.
use super::super::capacity::{CapacityWriter, Reservation};
use super::*;
use arcum_domain::marketplace::{Budget, Currency, Order, OrderState, VerifiedAllocation};
use arcum_domain::ship::ShipContext;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BudgetHold {
    pub id: Uuid,
    pub budget: Uuid,
    pub order: Uuid,
    pub quote: Uuid,
    pub ship: Uuid,
    pub currency: Currency,
    pub amount_minor: u64,
    pub active: bool,
    pub revision: u64,
}
#[derive(Clone, Debug)]
pub struct FundingEvidence {
    pub event: Uuid,
    pub ship: Uuid,
    pub currency: Currency,
    pub amount_minor: u64,
    pub independently_confirmed: bool,
    pub evidence: [u8; 32],
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FundingReceipt {
    budget: Uuid,
    amount_minor: u64,
    evidence: [u8; 32],
}
fn budget_key(c: Currency) -> String {
    format!("@budget/{}", String::from_utf8_lossy(&c.code()))
}
fn domain_error(e: marketplace::Error) -> StoreError {
    match e {
        marketplace::Error::Stale | marketplace::Error::Conflict | marketplace::Error::Capacity => {
            StoreError::Conflict
        }
        marketplace::Error::Overflow => StoreError::Limit,
        _ => StoreError::Denied,
    }
}
impl ShipCommercial {
    fn budget_at(&self, f: &Fence, c: Currency) -> Result<Option<Record<Budget>>, StoreError> {
        let r = self.0.get::<Budget>(f, &budget_key(c), "BUDGET")?;
        if r.as_ref().is_some_and(|r| {
            r.value.id.is_nil()
                || r.value.ship != self.0.scope.tenant
                || r.value.currency != c
                || r.value.revision != r.rev
                || r.value
                    .available_minor
                    .checked_add(r.value.reserved_minor)
                    .is_none()
        }) {
            return Err(StoreError::Decode);
        }
        Ok(r)
    }
    /// Only an independently reconciled accounting funding event can increase
    /// the budget. No customer/provider-supplied balance is accepted.
    pub fn credit_budget(&self, id: Uuid, e: &FundingEvidence) -> Result<Budget, StoreError> {
        let scope = self.0.scope;
        if id.is_nil()
            || e.event.is_nil()
            || e.ship != scope.tenant
            || e.amount_minor == 0
            || !e.independently_confirmed
            || e.evidence == [0; 32]
        {
            return Err(StoreError::Denied);
        }
        let f = self.0.fence()?;
        let old = self.budget_at(&f, e.currency)?;
        let receipt = FundingReceipt {
            budget: id,
            amount_minor: e.amount_minor,
            evidence: e.evidence,
        };
        let key = format!("@funding/{}", e.event);
        if let Some(r) = self.0.get::<FundingReceipt>(&f, &key, "FUNDING")? {
            if r.rev != 1 || r.value != receipt {
                return Err(StoreError::Conflict);
            }
            let b = old.ok_or(StoreError::Decode)?.value;
            if b.id != id {
                return Err(StoreError::Conflict);
            }
            self.0.check(&f)?;
            return Ok(b);
        }
        let mut b = old.as_ref().map(|r| r.value.clone()).unwrap_or(Budget {
            id,
            ship: scope.tenant,
            currency: e.currency,
            available_minor: 0,
            reserved_minor: 0,
            revision: 0,
        });
        if b.id != id {
            return Err(StoreError::Conflict);
        }
        b.available_minor = b
            .available_minor
            .checked_add(e.amount_minor)
            .ok_or(StoreError::Limit)?;
        b.available_minor
            .checked_add(b.reserved_minor)
            .ok_or(StoreError::Limit)?;
        b.revision = b.revision.checked_add(1).ok_or(StoreError::Limit)?;
        let row = Row::new(scope, budget_key(e.currency), "BUDGET", &b, b.revision)?;
        let event = Row::new(scope, key, "FUNDING", &receipt, 1)?;
        if let Some(r) = old {
            self.0
                .commit(&f, vec![(r.row, r.version, row)], vec![event])?;
        } else {
            self.0.commit(&f, vec![], vec![row, event])?;
        }
        Ok(b)
    }
    fn order_at(&self, f: &Fence, id: Uuid) -> Result<Record<Order>, StoreError> {
        let r = self
            .0
            .get::<Order>(f, &format!("@order/{id}"), "ORDER")?
            .ok_or(StoreError::Missing)?;
        let o = &r.value;
        if o.id != id
            || o.quote.ship != self.0.scope.tenant
            || o.revision != r.rev
            || o.reservation.is_nil()
            || o.actor.is_nil()
            || o.idempotency.is_nil()
            || o.grant.is_nil()
            || o.provider.is_nil()
            || o.provider_ship.is_nil()
            || o.underlying.is_nil()
            || o.quote != self.quote_at(f, o.quote.id)?
        {
            return Err(StoreError::Decode);
        }
        Ok(r)
    }
    fn hold_at(&self, f: &Fence, o: &Order) -> Result<Record<BudgetHold>, StoreError> {
        let r = self
            .0
            .get::<BudgetHold>(f, &format!("@budget-hold/{}", o.reservation), "BUDGET_HOLD")?
            .ok_or(StoreError::Missing)?;
        let h = &r.value;
        if h.id != o.reservation
            || h.order != o.id
            || h.quote != o.quote.id
            || h.ship != o.quote.ship
            || h.currency != o.quote.currency
            || h.amount_minor != o.quote.amount_minor
            || h.budget.is_nil()
            || h.revision != r.rev
            || h.revision != if h.active { 1 } else { 2 }
        {
            return Err(StoreError::Decode);
        }
        Ok(r)
    }
    fn owns(&self, ctx: &ShipContext, g: &SpendingGrant, o: &Order, now: u64) -> bool {
        ctx.ship_id() == self.0.scope.tenant
            && ctx.policy_revision() == self.0.scope.policy_revision
            && o.actor == ctx.user_id()
            && g.id == o.grant
            && g.active
            && g.revision != 0
            && g.ship == ctx.ship_id()
            && g.member == ctx.membership_id()
            && g.membership_revision == ctx.membership_revision()
            && g.policy_revision == ctx.policy_revision()
            && g.currency == o.quote.currency
            && g.maximum_minor >= o.quote.amount_minor
            && now < g.expires
    }
    /// Reserve funds and create an immutable order identity in one Ship RACK.
    /// No provider send until separate capacity admission has succeeded.
    /// Caller must revalidate the current member and grant through trusted custody.
    pub fn reserve_budget(
        &self,
        ctx: &ShipContext,
        g: &SpendingGrant,
        offer: &Offer,
        idempotency: Uuid,
        reservation: Uuid,
        now: u64,
        monthly_terms_verified: bool,
    ) -> Result<Order, StoreError> {
        let scope = self.0.scope;
        let f = self.0.fence()?;
        let i = self
            .0
            .get::<AcquisitionIntent>(
                &f,
                &format!("@acquisition/{idempotency}"),
                "ACQUISITION_INTENT",
            )?
            .ok_or(StoreError::Missing)?
            .value;
        let q = self.quote_at(&f, i.quote)?;
        if reservation.is_nil()
            || i.id.is_nil()
            || i.idempotency != idempotency
            || i.ship != scope.tenant
            || i.actor != ctx.user_id()
            || i.membership != ctx.membership_id()
            || i.membership_revision != ctx.membership_revision()
            || i.policy_revision != ctx.policy_revision()
            || i.grant != g.id
            || i.quote_digest != q.terms_digest
        {
            return Err(StoreError::Denied);
        }
        let order = Order {
            id: i.id,
            reservation,
            idempotency,
            actor: i.actor,
            quote: q.clone(),
            grant: g.id,
            provider: offer.provider,
            provider_ship: offer.provider_ship,
            underlying: offer.underlying,
            state: OrderState::Reserved,
            revision: 1,
            provider_request: None,
            allocation: None,
        };
        if !self.owns(ctx, g, &order, now) {
            return Err(StoreError::Denied);
        }
        if let Some(r) = self
            .0
            .get::<Order>(&f, &format!("@order/{}", i.id), "ORDER")?
        {
            let old = self.order_at(&f, r.value.id)?.value;
            if old.id != order.id
                || old.reservation != reservation
                || old.idempotency != idempotency
                || old.quote != q
                || old.provider != offer.provider
                || old.provider_ship != offer.provider_ship
                || old.underlying != offer.underlying
                || old.grant != g.id
            {
                return Err(StoreError::Conflict);
            }
            self.hold_at(&f, &old)?;
            self.0.check(&f)?;
            return Ok(old);
        }
        if marketplace::quote(
            q.id,
            q.ship,
            offer,
            q.units,
            q.periods,
            q.starts,
            q.ends,
            q.expires,
            now,
            monthly_terms_verified,
        )
        .map_err(domain_error)?
            != q
        {
            return Err(StoreError::Denied);
        }
        let r = self.budget_at(&f, q.currency)?.ok_or(StoreError::Missing)?;
        let mut b = r.value;
        b.available_minor = b
            .available_minor
            .checked_sub(q.amount_minor)
            .ok_or(StoreError::Denied)?;
        b.reserved_minor = b
            .reserved_minor
            .checked_add(q.amount_minor)
            .ok_or(StoreError::Limit)?;
        b.revision = b.revision.checked_add(1).ok_or(StoreError::Limit)?;
        let hold = BudgetHold {
            id: reservation,
            budget: b.id,
            order: i.id,
            quote: q.id,
            ship: q.ship,
            currency: q.currency,
            amount_minor: q.amount_minor,
            active: true,
            revision: 1,
        };
        self.0.commit(
            &f,
            vec![(
                r.row,
                r.version,
                Row::new(scope, budget_key(q.currency), "BUDGET", &b, b.revision)?,
            )],
            vec![
                Row::new(
                    scope,
                    format!("@budget-hold/{reservation}"),
                    "BUDGET_HOLD",
                    &hold,
                    1,
                )?,
                Row::new(scope, format!("@order/{}", i.id), "ORDER", &order, 1)?,
            ],
        )?;
        Ok(order)
    }
    /// Read the exact provider capacity reservation from its independent RACK.
    /// A positive local commit is the sole new dispatch claim. Reconciliation
    /// of a stored Submitted state must never trigger a second provider send.
    pub fn claim_provider_dispatch(
        &self,
        ctx: &ShipContext,
        g: &SpendingGrant,
        id: Uuid,
        provider_request: Uuid,
        capacity: &CapacityWriter,
        now: u64,
    ) -> Result<Order, StoreError> {
        let scope = self.0.scope;
        let f = self.0.fence()?;
        let r = self.order_at(&f, id)?;
        let o = &r.value;
        if !self.owns(ctx, g, o, now) || !self.hold_at(&f, o)?.value.active {
            return Err(StoreError::Denied);
        }
        let h = capacity
            .reconcile(o.underlying, o.reservation)?
            .ok_or(StoreError::Missing)?;
        if !hold_matches(&h, o) || !h.active {
            return Err(StoreError::Denied);
        }
        let next =
            marketplace::submit_intent(o, r.rev, provider_request, now).map_err(domain_error)?;
        self.0.commit(
            &f,
            vec![(
                r.row,
                r.version,
                Row::new(scope, format!("@order/{id}"), "ORDER", &next, next.revision)?,
            )],
            vec![Row::new(
                scope,
                format!("@provider-request/{provider_request}"),
                "PROVIDER_REQUEST",
                &id,
                1,
            )?],
        )?;
        Ok(next)
    }
    pub fn mark_dispatch_unknown(&self, id: Uuid, expected: u64) -> Result<Order, StoreError> {
        let f = self.0.fence()?;
        let r = self.order_at(&f, id)?;
        let next = marketplace::mark_unknown(&r.value, expected).map_err(domain_error)?;
        self.save_order(&f, r, &next, vec![])?;
        Ok(next)
    }
    fn save_order(
        &self,
        f: &Fence,
        r: Record<Order>,
        next: &Order,
        inserts: Vec<Row>,
    ) -> Result<(), StoreError> {
        self.0.commit(
            f,
            vec![(
                r.row,
                r.version,
                Row::new(
                    self.0.scope,
                    format!("@order/{}", next.id),
                    "ORDER",
                    next,
                    next.revision,
                )?,
            )],
            inserts,
        )
    }
    /// Qualified independent allocation verification. Customer-local uniqueness
    /// is enforced here; cross-customer external identity must be verified by
    /// the independent provider registry before this method is invoked.
    pub fn record_allocation(
        &self,
        id: Uuid,
        expected: u64,
        a: VerifiedAllocation,
        capacity: &CapacityWriter,
        global_identity_verified: bool,
        now: u64,
    ) -> Result<Order, StoreError> {
        if !global_identity_verified || a.revision != 1 {
            return Err(StoreError::Denied);
        }
        let f = self.0.fence()?;
        let r = self.order_at(&f, id)?;
        let h = capacity
            .reconcile(r.value.underlying, r.value.reservation)?
            .ok_or(StoreError::Missing)?;
        if !h.active || !hold_matches(&h, &r.value) || !self.hold_at(&f, &r.value)?.value.active {
            return Err(StoreError::Denied);
        }
        let prior: Vec<_> = self
            .0
            .list::<VerifiedAllocation>(&f, "ALLOCATION")?
            .into_iter()
            .map(|r| r.value)
            .collect();
        let next = marketplace::confirm_allocation(&r.value, expected, &a, &prior, now)
            .map_err(domain_error)?;
        self.save_order(
            &f,
            r,
            &next,
            vec![
                Row::new(
                    self.0.scope,
                    format!("@allocation/{}", a.id),
                    "ALLOCATION",
                    &a,
                    1,
                )?,
                Row::new(
                    self.0.scope,
                    format!("@allocation-resource/{}", a.customer_resource),
                    "ALLOCATION_RESOURCE",
                    &a.id,
                    1,
                )?,
            ],
        )?;
        Ok(next)
    }
    fn own_intent(&self, f: &Fence, ctx: &ShipContext, o: &Order) -> Result<bool, StoreError> {
        let i = self
            .0
            .get::<AcquisitionIntent>(
                f,
                &format!("@acquisition/{}", o.idempotency),
                "ACQUISITION_INTENT",
            )?
            .ok_or(StoreError::Decode)?;
        let v = i.value;
        if i.rev != 1
            || v.id != o.id
            || v.ship != o.quote.ship
            || v.actor != o.actor
            || v.quote != o.quote.id
            || v.quote_digest != o.quote.terms_digest
            || v.grant != o.grant
            || v.idempotency != o.idempotency
        {
            return Err(StoreError::Decode);
        }
        Ok(ctx.ship_id() == o.quote.ship
            && ctx.policy_revision() == self.0.scope.policy_revision
            && v.actor == ctx.user_id()
            && v.membership == ctx.membership_id()
            && v.membership_revision == ctx.membership_revision()
            && v.policy_revision == ctx.policy_revision())
    }
    /// Bounded current-member commercial projection. No provider secret,
    /// external resource ID, funding details or idempotency token is returned.
    pub fn own_orders(&self, ctx: &ShipContext) -> Result<Vec<OrderSummary>, StoreError> {
        if ctx.ship_id() != self.0.scope.tenant
            || ctx.policy_revision() != self.0.scope.policy_revision
        {
            return Err(StoreError::Denied);
        }
        let f = self.0.fence()?;
        let rows = self.0.list::<Order>(&f, "ORDER")?;
        let mut out = Vec::new();
        for r in rows {
            let o = self.order_at(&f, r.value.id)?.value;
            if r.value != o || r.rev != o.revision {
                return Err(StoreError::Decode);
            }
            if self.own_intent(&f, ctx, &o)? {
                let held = self.hold_at(&f, &o)?.value.active;
                out.push(OrderSummary {
                    id: o.id,
                    offer: o.quote.offer,
                    term: o.quote.term,
                    currency: o.quote.currency,
                    amount_minor: o.quote.amount_minor.to_string(),
                    units: o.quote.units,
                    starts: o.quote.starts,
                    ends: o.quote.ends,
                    state: o.state,
                    budget_held: held,
                    revision: o.revision,
                });
            }
        }
        out.sort_by(|a, b| b.starts.cmp(&a.starts).then(a.id.cmp(&b.id)));
        self.0.check(&f)?;
        Ok(out)
    }
    /// Own order read for reconciliation; no stored state is a dispatch permit.
    pub fn own_order(&self, ctx: &ShipContext, id: Uuid) -> Result<Order, StoreError> {
        let f = self.0.fence()?;
        let o = self.order_at(&f, id)?.value;
        if !self.own_intent(&f, ctx, &o)? {
            return Err(StoreError::Denied);
        }
        self.0.check(&f)?;
        Ok(o)
    }
    /// Fences rental entitlement before provider release. Holds stay reserved.
    pub fn request_release(
        &self,
        ctx: &ShipContext,
        g: &SpendingGrant,
        id: Uuid,
        expected: u64,
        now: u64,
    ) -> Result<Order, StoreError> {
        let f = self.0.fence()?;
        let r = self.order_at(&f, id)?;
        if !self.owns(ctx, g, &r.value, now) {
            return Err(StoreError::Denied);
        }
        let next =
            marketplace::release_intent(&r.value, expected, true, now).map_err(domain_error)?;
        self.save_order(&f, r, &next, vec![])?;
        Ok(next)
    }
    /// Expiry fences entitlement even without a still-valid spending grant.
    /// It never frees provider capacity or customer funds by itself.
    pub fn expire_order(&self, id: Uuid, expected: u64, now: u64) -> Result<Order, StoreError> {
        let f = self.0.fence()?;
        let r = self.order_at(&f, id)?;
        let next =
            marketplace::release_intent(&r.value, expected, false, now).map_err(domain_error)?;
        self.save_order(&f, r, &next, vec![])?;
        Ok(next)
    }
    /// Only an independent provider closure and an already released capacity
    /// reservation can close the commercial order. The budget remains held
    /// until a separate accounting reconciliation determines the actual cost.
    pub fn record_release(
        &self,
        id: Uuid,
        expected: u64,
        capacity: &CapacityWriter,
        independent_closure_digest: [u8; 32],
    ) -> Result<Order, StoreError> {
        if independent_closure_digest == [0; 32] {
            return Err(StoreError::Denied);
        }
        let f = self.0.fence()?;
        let r = self.order_at(&f, id)?;
        let h = capacity
            .reconcile(r.value.underlying, r.value.reservation)?
            .ok_or(StoreError::Missing)?;
        if h.active || !hold_matches(&h, &r.value) {
            return Err(StoreError::Denied);
        }
        if r.value.state == OrderState::Released {
            let old = self
                .0
                .get::<[u8; 32]>(&f, &format!("@order-release/{id}"), "ORDER_RELEASE")?
                .ok_or(StoreError::Decode)?;
            if old.rev != 1 || old.value != independent_closure_digest {
                return Err(StoreError::Conflict);
            }
            self.0.check(&f)?;
            return Ok(r.value);
        }
        let next = marketplace::finish_order(
            &r.value,
            expected,
            marketplace::VerifiedDisposition::Released,
            true,
        )
        .map_err(domain_error)?;
        self.save_order(
            &f,
            r,
            &next,
            vec![Row::new(
                self.0.scope,
                format!("@order-release/{id}"),
                "ORDER_RELEASE",
                &independent_closure_digest,
                1,
            )?],
        )?;
        Ok(next)
    }
    /// Refund only a reconciled rejected-before-allocation order, after the
    /// independently released capacity hold is observed. Allocated/released
    /// orders require separate ledger-backed usage/settlement reconciliation.
    pub fn refund_rejected(
        &self,
        id: Uuid,
        expected: u64,
        capacity: &CapacityWriter,
        independent_rejection_digest: [u8; 32],
    ) -> Result<Order, StoreError> {
        if independent_rejection_digest == [0; 32] {
            return Err(StoreError::Denied);
        }
        let scope = self.0.scope;
        let f = self.0.fence()?;
        let r = self.order_at(&f, id)?;
        let o = &r.value;
        let h = capacity
            .reconcile(o.underlying, o.reservation)?
            .ok_or(StoreError::Missing)?;
        if h.active || !hold_matches(&h, o) {
            return Err(StoreError::Denied);
        }
        let mut hold = self.hold_at(&f, o)?;
        if !hold.value.active {
            return Err(StoreError::Conflict);
        }
        let b = self
            .budget_at(&f, o.quote.currency)?
            .ok_or(StoreError::Missing)?;
        let mut budget = b.value;
        if budget.id != hold.value.budget {
            return Err(StoreError::Decode);
        }
        budget.reserved_minor = budget
            .reserved_minor
            .checked_sub(hold.value.amount_minor)
            .ok_or(StoreError::Decode)?;
        budget.available_minor = budget
            .available_minor
            .checked_add(hold.value.amount_minor)
            .ok_or(StoreError::Limit)?;
        budget.revision = budget.revision.checked_add(1).ok_or(StoreError::Limit)?;
        hold.value.active = false;
        hold.value.revision = 2;
        let next = marketplace::finish_order(
            o,
            expected,
            marketplace::VerifiedDisposition::RejectedBeforeAllocation,
            true,
        )
        .map_err(domain_error)?;
        self.0.commit(
            &f,
            vec![
                (
                    r.row,
                    r.version,
                    Row::new(scope, format!("@order/{id}"), "ORDER", &next, next.revision)?,
                ),
                (
                    b.row,
                    b.version,
                    Row::new(
                        scope,
                        budget_key(budget.currency),
                        "BUDGET",
                        &budget,
                        budget.revision,
                    )?,
                ),
                (
                    hold.row,
                    hold.version,
                    Row::new(
                        scope,
                        format!("@budget-hold/{}", hold.value.id),
                        "BUDGET_HOLD",
                        &hold.value,
                        2,
                    )?,
                ),
            ],
            vec![Row::new(
                scope,
                format!("@order-refund/{id}"),
                "ORDER_REFUND",
                &independent_rejection_digest,
                1,
            )?],
        )?;
        Ok(next)
    }
}
fn hold_matches(h: &Reservation, o: &Order) -> bool {
    h.id == o.reservation
        && h.customer_ship == o.quote.ship
        && h.order == o.id
        && h.provider_ship == o.provider_ship
        && h.underlying == o.underlying
        && h.quote_digest == o.quote.terms_digest
        && h.starts == o.quote.starts
        && h.ends == o.quote.ends
        && h.units == o.quote.units
}

#[derive(Clone, Debug, Serialize)]
pub struct OrderSummary {
    pub id: Uuid,
    pub offer: Uuid,
    pub term: marketplace::Term,
    pub currency: Currency,
    pub amount_minor: String,
    pub units: u64,
    pub starts: u64,
    pub ends: u64,
    pub state: OrderState,
    pub budget_held: bool,
    pub revision: u64,
}
