//! MAPT-032..037 / MKT-01..04 / FIN-01..03: immutable commercial
//! order, reservation and allocation transitions. No processor/provider call.
//! The native writer must atomically persist each candidate against its
//! authoritative revisions; UNKNOWN never authorizes automatic resubmission.
use crate::{
    economy::{check_capacity, Hold},
    execution_authority::operation_digest,
    ship::{ShipContext, ShipMemberships},
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Term {
    Hourly,
    Monthly,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "[u8; 3]")]
pub struct Currency([u8; 3]);
impl TryFrom<[u8; 3]> for Currency {
    type Error = &'static str;
    fn try_from(code: [u8; 3]) -> Result<Self, Self::Error> {
        Self::new(code).map_err(|_| "invalid currency")
    }
}
impl Currency {
    pub fn new(code: [u8; 3]) -> Result<Self, Error> {
        if code.iter().all(|b| b.is_ascii_uppercase()) {
            Ok(Self(code))
        } else {
            Err(Error::Invalid)
        }
    }
    pub fn code(self) -> [u8; 3] {
        self.0
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Offer {
    pub id: Uuid,
    pub provider: Uuid,
    pub provider_ship: Uuid,
    pub underlying: Uuid,
    pub type_id: Uuid,
    pub type_version: u64,
    pub price_version: u64,
    pub revision: u64,
    pub term: Term,
    pub currency: Currency,
    pub unit_price: u64,
    pub capacity: u64,
    pub verifier: Uuid,
    pub verified_until: u64,
    pub active: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Quote {
    pub id: Uuid,
    pub ship: Uuid,
    pub offer: Uuid,
    pub price_version: u64,
    pub offer_revision: u64,
    pub term: Term,
    pub currency: Currency,
    pub units: u64,
    pub periods: u64,
    pub amount_minor: u64,
    pub starts: u64,
    pub ends: u64,
    pub expires: u64,
    pub terms_digest: [u8; 32],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Denied,
    Stale,
    Expired,
    Overflow,
    Budget,
    Capacity,
    Conflict,
    Unknown,
    State,
}
fn valid_ids(ids: &[Uuid]) -> bool {
    ids.iter().all(|id| !id.is_nil())
}
fn valid_offer(o: &Offer, now: u64) -> bool {
    valid_ids(&[
        o.id,
        o.provider,
        o.provider_ship,
        o.underlying,
        o.type_id,
        o.verifier,
    ]) && o.verifier != o.provider
        && o.verifier != o.provider_ship
        && [o.type_version, o.price_version, o.revision, o.capacity]
            .iter()
            .all(|n| *n != 0)
        && o.active
        && now < o.verified_until
}
/// Month terms use an explicitly validated contractual end date supplied by
/// the trusted calendar/terms registry. No conversion to an assumed 30 days.
pub fn quote(
    id: Uuid,
    ship: Uuid,
    offer: &Offer,
    units: u64,
    periods: u64,
    starts: u64,
    ends: u64,
    expires: u64,
    now: u64,
    monthly_terms_verified: bool,
) -> Result<Quote, Error> {
    if !valid_ids(&[id, ship])
        || ship == offer.provider_ship
        || !valid_offer(offer, now)
        || units == 0
        || units > offer.capacity
        || periods == 0
        || now >= expires
        || expires > starts
        || starts >= ends
        || expires > offer.verified_until
    {
        return Err(Error::Invalid);
    }
    match offer.term {
        Term::Hourly if periods.checked_mul(3600).ok_or(Error::Overflow)? != ends - starts => {
            return Err(Error::Invalid)
        }
        Term::Monthly if !monthly_terms_verified => return Err(Error::Denied),
        _ => (),
    }
    let amount_minor = offer
        .unit_price
        .checked_mul(units)
        .and_then(|n| n.checked_mul(periods))
        .ok_or(Error::Overflow)?;
    let mut b = b"arcum-v4/quote/v1\0".to_vec();
    for x in [
        id,
        ship,
        offer.id,
        offer.provider,
        offer.provider_ship,
        offer.underlying,
        offer.type_id,
    ] {
        b.extend_from_slice(x.as_bytes());
    }
    for n in [
        offer.type_version,
        offer.price_version,
        offer.revision,
        offer.unit_price,
        units,
        periods,
        amount_minor,
        starts,
        ends,
        expires,
    ] {
        b.extend_from_slice(&n.to_be_bytes());
    }
    b.push(match offer.term {
        Term::Hourly => 1,
        Term::Monthly => 2,
    });
    b.extend_from_slice(&offer.currency.code());
    Ok(Quote {
        id,
        ship,
        offer: offer.id,
        price_version: offer.price_version,
        offer_revision: offer.revision,
        term: offer.term,
        currency: offer.currency,
        units,
        periods,
        amount_minor,
        starts,
        ends,
        expires,
        terms_digest: operation_digest(&b),
    })
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpendingGrant {
    pub id: Uuid,
    pub ship: Uuid,
    pub member: Uuid,
    pub membership_revision: u64,
    pub policy_revision: u64,
    pub currency: Currency,
    pub maximum_minor: u64,
    pub expires: u64,
    pub revision: u64,
    pub active: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Budget {
    pub id: Uuid,
    pub ship: Uuid,
    pub currency: Currency,
    pub available_minor: u64,
    pub reserved_minor: u64,
    pub revision: u64,
}
#[derive(Clone, Debug)]
/// One verified underlying capacity pool shared by every offer for the
/// same provider resource. The trusted loader must include all holds across offers.
pub struct Capacity {
    pub pool: Uuid,
    pub provider_ship: Uuid,
    pub underlying: Uuid,
    pub units: u64,
    pub revision: u64,
    pub holds: Vec<Hold>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OrderState {
    Reserved,
    Submitted,
    Unknown,
    Allocated,
    Rejected,
    ReleasePending,
    ReleaseUnknown,
    Released,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Order {
    pub id: Uuid,
    pub reservation: Uuid,
    pub idempotency: Uuid,
    pub actor: Uuid,
    pub quote: Quote,
    pub grant: Uuid,
    pub provider: Uuid,
    pub provider_ship: Uuid,
    pub underlying: Uuid,
    pub state: OrderState,
    pub revision: u64,
    pub provider_request: Option<Uuid>,
    pub allocation: Option<Uuid>,
}
#[derive(Clone, Debug)]
pub struct ReservationCandidate {
    pub expected_budget_revision: u64,
    pub expected_capacity_revision: u64,
    pub budget: Budget,
    pub capacity: Capacity,
    pub order: Order,
}
pub enum ReservationOutcome {
    Existing(Order),
    Commit(ReservationCandidate),
}
/// All previous orders and capacity holds must come from complete, trusted
/// authoritative snapshots. Commit with unique idempotency and both fences,
/// using a qualified durable reservation protocol across scopes, not a
/// fictional cross-RACK atomic write.
pub fn reserve(
    members: &ShipMemberships,
    context: &ShipContext,
    grant: &SpendingGrant,
    offer: &Offer,
    q: &Quote,
    budget: &Budget,
    capacity: &Capacity,
    previous: &[Order],
    order_id: Uuid,
    reservation: Uuid,
    idempotency: Uuid,
    now: u64,
    monthly_terms_verified: bool,
) -> Result<ReservationOutcome, Error> {
    members.revalidate(context).map_err(|_| Error::Denied)?;
    if !valid_ids(&[order_id, reservation, idempotency, grant.id, budget.id])
        || context.ship_id() != q.ship
        || grant.ship != q.ship
        || budget.ship != q.ship
        || grant.member != context.membership_id()
        || grant.membership_revision != context.membership_revision()
        || grant.policy_revision != context.policy_revision()
        || grant.revision == 0
        || !grant.active
        || grant.currency != q.currency
        || budget.currency != q.currency
        || now >= grant.expires
        || q.amount_minor > grant.maximum_minor
    {
        return Err(Error::Denied);
    }
    let mut existing = previous
        .iter()
        .filter(|o| o.quote.ship == q.ship && o.idempotency == idempotency);
    if let Some(o) = existing.next() {
        if existing.next().is_some() || o.quote != *q || o.actor != context.user_id() {
            return Err(Error::Conflict);
        }
        return Ok(ReservationOutcome::Existing(o.clone()));
    }
    if previous
        .iter()
        .any(|o| o.id == order_id || o.reservation == reservation)
    {
        return Err(Error::Conflict);
    }
    if now >= q.expires {
        return Err(Error::Expired);
    }
    let rebuilt = quote(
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
    )?;
    if rebuilt != *q
        || capacity.pool.is_nil()
        || capacity.provider_ship != offer.provider_ship
        || capacity.underlying != offer.underlying
        || capacity.units != offer.capacity
        || capacity.revision == 0
        || budget.revision == 0
    {
        return Err(Error::Stale);
    }
    let hold = Hold {
        id: reservation.as_u128(),
        start: q.starts,
        end: q.ends,
        units: q.units,
    };
    check_capacity(capacity.units, &capacity.holds, hold).map_err(|_| Error::Capacity)?;
    let mut b = budget.clone();
    let mut c = capacity.clone();
    b.available_minor = b
        .available_minor
        .checked_sub(q.amount_minor)
        .ok_or(Error::Budget)?;
    b.reserved_minor = b
        .reserved_minor
        .checked_add(q.amount_minor)
        .ok_or(Error::Overflow)?;
    b.revision = b.revision.checked_add(1).ok_or(Error::Overflow)?;
    c.revision = c.revision.checked_add(1).ok_or(Error::Overflow)?;
    c.holds.push(hold);
    let order = Order {
        id: order_id,
        reservation,
        idempotency,
        actor: context.user_id(),
        quote: q.clone(),
        grant: grant.id,
        provider: offer.provider,
        provider_ship: offer.provider_ship,
        underlying: offer.underlying,
        state: OrderState::Reserved,
        revision: 1,
        provider_request: None,
        allocation: None,
    };
    Ok(ReservationOutcome::Commit(ReservationCandidate {
        expected_budget_revision: budget.revision,
        expected_capacity_revision: capacity.revision,
        budget: b,
        capacity: c,
        order,
    }))
}
fn revise(order: &Order, expected: u64, state: OrderState) -> Result<Order, Error> {
    if expected == 0 || order.revision != expected {
        return Err(Error::Stale);
    }
    let mut next = order.clone();
    next.revision = expected.checked_add(1).ok_or(Error::Overflow)?;
    next.state = state;
    Ok(next)
}
/// Persist this intent BEFORE sending a provider request. On loss of response,
/// mark UNKNOWN and reconcile using the same provider request identity.
pub fn submit_intent(
    order: &Order,
    expected: u64,
    provider_request: Uuid,
    now: u64,
) -> Result<Order, Error> {
    if order.state != OrderState::Reserved
        || provider_request.is_nil()
        || now >= order.quote.expires
    {
        return Err(Error::State);
    }
    let mut next = revise(order, expected, OrderState::Submitted)?;
    next.provider_request = Some(provider_request);
    Ok(next)
}
pub fn mark_unknown(order: &Order, expected: u64) -> Result<Order, Error> {
    let state = match order.state {
        OrderState::Submitted => OrderState::Unknown,
        OrderState::ReleasePending => OrderState::ReleaseUnknown,
        _ => return Err(Error::State),
    };
    revise(order, expected, state)
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedAllocation {
    pub id: Uuid,
    pub order: Uuid,
    pub ship: Uuid,
    pub provider: Uuid,
    pub provider_ship: Uuid,
    pub underlying: Uuid,
    pub external_resource: Uuid,
    pub customer_resource: Uuid,
    pub reservation: Uuid,
    pub provider_request: Uuid,
    pub verifier: Uuid,
    pub starts: u64,
    pub ends: u64,
    pub revision: u64,
    pub evidence_digest: [u8; 32],
}
/// Input only from independent, authenticated verification, never a provider
/// callback alone. The allocator must enforce unique external and customer IDs.
pub fn confirm_allocation(
    order: &Order,
    expected: u64,
    a: &VerifiedAllocation,
    previous: &[VerifiedAllocation],
    now: u64,
) -> Result<Order, Error> {
    if !matches!(order.state, OrderState::Submitted | OrderState::Unknown)
        || !valid_ids(&[a.id, a.external_resource, a.customer_resource, a.verifier])
        || a.verifier == order.provider
        || a.verifier == order.provider_ship
        || a.verifier == order.quote.ship
        || a.customer_resource == order.underlying
        || a.revision == 0
        || a.evidence_digest == [0; 32]
        || a.order != order.id
        || a.ship != order.quote.ship
        || a.provider != order.provider
        || a.provider_ship != order.provider_ship
        || a.underlying != order.underlying
        || a.reservation != order.reservation
        || Some(a.provider_request) != order.provider_request
        || a.starts != order.quote.starts
        || a.ends != order.quote.ends
        || now >= a.ends
    {
        return Err(Error::Denied);
    }
    if previous.iter().any(|p| {
        p.id == a.id
            || p.order == a.order
            || p.customer_resource == a.customer_resource
            || (p.provider == a.provider
                && p.external_resource == a.external_resource
                && p.starts < a.ends
                && a.starts < p.ends)
    }) {
        return Err(Error::Conflict);
    }
    let mut next = revise(order, expected, OrderState::Allocated)?;
    next.allocation = Some(a.id);
    Ok(next)
}
pub fn can_manage(
    order: &Order,
    a: &VerifiedAllocation,
    ship: Uuid,
    resource: Uuid,
    now: u64,
) -> bool {
    order.state == OrderState::Allocated
        && order.allocation == Some(a.id)
        && a.order == order.id
        && a.ship == ship
        && order.quote.ship == ship
        && a.customer_resource == resource
        && a.provider == order.provider
        && a.provider_ship == order.provider_ship
        && a.underlying == order.underlying
        && a.reservation == order.reservation
        && Some(a.provider_request) == order.provider_request
        && a.starts == order.quote.starts
        && a.ends == order.quote.ends
        && a.revision != 0
        && a.evidence_digest != [0; 32]
        && a.starts <= now
        && now < a.ends
}
/// No deletion of the underlying provider or brought-in resource. This is
/// entitlement fencing only. Provider release must be confirmed independently.
pub fn release_intent(
    order: &Order,
    expected: u64,
    explicit_release: bool,
    now: u64,
) -> Result<Order, Error> {
    if order.state != OrderState::Allocated || (!explicit_release && now < order.quote.ends) {
        return Err(Error::Denied);
    }
    revise(order, expected, OrderState::ReleasePending)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifiedDisposition {
    RejectedBeforeAllocation,
    Released,
}
/// Independent reconciliation must confirm absence/release before returning
/// capacity or money. Uncertain allocations retain their holds.
pub fn finish_order(
    order: &Order,
    expected: u64,
    disposition: VerifiedDisposition,
    independently_verified: bool,
) -> Result<Order, Error> {
    if !independently_verified {
        return Err(Error::Unknown);
    }
    let state = match (disposition, order.state) {
        (
            VerifiedDisposition::RejectedBeforeAllocation,
            OrderState::Submitted | OrderState::Unknown,
        ) => OrderState::Rejected,
        (
            VerifiedDisposition::Released,
            OrderState::ReleasePending | OrderState::ReleaseUnknown,
        ) => OrderState::Released,
        _ => return Err(Error::State),
    };
    revise(order, expected, state)
}
