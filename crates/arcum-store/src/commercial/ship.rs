//! Ship commercial records. Quotes and acquisition intents remain outside
//! Ship Inventory. Budget and capacity live in independent scopes; this
//! adapter deliberately does not claim distributed atomic reservation.
use super::*;
use arcum_domain::marketplace::{self, Offer, Quote, SpendingGrant};
use arcum_domain::ship::ShipContext;
use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcquisitionIntent {
    pub id: Uuid,
    pub ship: Uuid,
    pub actor: Uuid,
    pub membership: Uuid,
    pub membership_revision: u64,
    pub policy_revision: u64,
    pub quote: Uuid,
    pub quote_digest: [u8; 32],
    pub grant: Uuid,
    pub idempotency: Uuid,
    pub created_at: u64,
}
#[derive(Clone)]
pub struct ShipCommercial(Rack);
impl ShipCommercial {
    pub fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
    ) -> Result<Self, StoreError> {
        Ok(Self(Rack::open_initialized(
            registry,
            scope,
            connection,
            Purpose::ShipCommercial,
        )?))
    }
    fn quote_at(&self, f: &Fence, id: Uuid) -> Result<Quote, StoreError> {
        let r = self
            .0
            .get::<Quote>(f, &format!("@quote/{id}"), "QUOTE")?
            .ok_or(StoreError::Missing)?;
        let q = r.value;
        if r.rev != 1
            || q.id != id
            || q.ship != self.0.scope.tenant
            || q.offer.is_nil()
            || q.terms_digest == [0; 32]
            || q.units == 0
            || q.periods == 0
            || q.price_version == 0
            || q.offer_revision == 0
            || q.expires > q.starts
            || q.starts >= q.ends
        {
            return Err(StoreError::Decode);
        }
        Ok(q)
    }
    /// Independently qualified offer and current authenticated member context.
    /// Quote is immutable; this function neither reserves nor spends anything.
    pub fn create_quote(
        &self,
        ctx: &ShipContext,
        offer: &Offer,
        id: Uuid,
        units: u64,
        periods: u64,
        starts: u64,
        ends: u64,
        expires: u64,
        now: u64,
        monthly_terms_verified: bool,
    ) -> Result<Quote, StoreError> {
        let scope = self.0.scope;
        if ctx.ship_id() != scope.tenant || ctx.policy_revision() != scope.policy_revision {
            return Err(StoreError::Denied);
        }
        let q = marketplace::quote(
            id,
            scope.tenant,
            offer,
            units,
            periods,
            starts,
            ends,
            expires,
            now,
            monthly_terms_verified,
        )
        .map_err(|_| StoreError::Denied)?;
        let f = self.0.fence()?;
        if let Some(r) = self.0.get::<Quote>(&f, &format!("@quote/{id}"), "QUOTE")? {
            if r.rev != 1 || r.value != q {
                return Err(StoreError::Conflict);
            }
            self.0.check(&f)?;
            return Ok(q);
        }
        self.0.commit(
            &f,
            vec![],
            vec![Row::new(scope, format!("@quote/{id}"), "QUOTE", &q, 1)?],
        )?;
        Ok(q)
    }
    /// Durable acquisition intent, NOT an accepted order or spending permit.
    /// Current membership and spending grant must be revalidated by qualified
    /// coordinator. No provider dispatch until separate budget/capacity holds
    /// are durably reconciled and a qualified cross-scope protocol exists.
    pub fn begin(
        &self,
        ctx: &ShipContext,
        grant: &SpendingGrant,
        id: Uuid,
        idempotency: Uuid,
        quote_id: Uuid,
        now: u64,
    ) -> Result<AcquisitionIntent, StoreError> {
        let scope = self.0.scope;
        let f = self.0.fence()?;
        let q = self.quote_at(&f, quote_id)?;
        if id.is_nil()
            || idempotency.is_nil()
            || grant.id.is_nil()
            || grant.revision == 0
            || !grant.active
            || ctx.ship_id() != scope.tenant
            || ctx.policy_revision() != scope.policy_revision
            || grant.ship != scope.tenant
            || grant.member != ctx.membership_id()
            || grant.membership_revision != ctx.membership_revision()
            || grant.policy_revision != scope.policy_revision
            || grant.currency != q.currency
            || q.amount_minor > grant.maximum_minor
            || now >= grant.expires
        {
            return Err(StoreError::Denied);
        }
        let v = AcquisitionIntent {
            id,
            ship: scope.tenant,
            actor: ctx.user_id(),
            membership: ctx.membership_id(),
            membership_revision: ctx.membership_revision(),
            policy_revision: scope.policy_revision,
            quote: q.id,
            quote_digest: q.terms_digest,
            grant: grant.id,
            idempotency,
            created_at: now,
        };
        if let Some(r) = self.0.get::<AcquisitionIntent>(
            &f,
            &format!("@acquisition/{idempotency}"),
            "ACQUISITION_INTENT",
        )? {
            let mut same = v.clone();
            same.created_at = r.value.created_at;
            if r.rev != 1 || r.value != same {
                return Err(StoreError::Conflict);
            }
            self.0.check(&f)?;
            return Ok(r.value);
        }
        if now >= q.expires {
            return Err(StoreError::Denied);
        }
        self.0.commit(
            &f,
            vec![],
            vec![
                Row::new(
                    scope,
                    format!("@acquisition/{idempotency}"),
                    "ACQUISITION_INTENT",
                    &v,
                    1,
                )?,
                Row::new(
                    scope,
                    format!("@acquisition-id/{id}"),
                    "ACQUISITION_ID",
                    &idempotency,
                    1,
                )?,
            ],
        )?;
        Ok(v)
    }
    /// Current actor only. Internal coordinator still must revalidate context
    /// against live Ship authority before any use.
    pub fn reconcile(
        &self,
        ctx: &ShipContext,
        idempotency: Uuid,
    ) -> Result<Option<AcquisitionIntent>, StoreError> {
        let scope = self.0.scope;
        if ctx.ship_id() != scope.tenant || ctx.policy_revision() != scope.policy_revision {
            return Err(StoreError::Denied);
        }
        let f = self.0.fence()?;
        let r = self.0.get::<AcquisitionIntent>(
            &f,
            &format!("@acquisition/{idempotency}"),
            "ACQUISITION_INTENT",
        )?;
        if let Some(r) = &r {
            let v = &r.value;
            let q = self.quote_at(&f, v.quote)?;
            if r.rev != 1
                || v.ship != scope.tenant
                || v.actor != ctx.user_id()
                || v.membership != ctx.membership_id()
                || v.membership_revision != ctx.membership_revision()
                || v.policy_revision != ctx.policy_revision()
                || v.idempotency != idempotency
                || v.quote_digest != q.terms_digest
            {
                return Err(StoreError::Denied);
            }
        }
        self.0.check(&f)?;
        Ok(r.map(|r| r.value))
    }
}

pub mod orders;
