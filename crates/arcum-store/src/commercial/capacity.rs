//! Independent provider capacity writer. One pool per underlying identity;
//! reservations from every offer share that pool. No provider self-release,
//! no automatic reclaim at expiry, and no customer money movement.
use super::*;
use arcum_domain::economy::{check_capacity, Hold};
use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pool {
    pub id: Uuid,
    pub provider_ship: Uuid,
    pub underlying: Uuid,
    pub units: u64,
    pub revision: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reservation {
    pub id: Uuid,
    pub pool: Uuid,
    pub provider_ship: Uuid,
    pub underlying: Uuid,
    pub customer_ship: Uuid,
    pub order: Uuid,
    pub quote_digest: [u8; 32],
    pub starts: u64,
    pub ends: u64,
    pub units: u64,
    pub active: bool,
    pub revision: u64,
}
#[derive(Clone, Debug)]
pub struct Qualification {
    pub verifier: Uuid,
    pub provider_ship: Uuid,
    pub underlying: Uuid,
    pub evidence: [u8; 32],
    pub expires: u64,
}
fn qualified(q: &Qualification, scope: ScopeKey, underlying: Uuid, now: u64) -> bool {
    !q.verifier.is_nil()
        && q.verifier != scope.tenant
        && q.provider_ship == scope.tenant
        && q.underlying == underlying
        && q.evidence != [0; 32]
        && now < q.expires
}
#[derive(Clone)]
pub struct CapacityWriter(Rack);
impl CapacityWriter {
    pub fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
    ) -> Result<Self, StoreError> {
        Ok(Self(Rack::open_initialized(
            registry,
            scope,
            connection,
            Purpose::ProviderCapacity,
        )?))
    }
    fn pool(&self, f: &Fence, underlying: Uuid) -> Result<Record<Pool>, StoreError> {
        let r = self
            .0
            .get::<Pool>(f, &format!("@pool/{underlying}"), "POOL")?
            .ok_or(StoreError::Missing)?;
        if r.value.provider_ship != self.0.scope.tenant
            || r.value.underlying != underlying
            || r.value.id.is_nil()
            || r.value.units == 0
            || r.rev != r.value.revision
        {
            return Err(StoreError::Decode);
        }
        Ok(r)
    }
    /// Initial independently verified pool registration; no resizing of accepted holds.
    pub fn register_pool(&self, pool: Pool, q: &Qualification, now: u64) -> Result<(), StoreError> {
        let scope = self.0.scope;
        if pool.id.is_nil()
            || pool.underlying.is_nil()
            || pool.provider_ship != scope.tenant
            || pool.units == 0
            || pool.revision != 1
            || !qualified(q, scope, pool.underlying, now)
        {
            return Err(StoreError::Denied);
        }
        let f = self.0.fence()?;
        self.0.commit(
            &f,
            vec![],
            vec![
                Row::new(
                    scope,
                    format!("@pool/{}", pool.underlying),
                    "POOL",
                    &pool,
                    1,
                )?,
                Row::new(
                    scope,
                    format!("@pool-id/{}", pool.id),
                    "POOL_ID",
                    &pool.underlying,
                    1,
                )?,
            ],
        )
    }
    fn reservations(&self, f: &Fence, pool: &Pool) -> Result<Vec<Record<Reservation>>, StoreError> {
        let rows = self
            .0
            .list::<Reservation>(f, &format!("HOLD/{}", pool.id))?;
        let mut ids = std::collections::HashSet::new();
        for r in &rows {
            let v = &r.value;
            if r.key != format!("@hold/{}", v.id)
                || v.id.is_nil()
                || !ids.insert(v.id)
                || v.pool != pool.id
                || v.provider_ship != pool.provider_ship
                || v.underlying != pool.underlying
                || v.customer_ship.is_nil()
                || v.customer_ship == v.provider_ship
                || v.order.is_nil()
                || v.quote_digest == [0; 32]
                || v.starts >= v.ends
                || v.units == 0
                || r.rev != v.revision
                || v.revision != if v.active { 1 } else { 2 }
            {
                return Err(StoreError::Decode);
            }
        }
        Ok(rows)
    }
    /// A trusted commercial coordinator supplies the exact reservation intent.
    /// The pool fence and unique reservation/order keys serialize admission.
    pub fn reserve(
        &self,
        want: Reservation,
        q: &Qualification,
        now: u64,
    ) -> Result<Reservation, StoreError> {
        let scope = self.0.scope;
        if !qualified(q, scope, want.underlying, now)
            || want.customer_ship == q.verifier
            || want.id.is_nil()
            || want.order.is_nil()
            || want.customer_ship.is_nil()
            || want.customer_ship == scope.tenant
            || want.provider_ship != scope.tenant
            || want.quote_digest == [0; 32]
            || want.starts >= want.ends
            || want.units == 0
            || !want.active
            || want.revision != 1
        {
            return Err(StoreError::Denied);
        }
        let f = self.0.fence()?;
        let pool = self.pool(&f, want.underlying)?.value;
        if want.pool != pool.id {
            return Err(StoreError::Denied);
        }
        let prior = self.reservations(&f, &pool)?;
        if let Some(old) = prior.iter().find(|r| r.value.id == want.id) {
            if old.value != want {
                return Err(StoreError::Conflict);
            }
            self.0.check(&f)?;
            return Ok(old.value.clone());
        }
        if now >= want.starts || prior.len() + 1 >= usize::from(LIST_LIMIT) {
            return Err(StoreError::Limit);
        }
        // An overdue but unresolved hold must be independently reconciled
        // before the pool can accept further business. Expiry is not closure.
        if prior.iter().any(|r| r.value.active && now >= r.value.ends) {
            return Err(StoreError::Conflict);
        }
        let holds: Vec<_> = prior
            .iter()
            .filter(|r| r.value.active)
            .map(|r| Hold {
                id: r.value.id.as_u128(),
                start: r.value.starts,
                end: r.value.ends,
                units: r.value.units,
            })
            .collect();
        check_capacity(
            pool.units,
            &holds,
            Hold {
                id: want.id.as_u128(),
                start: want.starts,
                end: want.ends,
                units: want.units,
            },
        )
        .map_err(|_| StoreError::Conflict)?;
        self.0.commit(
            &f,
            vec![],
            vec![
                Row::new(
                    scope,
                    format!("@hold/{}", want.id),
                    &format!("HOLD/{}", pool.id),
                    &want,
                    1,
                )?,
                Row::new(
                    scope,
                    format!("@order-hold/{}/{}", want.customer_ship, want.order),
                    "ORDER_HOLD",
                    &want.id,
                    1,
                )?,
            ],
        )?;
        Ok(want)
    }
    /// Independent closure evidence must identify this reservation exactly.
    /// A provider cannot free a hold itself, including after expiry.
    pub fn release(
        &self,
        underlying: Uuid,
        id: Uuid,
        order: Uuid,
        q: &Qualification,
        closure_digest: [u8; 32],
        now: u64,
    ) -> Result<Reservation, StoreError> {
        let scope = self.0.scope;
        if !qualified(q, scope, underlying, now) || closure_digest == [0; 32] {
            return Err(StoreError::Denied);
        }
        let f = self.0.fence()?;
        let pool = self.pool(&f, underlying)?.value;
        let r = self
            .reservations(&f, &pool)?
            .into_iter()
            .find(|r| r.value.id == id)
            .ok_or(StoreError::Missing)?;
        if r.value.order != order || q.verifier == r.value.customer_ship {
            return Err(StoreError::Denied);
        }
        let mut v = r.value;
        if !v.active {
            let receipt = self
                .0
                .get::<[u8; 32]>(&f, &format!("@release/{id}"), "RELEASE")?
                .ok_or(StoreError::Decode)?;
            if receipt.value != closure_digest || receipt.rev != 1 {
                return Err(StoreError::Conflict);
            }
            self.0.check(&f)?;
            return Ok(v);
        }
        v.active = false;
        v.revision = 2;
        self.0.commit(
            &f,
            vec![(
                r.row,
                r.version,
                Row::new(
                    scope,
                    format!("@hold/{id}"),
                    &format!("HOLD/{}", pool.id),
                    &v,
                    2,
                )?,
            )],
            vec![Row::new(
                scope,
                format!("@release/{id}"),
                "RELEASE",
                &closure_digest,
                1,
            )?],
        )?;
        Ok(v)
    }
    pub fn reconcile(&self, underlying: Uuid, id: Uuid) -> Result<Option<Reservation>, StoreError> {
        let f = self.0.fence()?;
        let pool = self.pool(&f, underlying)?.value;
        let r = self
            .reservations(&f, &pool)?
            .into_iter()
            .find(|r| r.value.id == id)
            .map(|r| r.value);
        self.0.check(&f)?;
        Ok(r)
    }
}

// Administration projection only: do not return customer identity or quote
// digests. Capacity counts are reservation state, not consumption or uptime.
#[derive(Clone, Debug, Serialize)]
pub struct ProviderView {
    pub provider: Uuid,
    pub underlying: Uuid,
    pub pool: Uuid,
    pub capacity_units: String,
    pub active_reservations: u64,
    pub overdue_unresolved: u64,
    pub revision: u64,
}
impl CapacityWriter {
    pub fn admin_pool(
        &self,
        auth: &super::administration::AdminAuthority,
        p: &super::administration::Permit,
        now: u64,
    ) -> Result<ProviderView, StoreError> {
        use arcum_domain::administration::{Action, Module};
        let g = p.grant();
        auth.revalidate(p, now)?;
        if g.module != Module::ProviderManager
            || g.action != Action::Read
            || g.subject != self.0.scope.tenant
        {
            return Err(StoreError::Denied);
        }
        let f = self.0.fence()?;
        let pool = self.pool(&f, g.object)?.value;
        let holds = self.reservations(&f, &pool)?;
        let view = ProviderView {
            provider: pool.provider_ship,
            underlying: pool.underlying,
            pool: pool.id,
            capacity_units: pool.units.to_string(),
            active_reservations: holds.iter().filter(|r| r.value.active).count() as u64,
            overdue_unresolved: holds
                .iter()
                .filter(|r| r.value.active && r.value.ends <= now)
                .count() as u64,
            revision: pool.revision,
        };
        self.0.check(&f)?;
        auth.revalidate(p, now)?;
        Ok(view)
    }
}
