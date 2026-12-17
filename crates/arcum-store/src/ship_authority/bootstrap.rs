//! Exclusive fresh-lab bootstrap. Never invoked by normal startup, never
//! resets an authority fence. The caller must own a newly created private RACK.
use super::*;
use arcum_domain::{
    common_authority::{Grant, Subject, Target},
    execution_authority::{Capability, Mode},
};
use serde::{Deserialize, Serialize};

#[cfg(all(target_os = "linux", feature = "v2-app-registration-review"))]
mod local_app_admin;

#[cfg(all(target_os = "linux", feature = "v2-app-registration-review",
          feature = "file-driver-enrollment-review"))]
pub use local_app_admin::{ReadyLabFileReadScope, ReviewedReadyFileReadGrant, VerifiedReadyLabMaster};

#[derive(Clone, Copy, Debug)]
pub struct Bootstrap {
    pub master: Uuid,
    pub membership: Uuid,
    pub visibility_grant: Uuid,
    pub reason: Uuid,
    pub now: u64,
    pub visibility_expires: u64,
}
#[derive(Serialize)]
struct GrantSeed {
    grant: Grant,
    source: Option<Uuid>,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BootstrapIntent {
    pub(super) ship: Uuid,
    pub(super) master: Uuid,
    pub(super) membership: Uuid,
    pub(super) visibility_grant: Uuid,
    pub(super) reason: Uuid,
    pub(super) created_at: u64,
}
/// One atomic native insert: Master, fence, LOCKED operating policy,
/// explicitly provisioned Inventory visibility grant and immutable intent.
/// No file/terminal/management/spending grant is seeded.
pub fn initialize_empty_ship_lab(
    registry: &RouteRegistry,
    scope: ScopeKey,
    connection: &Path,
    b: Bootstrap,
    exclusive_empty_verified: bool,
) -> Result<(), StoreError> {
    let ids = [
        b.master,
        b.membership,
        b.visibility_grant,
        b.reason,
        scope.tenant,
    ];
    if !exclusive_empty_verified
        || scope.policy_revision != 1
        || scope.purpose != Purpose::TenantAuthority
        || ids.iter().any(|id| id.is_nil())
        || ids.iter().enumerate().any(|(i, id)| ids[..i].contains(id))
        || b.now == 0
        || b.visibility_expires <= b.now
        || b.visibility_expires - b.now > 31 * 86400
    {
        return Err(StoreError::Denied);
    }
    let reader = ShipAuthorityReader::open(registry, scope, connection)?;
    let table = reader
        .session
        .bind(MEMBERSHIP_TABLE)
        .map_err(|_| StoreError::Contract)?;
    reader.admit()?;
    if table
        .locate(*Uuid::new_v4().as_bytes(), 0, ScalarRef::Text(FENCE_ID))
        .map_err(|_| StoreError::Contract)?
        .is_some()
    {
        return Err(StoreError::Conflict);
    }
    for row in 1..=5 {
        reader.admit()?;
        if !matches!(
            table
                .read(*Uuid::new_v4().as_bytes(), row, &[0])
                .map_err(|_| StoreError::Contract)?,
            Outcome::Missing
        ) {
            return Err(StoreError::Conflict);
        }
    }
    let ship = scope.tenant.to_string();
    let actor = b.master.to_string();
    let member = b.membership.to_string();
    let policy_owner = format!("@policy/{ship}");
    let reason_at = format!("{}:{}", b.reason, b.now);
    let grant_id = format!("@grant/{}", b.visibility_grant);
    let grant_owner = format!("@grant/{ship}");
    let grant_body = serde_json::to_string(&GrantSeed {
        grant: Grant {
            id: b.visibility_grant,
            ship: scope.tenant,
            subject: Subject::Member(b.membership),
            subject_revision: 1,
            target: Target::Ship,
            capability: Capability::InventoryRead,
            revision: 1,
            policy_revision: 1,
            expires: b.visibility_expires,
            active: true,
        },
        source: None,
    })
    .map_err(|_| StoreError::Decode)?;
    let intent_id = format!("@bootstrap/{}", b.reason);
    let intent_owner = format!("@bootstrap/{ship}");
    let intent_body = serde_json::to_string(&BootstrapIntent {
        ship: scope.tenant,
        master: b.master,
        membership: b.membership,
        visibility_grant: b.visibility_grant,
        reason: b.reason,
        created_at: b.now,
    })
    .map_err(|_| StoreError::Decode)?;
    let rows = [
        [
            ScalarRef::Text(FENCE_ID),
            ScalarRef::Text(&ship),
            ScalarRef::Text("6"),
            ScalarRef::Text("FENCE"),
            ScalarRef::Text("ACTIVE"),
            ScalarRef::Integer(1),
        ],
        [
            ScalarRef::Text(&member),
            ScalarRef::Text(&ship),
            ScalarRef::Text(&actor),
            ScalarRef::Text("MASTER"),
            ScalarRef::Text("ACTIVE"),
            ScalarRef::Integer(1),
        ],
        [
            ScalarRef::Text("@operating-policy-v1"),
            ScalarRef::Text(&policy_owner),
            ScalarRef::Text(&actor),
            ScalarRef::Text("LOCKED"),
            ScalarRef::Text(&reason_at),
            ScalarRef::Integer(1),
        ],
        [
            ScalarRef::Text(&grant_id),
            ScalarRef::Text(&grant_owner),
            ScalarRef::Text(&grant_body),
            ScalarRef::Text("GRANT_V1"),
            ScalarRef::Text("ACTIVE"),
            ScalarRef::Integer(1),
        ],
        [
            ScalarRef::Text(&intent_id),
            ScalarRef::Text(&intent_owner),
            ScalarRef::Text(&intent_body),
            ScalarRef::Text("BOOTSTRAP_V1"),
            ScalarRef::Text("COMMITTED"),
            ScalarRef::Integer(1),
        ],
    ];
    let changes: Vec<_> = rows
        .iter()
        .enumerate()
        .map(|(i, values)| Change::Insert {
            row: i as u64 + 1,
            values,
        })
        .collect();
    reader.admit()?;
    match table.submit(
        *Uuid::new_v4().as_bytes(),
        &Operation::Commit { changes: &changes },
    ) {
        Ok(Outcome::Committed(_)) => (),
        Err(libssdb::client::Error::Rejected) => return Err(StoreError::Conflict),
        _ => {
            return Err(StoreError::Engine(
                "bootstrap outcome unknown; inspect before any retry".into(),
            ))
        }
    }
    let members = reader.memberships(scope)?;
    let ctx = members.select(b.master).map_err(|_| StoreError::Denied)?;
    members
        .require_master(&ctx)
        .map_err(|_| StoreError::Denied)?;
    let (policy, _) = super::operating_policy::ShipPolicyStore(reader.clone()).load(&ctx)?;
    if policy.mode != Mode::Locked {
        return Err(StoreError::Decode);
    }
    let access = super::access::ShipAccessStore::open(registry, scope, connection)?;
    let (grants, _) = access.own_grants(&ctx, b.now)?;
    if grants.len() != 1
        || grants[0].id != b.visibility_grant
        || grants[0].capability != Capability::InventoryRead
    {
        return Err(StoreError::Decode);
    }
    Ok(())
}
