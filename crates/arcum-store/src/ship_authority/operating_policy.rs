//! MAPT-053: native Ship operating policy in the lab authority table.
//! Policy row, shared revision fence and immutable intent commit together.
//! No runtime activation, live lease cancellation or credential custody.
use super::*;
use arcum_domain::{
    common_authority::{change_mode, OperatingPolicy},
    execution_authority::Mode,
};

#[cfg(feature = "lab-ready-transition-review")]
pub mod ready;

const POLICY_ID: &str = "@operating-policy-v1";
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModeReceipt {
    pub request: Uuid,
    pub actor: Uuid,
    pub mode: Mode,
    pub reason: Uuid,
    pub changed_at: u64,
    pub scope: ScopeKey,
}
struct PolicyRow {
    row: u64,
    version: u64,
    policy: OperatingPolicy,
}
fn mode_text(m: Mode) -> &'static str {
    match m {
        Mode::Ready => "READY",
        Mode::Locked => "LOCKED",
        Mode::Maintenance => "MAINTENANCE",
    }
}
fn parse_mode(m: &str) -> Result<Mode, StoreError> {
    match m {
        "READY" => Ok(Mode::Ready),
        "LOCKED" => Ok(Mode::Locked),
        "MAINTENANCE" => Ok(Mode::Maintenance),
        _ => Err(StoreError::Decode),
    }
}
fn uuid(s: &str) -> Result<Uuid, StoreError> {
    let id = Uuid::parse_str(s).map_err(|_| StoreError::Decode)?;
    if id.is_nil() || id.to_string() != s {
        return Err(StoreError::Decode);
    }
    Ok(id)
}
fn revision(n: u64) -> Result<i64, StoreError> {
    if n == 0 {
        return Err(StoreError::Decode);
    }
    i64::try_from(n).map_err(|_| StoreError::Limit)
}
fn decode_policy(values: &[Scalar], scope: ScopeKey) -> Result<OperatingPolicy, StoreError> {
    let [Scalar::Text(id), Scalar::Text(owner), Scalar::Text(actor), Scalar::Text(mode), Scalar::Text(reason_at), Scalar::Integer(rev)] =
        values
    else {
        return Err(StoreError::Decode);
    };
    if id != POLICY_ID
        || owner != &format!("@policy/{}", scope.tenant)
        || *rev <= 0
        || u64::try_from(*rev).map_err(|_| StoreError::Decode)? > scope.policy_revision
    {
        return Err(StoreError::Denied);
    }
    let (reason, at) = reason_at.split_once(':').ok_or(StoreError::Decode)?;
    let changed_at = at.parse::<u64>().map_err(|_| StoreError::Decode)?;
    if changed_at.to_string() != at {
        return Err(StoreError::Decode);
    }
    Ok(OperatingPolicy {
        ship: scope.tenant,
        mode: parse_mode(mode)?,
        revision: scope.policy_revision,
        changed_by: uuid(actor)?,
        changed_at,
        reason: uuid(reason)?,
    })
}
#[derive(Clone)]
pub struct ShipPolicyStore(pub(super) ShipAuthorityReader);
impl ShipPolicyStore {
    pub fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
    ) -> Result<Self, StoreError> {
        Ok(Self(ShipAuthorityReader::open(
            registry, scope, connection,
        )?))
    }
    fn snapshot(&self) -> Result<(Snapshot, Option<PolicyRow>), StoreError> {
        let scope = self.0.scope;
        let snap = self.0.snapshot(scope)?;
        let policy = self.policy_row_at(&snap)?;
        self.recheck_policy_snapshot(&snap)?;
        Ok((snap, policy))
    }

    fn policy_row_at(&self, snap: &Snapshot) -> Result<Option<PolicyRow>, StoreError> {
        let scope = self.0.scope;
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        // A unique-key Match returns the native address, version and complete
        // policy in one proof, eliminating the Locate/Read gap. The caller
        // still performs the shared fence recheck.
        self.0.admit()?;
        let mut matches = match table
            .submit(
                *Uuid::new_v4().as_bytes(),
                &Operation::Match {
                    columns: &[0, 1, 2, 3, 4, 5],
                    filter: Filter {
                        column: 0,
                        compare: Compare::Equal,
                        value: ScalarRef::Text(POLICY_ID),
                    },
                    limit: 2,
                },
            )
            .map_err(engine)?
        {
            Outcome::Missing => Vec::new(),
            Outcome::Data { bytes, .. } => {
                decode_matches(&bytes).map_err(|_| StoreError::Decode)?
            }
            _ => return Err(StoreError::Decode),
        };
        if matches.len() > 1 {
            return Err(StoreError::Decode);
        }
        let Some(row) = matches.pop() else {
            return Ok(None);
        };
        validate_intent_row(row.row, snap.next_row)?;
        if row.version == 0 {
            return Err(StoreError::Decode);
        }
        Ok(Some(PolicyRow {
            row: row.row,
            version: row.version,
            policy: decode_policy(&row.values, scope)?,
        }))
    }

    fn recheck_policy_snapshot(&self, snap: &Snapshot) -> Result<(), StoreError> {
        let scope = self.0.scope;
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        // The policy lookup and member read are distinct native requests.
        // Reject a snapshot if any conforming authority mutation intervened.
        self.0.admit()?;
        match table
            .read(*Uuid::new_v4().as_bytes(), FENCE_ROW, &[0, 1, 2, 3, 4, 5])
            .map_err(engine)?
        {
            Outcome::Data { version, bytes } if version == snap.fence_version => {
                if decode_fence(
                    &decode_scalars(&bytes).map_err(|_| StoreError::Decode)?,
                    scope,
                )? != snap.next_row
                {
                    return Err(StoreError::Conflict);
                }
            }
            _ => return Err(StoreError::Conflict),
        }
        Ok(())
    }

    /// Policy on the caller's exact snapshot. The caller rechecks before returning.
    pub(super) fn mode_at(&self, snap: &Snapshot) -> Result<Option<Mode>, StoreError> {
        Ok(self.policy_row_at(snap)?.map(|row| row.policy.mode))
    }

    /// Policy on the caller's exact snapshot. The caller must recheck the
    /// fence or commit against it before using the policy externally.
    pub(super) fn required_policy_at(
        &self,
        snap: &Snapshot,
    ) -> Result<OperatingPolicy, StoreError> {
        Ok(self.policy_row_at(snap)?.ok_or(StoreError::Denied)?.policy)
    }

    /// Missing policy fails closed, rather than assuming READY.
    pub fn load(&self, context: &ShipContext) -> Result<(OperatingPolicy, u64), StoreError> {
        let (snap, policy) = self.snapshot()?;
        snap.domain
            .revalidate(context)
            .map_err(|_| StoreError::Denied)?;
        Ok((policy.ok_or(StoreError::Denied)?.policy, snap.fence_version))
    }
    /// Obtain the exact bootstrap fence for a missing policy, under a current Master.
    pub fn initialization_fence(&self, context: &ShipContext) -> Result<u64, StoreError> {
        let (snap, policy) = self.snapshot()?;
        snap.domain
            .require_master(context)
            .map_err(|_| StoreError::Denied)?;
        if policy.is_some() {
            return Err(StoreError::Conflict);
        }
        Ok(snap.fence_version)
    }
    /// Initial policy can only be LOCKED. Later mode changes require a
    /// separately authorized current Master. This adapter is lab-only;
    /// caller must keep actual operation admission gated.
    pub fn set_mode(
        &self,
        context: &ShipContext,
        expected_fence: u64,
        request: Uuid,
        mode: Mode,
        reason: Uuid,
        explicit_policy_grant: bool,
        now: u64,
    ) -> Result<ModeReceipt, StoreError> {
        self.write_mode(
            context, expected_fence, request, mode, reason, explicit_policy_grant, now, None,
        )
    }

    fn write_mode(
        &self,
        context: &ShipContext,
        expected_fence: u64,
        request: Uuid,
        mode: Mode,
        reason: Uuid,
        explicit_policy_grant: bool,
        now: u64,
        approval_deadline: Option<u64>,
    ) -> Result<ModeReceipt, StoreError> {
        if request.is_nil() || reason.is_nil() || !explicit_policy_grant {
            return Err(StoreError::Denied);
        }
        let scope = self.0.scope;
        let (snap, current) = self.snapshot()?;
        if expected_fence != snap.fence_version {
            return Err(StoreError::Conflict);
        }
        snap.domain
            .require_master(context)
            .map_err(|_| StoreError::Denied)?;
        let policy = match current.as_ref() {
            Some(old) => change_mode(
                &old.policy,
                &snap.domain,
                context,
                scope.policy_revision,
                mode,
                explicit_policy_grant,
                reason,
                now,
            )
            .map_err(|_| StoreError::Denied)?,
            None if mode == Mode::Locked => OperatingPolicy {
                ship: scope.tenant,
                mode,
                revision: scope
                    .policy_revision
                    .checked_add(1)
                    .ok_or(StoreError::Limit)?,
                changed_by: context.user_id(),
                changed_at: now,
                reason,
            },
            None => return Err(StoreError::Denied),
        };
        let policy_row = current.as_ref().map_or(snap.next_row, |p| p.row);
        let intent_row = snap
            .next_row
            .checked_add(u64::from(current.is_none()))
            .ok_or(StoreError::Limit)?;
        if intent_row > u64::from(crate::schema::RECORD_BUDGET) {
            return Err(StoreError::Limit);
        }
        let next = intent_row.checked_add(1).ok_or(StoreError::Limit)?;
        let new_scope = ScopeKey {
            policy_revision: policy.revision,
            ..scope
        };
        let ship = scope.tenant.to_string();
        let next_text = next.to_string();
        let owner = format!("@policy/{ship}");
        let actor = context.user_id().to_string();
        let reason_at = format!("{reason}:{now}");
        let intent_id = format!("@mode-intent/{request}");
        let intent_owner = format!("@mode-intent/{ship}");
        let rev = revision(policy.revision)?;
        let fence = [
            ScalarRef::Text(FENCE_ID),
            ScalarRef::Text(&ship),
            ScalarRef::Text(&next_text),
            ScalarRef::Text("FENCE"),
            ScalarRef::Text("ACTIVE"),
            ScalarRef::Integer(rev),
        ];
        let values = [
            ScalarRef::Text(POLICY_ID),
            ScalarRef::Text(&owner),
            ScalarRef::Text(&actor),
            ScalarRef::Text(mode_text(mode)),
            ScalarRef::Text(&reason_at),
            ScalarRef::Integer(rev),
        ];
        let intent = [
            ScalarRef::Text(&intent_id),
            ScalarRef::Text(&intent_owner),
            ScalarRef::Text(&actor),
            ScalarRef::Text(mode_text(mode)),
            ScalarRef::Text(&reason_at),
            ScalarRef::Integer(rev),
        ];
        let policy_change = match current {
            Some(p) => Change::Update {
                row: p.row,
                version: p.version,
                values: &values,
            },
            None => Change::Insert {
                row: policy_row,
                values: &values,
            },
        };
        let changes = [
            Change::Update {
                row: FENCE_ROW,
                version: snap.fence_version,
                values: &fence,
            },
            policy_change,
            Change::Insert {
                row: intent_row,
                values: &intent,
            },
        ];
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        self.0.admit()?;
        if let Some(deadline) = approval_deadline {
            let checked = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| StoreError::Denied)?.as_secs();
            if checked < now || checked >= deadline {
                return Err(StoreError::Denied);
            }
        }
        match table.submit(
            *Uuid::new_v4().as_bytes(),
            &Operation::Commit { changes: &changes },
        ) {
            Ok(Outcome::Committed(_)) => Ok(ModeReceipt {
                request,
                actor: context.user_id(),
                mode,
                reason,
                changed_at: now,
                scope: new_scope,
            }),
            Err(libssdb::client::Error::Rejected) => Err(StoreError::Conflict),
            Err(e) => Err(StoreError::Engine(format!(
                "mode commit unknown; reconcile request: {e}"
            ))),
            _ => Err(StoreError::Engine(
                "mode commit unknown; reconcile request".into(),
            )),
        }
    }
    pub fn reconcile(
        &self,
        context: &ShipContext,
        request: Uuid,
    ) -> Result<Option<ModeReceipt>, StoreError> {
        if request.is_nil() {
            return Err(StoreError::Denied);
        }
        let scope = self.0.scope;
        let snap = self.0.snapshot(scope)?;
        snap.domain
            .require_master(context)
            .map_err(|_| StoreError::Denied)?;
        let table = self
            .0
            .session
            .bind(MEMBERSHIP_TABLE)
            .map_err(|_| StoreError::Contract)?;
        let id = format!("@mode-intent/{request}");
        self.0.admit()?;
        let Some(row) = table
            .locate(*Uuid::new_v4().as_bytes(), 0, ScalarRef::Text(&id))
            .map_err(engine)?
        else {
            return Ok(None);
        };
        validate_intent_row(row, snap.next_row)?;
        self.0.admit()?;
        let values = match table
            .read(*Uuid::new_v4().as_bytes(), row, &[0, 1, 2, 3, 4, 5])
            .map_err(engine)?
        {
            Outcome::Data { version, bytes } if version != 0 => {
                decode_scalars(&bytes).map_err(|_| StoreError::Decode)?
            }
            _ => return Err(StoreError::Decode),
        };
        let [Scalar::Text(found), Scalar::Text(owner), Scalar::Text(actor), Scalar::Text(mode), Scalar::Text(reason_at), Scalar::Integer(rev)] =
            values.as_slice()
        else {
            return Err(StoreError::Decode);
        };
        let rev = u64::try_from(*rev).map_err(|_| StoreError::Decode)?;
        if found != &id
            || owner != &format!("@mode-intent/{}", scope.tenant)
            || rev == 0
            || rev > scope.policy_revision
            || uuid(actor)? != context.user_id()
        {
            return Err(StoreError::Denied);
        }
        let (reason, at) = reason_at.split_once(':').ok_or(StoreError::Decode)?;
        let changed_at = at.parse::<u64>().map_err(|_| StoreError::Decode)?;
        if changed_at.to_string() != at {
            return Err(StoreError::Decode);
        }
        Ok(Some(ModeReceipt {
            request,
            actor: context.user_id(),
            mode: parse_mode(mode)?,
            reason: uuid(reason)?,
            changed_at,
            scope: ScopeKey {
                policy_revision: rev,
                ..scope
            },
        }))
    }
}
fn engine(e: libssdb::client::Error) -> StoreError {
    StoreError::Engine(e.to_string())
}
