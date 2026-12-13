//! Native append-only accounting, single table/one fence. Lab-only. No money
//! movement. Account/grant/evidence must be independently qualified by caller.
use super::*;
use arcum_domain::{
    economy::{check_posting, Entry},
    finance::{self, Account, LedgerSnapshot, Line, PostingGrant, PostingOutcome, Transaction},
};
use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PostedLine {
    transaction: Uuid,
    line: Line,
}
#[derive(Clone)]
pub struct Ledger(Rack, Option<finance::SandboxKeys>);
impl Ledger {
    pub fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
    ) -> Result<Self, StoreError> {
        Ok(Self(
            Rack::open_initialized(registry, scope, connection, Purpose::PlatformAccounting)?,
            None,
        ))
    }

    /// Only trusted provisioning can supply sandbox verification keys.
    /// The ordinary admin reader remains unconfigured.
    pub fn open_sandbox(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
        keys: finance::SandboxKeys,
    ) -> Result<Self, StoreError> {
        let mut ledger = Self::open(registry, scope, connection)?;
        ledger.1 = Some(keys);
        Ok(ledger)
    }
    fn read_all(&self, f: &Fence) -> Result<Vec<Transaction>, StoreError> {
        let rows = self.0.list::<Transaction>(f, "TRANSACTION")?;
        let mut ids = std::collections::HashSet::new();
        let mut events = std::collections::HashSet::new();
        let mut keys = std::collections::HashSet::new();
        let mut lines = std::collections::HashSet::new();
        let mut out = Vec::new();
        for r in rows {
            let t = r.value;
            if r.key != format!("@tx/{}", t.id)
                || r.rev != 1
                || t.id.is_nil()
                || t.scope.is_nil()
                || t.event.is_nil()
                || t.idempotency.is_nil()
                || t.policy_version == 0
                || t.evidence_digest == [0; 32]
                || !ids.insert(t.id)
                || !events.insert((t.scope, t.event, format!("{:?}", t.kind)))
                || !keys.insert((t.scope, t.idempotency))
                || t.lines.iter().any(|l| l.id.is_nil() || !lines.insert(l.id))
                || t.lines.len() > 14
            {
                return Err(StoreError::Decode);
            }
            check_posting(
                &t.lines
                    .iter()
                    .map(|l| Entry {
                        account: l.account.as_u128(),
                        debit_minor: l.debit_minor,
                        credit_minor: l.credit_minor,
                    })
                    .collect::<Vec<_>>(),
            )
            .map_err(|_| StoreError::Decode)?;
            out.push(t);
        }
        Ok(out)
    }
    /// Only the qualified accounting writer may call this with current account
    /// and grant snapshots. The independent accounting RACK fence serializes
    /// all postings, including duplicate event/reversal/line checks.
    pub fn post(
        &self,
        grant: &PostingGrant,
        actor: Uuid,
        accounts: &[Account],
        tx: Transaction,
        now: u64,
    ) -> Result<Transaction, StoreError> {
        let f = self.0.fence()?;
        // A ledger transaction reserved for settlement cannot be reversed
        // through the generic correction path. Dedicated reconciliation
        // must first resolve the reservation (no automatic release).
        if let Some(id) = tx.reverses {
            if self
                .0
                .get::<Uuid>(&f, &format!("@settlement-source/{id}"), "SETTLEMENT_SOURCE")?
                .is_some()
            {
                return Err(StoreError::Conflict);
            }
        }
        let previous = self.read_all(&f)?;
        let snapshot = LedgerSnapshot {
            revision: f.version,
            transactions: previous,
        };
        match finance::post(&snapshot, grant, actor, accounts, tx, now)
            .map_err(|_| StoreError::Denied)?
        {
            PostingOutcome::Existing(old) => {
                self.verify_lines(&f, &old)?;
                self.0.check(&f)?;
                Ok(old)
            }
            PostingOutcome::Append {
                expected_revision,
                transaction: t,
            } => {
                if expected_revision != f.version
                    || snapshot.transactions.len() + 1 >= usize::from(LIST_LIMIT)
                {
                    return Err(StoreError::Limit);
                }
                let scope = self.0.scope;
                let mut rows = vec![Row::new(
                    scope,
                    format!("@tx/{}", t.id),
                    "TRANSACTION",
                    &t,
                    1,
                )?];
                for line in &t.lines {
                    rows.push(Row::new(
                        scope,
                        format!("@line/{}", line.id),
                        &format!("LINE/{}", t.id),
                        &PostedLine {
                            transaction: t.id,
                            line: line.clone(),
                        },
                        1,
                    )?);
                }
                self.0.commit(&f, vec![], rows)?;
                Ok(t)
            }
        }
    }
    fn verify_lines(&self, f: &Fence, t: &Transaction) -> Result<(), StoreError> {
        let mut actual = self.0.list::<PostedLine>(f, &format!("LINE/{}", t.id))?;
        if actual.len() != t.lines.len() {
            return Err(StoreError::Decode);
        }
        actual.sort_by_key(|r| r.value.line.id);
        let mut expected = t.lines.clone();
        expected.sort_by_key(|l| l.id);
        for (r, l) in actual.iter().zip(&expected) {
            if r.rev != 1
                || r.value.transaction != t.id
                || r.key != format!("@line/{}", l.id)
                || r.value.line != *l
            {
                return Err(StoreError::Decode);
            }
        }
        Ok(())
    }
    /// Internal accounting reconciliation only; not a customer ledger endpoint.
    pub fn reconcile(
        &self,
        scope: Uuid,
        idempotency: Uuid,
    ) -> Result<Option<Transaction>, StoreError> {
        if scope.is_nil() || idempotency.is_nil() {
            return Err(StoreError::Denied);
        }
        let f = self.0.fence()?;
        let t = self
            .read_all(&f)?
            .into_iter()
            .find(|t| t.scope == scope && t.idempotency == idempotency);
        if let Some(t) = &t {
            self.verify_lines(&f, t)?;
        }
        self.0.check(&f)?;
        Ok(t)
    }
}

// Exact transaction projection: no account references, raw evidence or
// unrestricted ledger listing. Amounts are decimal strings for lossless JSON.
#[derive(Clone, Debug, Serialize)]
pub struct BillingView {
    pub transaction: Uuid,
    pub subject: Uuid,
    pub currency: arcum_domain::marketplace::Currency,
    pub kind: finance::PostingKind,
    pub total_minor: String,
    pub lines: u32,
    pub posted_at: u64,
    pub policy_version: u64,
}
#[derive(Clone, Debug, Serialize)]
pub struct SettlementView {
    pub id: Uuid,
    pub provider: Uuid,
    pub amount_minor: String,
    pub currency: arcum_domain::marketplace::Currency,
    pub ledger_transaction: Uuid,
    pub state: finance::SettlementState,
    pub revision: u64,
}
impl Ledger {
    fn exact_transaction(
        &self,
        f: &Fence,
        subject: Uuid,
        id: Uuid,
    ) -> Result<Transaction, StoreError> {
        let tx = self
            .read_all(f)?
            .into_iter()
            .find(|t| t.id == id && t.scope == subject)
            .ok_or(StoreError::Missing)?;
        self.verify_lines(f, &tx)?;
        Ok(tx)
    }
    pub fn admin_billing(
        &self,
        auth: &super::administration::AdminAuthority,
        p: &super::administration::Permit,
        now: u64,
    ) -> Result<BillingView, StoreError> {
        use arcum_domain::administration::{Action, Module};
        let g = p.grant();
        super::administration::compatible(auth, &self.0)?;
        super::administration::allowed(
            auth,
            p,
            Module::Billing,
            Action::Read,
            g.subject,
            g.object,
            now,
        )?;
        let f = self.0.fence()?;
        let tx = self.exact_transaction(&f, g.subject, g.object)?;
        let total = tx
            .lines
            .iter()
            .try_fold(0u128, |a, l| a.checked_add(u128::from(l.debit_minor)))
            .ok_or(StoreError::Limit)?;
        let view = BillingView {
            transaction: tx.id,
            subject: tx.scope,
            currency: tx.currency,
            kind: tx.kind,
            total_minor: total.to_string(),
            lines: tx.lines.len() as u32,
            posted_at: tx.posted_at,
            policy_version: tx.policy_version,
        };
        self.0.check(&f)?;
        auth.revalidate(p, now)?;
        Ok(view)
    }
    fn settlement(&self, f: &Fence, id: Uuid) -> Result<Record<finance::Settlement>, StoreError> {
        let r = self
            .0
            .get::<finance::Settlement>(f, &format!("@settlement/{id}"), "SETTLEMENT")?
            .ok_or(StoreError::Missing)?;
        let s = &r.value;
        if s.id != id
            || s.revision != r.rev
            || [
                s.provider_ship,
                s.requester,
                s.ledger_transaction,
                s.idempotency,
            ]
            .iter()
            .any(|id| id.is_nil())
            || s.amount_minor == 0
            || s.approver == Some(s.requester)
        {
            return Err(StoreError::Decode);
        }
        Ok(r)
    }
    fn settlement_source(
        &self,
        f: &Fence,
        s: &finance::Settlement,
    ) -> Result<Transaction, StoreError> {
        let tx = self.exact_transaction(f, s.provider_ship, s.ledger_transaction)?;
        if tx.kind != finance::PostingKind::Settlement
            || tx.currency != s.currency
            || tx
                .lines
                .iter()
                .map(|l| u128::from(l.debit_minor))
                .sum::<u128>()
                != u128::from(s.amount_minor)
            || self.read_all(f)?.iter().any(|t| t.reverses == Some(tx.id))
        {
            return Err(StoreError::Denied);
        }
        Ok(tx)
    }
    /// Accounting custody supplies independently eligible accounts/hold evidence.
    /// Each already posted settlement transaction can back at most one proposal.
    /// No processor or payment call is performed here.
    pub fn propose_settlement(
        &self,
        auth: &super::administration::AdminAuthority,
        p: &super::administration::Permit,
        s: finance::Settlement,
        accounts: &[Account],
        eligible_hold_verified: bool,
        now: u64,
    ) -> Result<(), StoreError> {
        use arcum_domain::{
            administration::{Action, Module},
            finance::{AccountKind, SettlementState},
        };
        super::administration::compatible(auth, &self.0)?;
        super::administration::allowed(
            auth,
            p,
            Module::Settlement,
            Action::Record,
            s.provider_ship,
            s.id,
            now,
        )?;
        if !eligible_hold_verified
            || s.state != SettlementState::Proposed
            || s.revision != 1
            || s.requester != p.grant().operator
            || s.requester == s.provider_ship
            || s.approver.is_some()
            || s.processor_ref.is_some()
            || s.idempotency.is_nil()
            || s.amount_minor == 0
        {
            return Err(StoreError::Denied);
        }
        let f = self.0.fence()?;
        let tx = self.settlement_source(&f, &s)?;
        for line in &tx.lines {
            let mut matches = accounts.iter().filter(|a| a.id == line.account);
            let a = matches.next().ok_or(StoreError::Denied)?;
            if matches.next().is_some()
                || !a.active
                || a.currency != s.currency
                || (line.debit_minor > 0
                    && (a.kind != AccountKind::ProviderPayable || a.owner_scope != s.provider_ship))
                || (line.credit_minor > 0 && a.kind != AccountKind::ProcessorClearing)
            {
                return Err(StoreError::Denied);
            }
        }
        let key = format!("@settlement/{}", s.id);
        if let Some(old) = self.0.get::<finance::Settlement>(&f, &key, "SETTLEMENT")? {
            if old.value != s || old.rev != 1 {
                return Err(StoreError::Conflict);
            }
            self.0.check(&f)?;
            return Ok(());
        }
        self.0.commit(
            &f,
            vec![],
            vec![
                Row::new(self.0.scope, key, "SETTLEMENT", &s, 1)?,
                Row::new(
                    self.0.scope,
                    format!("@settlement-source/{}", s.ledger_transaction),
                    "SETTLEMENT_SOURCE",
                    &s.id,
                    1,
                )?,
                Row::new(
                    self.0.scope,
                    format!("@settlement-key/{}", s.idempotency),
                    "SETTLEMENT_KEY",
                    &s.id,
                    1,
                )?,
            ],
        )
    }
    fn save_settlement(
        &self,
        f: &Fence,
        old: Record<finance::Settlement>,
        s: &finance::Settlement,
        request: Uuid,
        action: &str,
        actor: Uuid,
    ) -> Result<(), StoreError> {
        if request.is_nil() || actor.is_nil() {
            return Err(StoreError::Denied);
        }
        let event = (s.id, s.revision, actor, action, s.state);
        self.0.commit(
            f,
            vec![(
                old.row,
                old.version,
                Row::new(
                    self.0.scope,
                    format!("@settlement/{}", s.id),
                    "SETTLEMENT",
                    s,
                    s.revision,
                )?,
            )],
            vec![Row::new(
                self.0.scope,
                format!("@settlement-event/{request}"),
                "SETTLEMENT_EVENT",
                &event,
                s.revision,
            )?],
        )
    }
    pub fn approve_settlement(
        &self,
        auth: &super::administration::AdminAuthority,
        p: &super::administration::Permit,
        expected: u64,
        request: Uuid,
        eligible_hold_verified: bool,
        now: u64,
    ) -> Result<finance::Settlement, StoreError> {
        use arcum_domain::administration::{Action, Module};
        let g = p.grant();
        super::administration::compatible(auth, &self.0)?;
        super::administration::allowed(
            auth,
            p,
            Module::Settlement,
            Action::Approve,
            g.subject,
            g.object,
            now,
        )?;
        let f = self.0.fence()?;
        let old = self.settlement(&f, g.object)?;
        if old.value.provider_ship != g.subject {
            return Err(StoreError::Denied);
        }
        self.settlement_source(&f, &old.value)?;
        let s = finance::approve_settlement(
            &old.value,
            expected,
            &finance::SettlementApproval {
                actor: g.operator,
                settlement: g.object,
                expires: g.expires,
                active: g.active,
                revision: g.revision,
            },
            eligible_hold_verified,
            now,
        )
        .map_err(|_| StoreError::Denied)?;
        self.save_settlement(&f, old, &s, request, "APPROVE", g.operator)?;
        Ok(s)
    }
    /// Internal sandbox claim only. Separate Reconcile grant, exact ledger
    /// source and no live send. Stored Submitted never permits resending.
    pub fn claim_sandbox_settlement(
        &self,
        auth: &super::administration::AdminAuthority,
        p: &super::administration::Permit,
        expected: u64,
        processor_ref: Uuid,
        request: Uuid,
        now: u64,
    ) -> Result<finance::Settlement, StoreError> {
        use arcum_domain::administration::{Action, Module};
        let g = p.grant();
        super::administration::compatible(auth, &self.0)?;
        super::administration::allowed(
            auth,
            p,
            Module::Settlement,
            Action::Reconcile,
            g.subject,
            g.object,
            now,
        )?;
        let f = self.0.fence()?;
        let old = self.settlement(&f, g.object)?;
        if old.value.provider_ship != g.subject
            || old.value.requester == g.operator
            || old.value.approver == Some(g.operator)
        {
            return Err(StoreError::Denied);
        }
        self.settlement_source(&f, &old.value)?;
        let s = finance::submit_settlement(&old.value, expected, processor_ref, true)
            .map_err(|_| StoreError::Denied)?;
        if request.is_nil() {
            return Err(StoreError::Denied);
        }
        self.0.commit(
            &f,
            vec![(
                old.row,
                old.version,
                Row::new(
                    self.0.scope,
                    format!("@settlement/{}", s.id),
                    "SETTLEMENT",
                    &s,
                    s.revision,
                )?,
            )],
            vec![
                Row::new(
                    self.0.scope,
                    format!("@processor-ref/{processor_ref}"),
                    "PROCESSOR_REF",
                    &s.id,
                    1,
                )?,
                Row::new(
                    self.0.scope,
                    format!("@settlement-event/{request}"),
                    "SETTLEMENT_EVENT",
                    &(s.id, s.revision, g.operator, "SANDBOX_CLAIM", s.state),
                    s.revision,
                )?,
            ],
        )?;
        Ok(s)
    }
    pub fn reconcile_sandbox_settlement(
        &self,
        auth: &super::administration::AdminAuthority,
        p: &super::administration::Permit,
        expected: u64,
        request: Uuid,
        evidence: Option<&finance::ProcessorEvidence>,
        now: u64,
    ) -> Result<finance::Settlement, StoreError> {
        use arcum_domain::administration::{Action, Module};
        let g = p.grant();
        super::administration::compatible(auth, &self.0)?;
        super::administration::allowed(
            auth,
            p,
            Module::Settlement,
            Action::Reconcile,
            g.subject,
            g.object,
            now,
        )?;
        let f = self.0.fence()?;
        let old = self.settlement(&f, g.object)?;
        if old.value.provider_ship != g.subject
            || old.value.requester == g.operator
            || old.value.approver == Some(g.operator)
        {
            return Err(StoreError::Denied);
        }
        self.settlement_source(&f, &old.value)?;
        for (key, kind) in [
            (
                format!("@settlement-source/{}", old.value.ledger_transaction),
                "SETTLEMENT_SOURCE",
            ),
            (
                format!("@settlement-key/{}", old.value.idempotency),
                "SETTLEMENT_KEY",
            ),
        ] {
            let record = self
                .0
                .get::<Uuid>(&f, &key, kind)?
                .ok_or(StoreError::Decode)?;
            if record.rev != 1 || record.value != g.object {
                return Err(StoreError::Decode);
            }
        }
        let processor = old.value.processor_ref.ok_or(StoreError::Denied)?;
        let marker = self
            .0
            .get::<Uuid>(&f, &format!("@processor-ref/{processor}"), "PROCESSOR_REF")?
            .ok_or(StoreError::Decode)?;
        if marker.rev != 1 || marker.value != g.object {
            return Err(StoreError::Decode);
        }
        let (s, action) = match evidence {
            Some(e) => (
                finance::reconcile_settlement(
                    &old.value,
                    expected,
                    e,
                    self.1.as_ref().ok_or(StoreError::Denied)?,
                    self.0.scope.tenant,
                    self.0.scope.policy_revision,
                    now,
                ),
                "SANDBOX_RECONCILE",
            ),
            None => (
                finance::settlement_unknown(&old.value, expected),
                "SANDBOX_UNKNOWN",
            ),
        };
        let s = s.map_err(|_| StoreError::Denied)?;
        // Persist the independent evidence digest in the event action, not
        // raw processor payload. Unknown carries no fabricated success.
        let action = match evidence {
            Some(e) => format!(
                "{action}/{}",
                e.digest
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            ),
            None => action.to_owned(),
        };
        self.save_settlement(&f, old, &s, request, &action, g.operator)?;
        Ok(s)
    }
    pub fn admin_settlement(
        &self,
        auth: &super::administration::AdminAuthority,
        p: &super::administration::Permit,
        now: u64,
    ) -> Result<SettlementView, StoreError> {
        use arcum_domain::administration::{Action, Module};
        let g = p.grant();
        super::administration::compatible(auth, &self.0)?;
        super::administration::allowed(
            auth,
            p,
            Module::Settlement,
            Action::Read,
            g.subject,
            g.object,
            now,
        )?;
        let f = self.0.fence()?;
        let s = self.settlement(&f, g.object)?.value;
        if s.provider_ship != g.subject {
            return Err(StoreError::Denied);
        }
        let view = SettlementView {
            id: s.id,
            provider: s.provider_ship,
            amount_minor: s.amount_minor.to_string(),
            currency: s.currency,
            ledger_transaction: s.ledger_transaction,
            state: s.state,
            revision: s.revision,
        };
        self.0.check(&f)?;
        auth.revalidate(p, now)?;
        Ok(view)
    }
}
