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
pub struct Ledger(Rack);
impl Ledger {
    pub fn open(
        registry: &RouteRegistry,
        scope: ScopeKey,
        connection: &Path,
    ) -> Result<Self, StoreError> {
        Ok(Self(Rack::open_initialized(
            registry,
            scope,
            connection,
            Purpose::PlatformAccounting,
        )?))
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
