//! MAPT-064/066..069/073: accounting and independent review workflows.
//! All inputs are authoritative scoped records. No actual payment, payout,
//! financial sanction or provider API is performed by this module.
use crate::{
    economy::{check_posting, Entry},
    marketplace::Currency,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Scope,
    Denied,
    Conflict,
    Stale,
    Overflow,
    Unbalanced,
    State,
    Unknown,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccountKind {
    CustomerFunds,
    ProviderPayable,
    PlatformRevenue,
    RefundClearing,
    ProcessorClearing,
    DisputeHold,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    pub id: Uuid,
    pub owner_scope: Uuid,
    pub currency: Currency,
    pub kind: AccountKind,
    pub active: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PostingKind {
    Charge,
    Credit,
    Refund,
    Settlement,
    Hold,
    ReleaseHold,
    Correction,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Line {
    pub id: Uuid,
    pub account: Uuid,
    pub debit_minor: u64,
    pub credit_minor: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transaction {
    pub id: Uuid,
    pub scope: Uuid,
    pub event: Uuid,
    pub idempotency: Uuid,
    pub currency: Currency,
    pub kind: PostingKind,
    pub policy_version: u64,
    pub evidence_digest: [u8; 32],
    pub reverses: Option<Uuid>,
    pub posted_at: u64,
    pub lines: Vec<Line>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostingGrant {
    pub id: Uuid,
    pub actor: Uuid,
    pub scope: Uuid,
    pub allowed_accounts: Vec<Uuid>,
    pub kind: PostingKind,
    pub expires: u64,
    pub revision: u64,
    pub active: bool,
}
#[derive(Clone, Debug)]
pub struct LedgerSnapshot {
    pub revision: u64,
    pub transactions: Vec<Transaction>,
}
#[derive(Clone, Debug)]
pub enum PostingOutcome {
    Existing(Transaction),
    Append {
        expected_revision: u64,
        transaction: Transaction,
    },
}
fn nonnil(ids: &[Uuid]) -> bool {
    ids.iter().all(|x| !x.is_nil())
}
/// Candidate fits the 16-change native transaction ceiling: one header,
/// one fence and at most 14 immutable ledger lines. Storage must reserve
/// unique transaction/event/idempotency/line keys in the same commit.
pub fn post(
    ledger: &LedgerSnapshot,
    grant: &PostingGrant,
    actor: Uuid,
    accounts: &[Account],
    tx: Transaction,
    now: u64,
) -> Result<PostingOutcome, Error> {
    if ledger.revision == 0
        || grant.revision == 0
        || !grant.active
        || now >= grant.expires
        || !nonnil(&[grant.id, actor, tx.id, tx.scope, tx.event, tx.idempotency])
        || grant.actor != actor
        || grant.scope != tx.scope
        || grant.kind != tx.kind
        || tx.policy_version == 0
        || tx.evidence_digest == [0; 32]
        || !(2..=14).contains(&tx.lines.len())
    {
        return Err(Error::Denied);
    }
    let mut prior = ledger
        .transactions
        .iter()
        .filter(|t| t.scope == tx.scope && t.idempotency == tx.idempotency);
    if let Some(old) = prior.next() {
        let mut same = tx.clone();
        same.posted_at = old.posted_at;
        if prior.next().is_some() || old != &same {
            return Err(Error::Conflict);
        }
        return Ok(PostingOutcome::Existing(old.clone()));
    }
    if tx.posted_at != now
        || ledger.transactions.iter().any(|t| {
            t.id == tx.id || (t.scope == tx.scope && t.event == tx.event && t.kind == tx.kind)
        })
    {
        return Err(Error::Conflict);
    }
    let mut entries = Vec::new();
    for (i, l) in tx.lines.iter().enumerate() {
        if !nonnil(&[l.id, l.account])
            || !grant.allowed_accounts.contains(&l.account)
            || tx.lines[..i].iter().any(|p| p.id == l.id)
            || ledger
                .transactions
                .iter()
                .any(|t| t.lines.iter().any(|p| p.id == l.id))
        {
            return Err(Error::Denied);
        }
        let mut matches = accounts.iter().filter(|a| a.id == l.account);
        let a = matches.next().ok_or(Error::Scope)?;
        if matches.next().is_some()
            || !a.active
            || a.currency != tx.currency
            || a.owner_scope.is_nil()
        {
            return Err(Error::Scope);
        }
        entries.push(Entry {
            account: l.account.as_u128(),
            debit_minor: l.debit_minor,
            credit_minor: l.credit_minor,
        });
    }
    check_posting(&entries).map_err(|_| Error::Unbalanced)?;
    if tx.kind == PostingKind::Correction {
        let id = tx.reverses.ok_or(Error::Invalid)?;
        let old = ledger
            .transactions
            .iter()
            .find(|t| t.id == id && t.scope == tx.scope)
            .ok_or(Error::Scope)?;
        if old.currency != tx.currency
            || ledger.transactions.iter().any(|t| t.reverses == Some(id))
            || old.lines.len() != tx.lines.len()
        {
            return Err(Error::Conflict);
        }
        // An exact reversal is a compensating posting, never a mutation.
        let mut old_values: Vec<_> = old
            .lines
            .iter()
            .map(|l| (l.account, l.credit_minor, l.debit_minor))
            .collect();
        let mut new_values: Vec<_> = tx
            .lines
            .iter()
            .map(|l| (l.account, l.debit_minor, l.credit_minor))
            .collect();
        old_values.sort_unstable();
        new_values.sort_unstable();
        if old_values != new_values {
            return Err(Error::Unbalanced);
        }
    } else if tx.reverses.is_some() {
        return Err(Error::Invalid);
    }
    Ok(PostingOutcome::Append {
        expected_revision: ledger.revision,
        transaction: tx,
    })
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReviewState {
    Open,
    UnderReview,
    Upheld,
    Dismissed,
    Appealed,
    Resolved,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dispute {
    pub id: Uuid,
    pub claimant_scope: Uuid,
    pub respondent_scope: Uuid,
    pub invoice: Uuid,
    pub currency: Currency,
    pub contested_minor: u64,
    pub evidence: [u8; 32],
    pub state: ReviewState,
    pub reviewer: Option<Uuid>,
    pub decision: Option<Uuid>,
    pub revision: u64,
}
#[derive(Clone, Debug)]
pub struct ReviewGrant {
    pub reviewer: Uuid,
    pub case: Uuid,
    pub expires: u64,
    pub active: bool,
    pub revision: u64,
}
/// A signal or automated score cannot authorize sanctions. Require an
/// independent current reviewer and explicit evidence-backed decision.
pub fn review(
    case: &Dispute,
    expected: u64,
    grant: &ReviewGrant,
    decision: Uuid,
    uphold: bool,
    human_confirmed: bool,
    now: u64,
) -> Result<Dispute, Error> {
    if expected == 0 || expected != case.revision {
        return Err(Error::Stale);
    }
    if !matches!(
        case.state,
        ReviewState::Open | ReviewState::UnderReview | ReviewState::Appealed
    ) || !human_confirmed
        || !grant.active
        || grant.revision == 0
        || now >= grant.expires
        || grant.case != case.id
        || !nonnil(&[
            grant.reviewer,
            decision,
            case.id,
            case.claimant_scope,
            case.respondent_scope,
            case.invoice,
        ])
        || grant.reviewer == case.claimant_scope
        || grant.reviewer == case.respondent_scope
        || (case.state == ReviewState::Appealed && case.reviewer == Some(grant.reviewer))
        || case.contested_minor == 0
        || case.evidence == [0; 32]
    {
        return Err(Error::Denied);
    }
    let mut next = case.clone();
    next.state = if uphold {
        ReviewState::Upheld
    } else {
        ReviewState::Dismissed
    };
    next.reviewer = Some(grant.reviewer);
    next.decision = Some(decision);
    next.revision = expected.checked_add(1).ok_or(Error::Overflow)?;
    Ok(next)
}
pub fn appeal(
    case: &Dispute,
    expected: u64,
    claimant: Uuid,
    new_evidence: [u8; 32],
) -> Result<Dispute, Error> {
    if expected == 0 || case.revision != expected {
        return Err(Error::Stale);
    }
    if claimant != case.claimant_scope
        || !matches!(case.state, ReviewState::Upheld | ReviewState::Dismissed)
        || new_evidence == [0; 32]
        || new_evidence == case.evidence
    {
        return Err(Error::Denied);
    }
    let mut next = case.clone();
    next.state = ReviewState::Appealed;
    next.evidence = new_evidence;
    next.decision = None;
    next.revision = expected.checked_add(1).ok_or(Error::Overflow)?;
    Ok(next)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SettlementState {
    Proposed,
    Approved,
    Submitted,
    Unknown,
    Confirmed,
    Failed,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settlement {
    pub id: Uuid,
    pub provider_ship: Uuid,
    pub currency: Currency,
    pub amount_minor: u64,
    pub ledger_transaction: Uuid,
    pub idempotency: Uuid,
    pub requester: Uuid,
    pub approver: Option<Uuid>,
    pub processor_ref: Option<Uuid>,
    pub state: SettlementState,
    pub revision: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettlementApproval {
    pub actor: Uuid,
    pub settlement: Uuid,
    pub expires: u64,
    pub active: bool,
    pub revision: u64,
}
fn transition(s: &Settlement, expected: u64, to: SettlementState) -> Result<Settlement, Error> {
    if expected == 0 || s.revision != expected {
        return Err(Error::Stale);
    }
    let mut next = s.clone();
    next.revision = expected.checked_add(1).ok_or(Error::Overflow)?;
    next.state = to;
    Ok(next)
}
pub fn approve_settlement(
    s: &Settlement,
    expected: u64,
    approval: &SettlementApproval,
    eligible_ledger_confirmed: bool,
    now: u64,
) -> Result<Settlement, Error> {
    if s.state != SettlementState::Proposed
        || !eligible_ledger_confirmed
        || !approval.active
        || approval.revision == 0
        || approval.settlement != s.id
        || now >= approval.expires
        || approval.actor == s.requester
        || approval.actor == s.provider_ship
        || !nonnil(&[
            s.id,
            s.provider_ship,
            s.ledger_transaction,
            s.idempotency,
            s.requester,
            approval.actor,
        ])
        || s.amount_minor == 0
    {
        return Err(Error::Denied);
    }
    let mut next = transition(s, expected, SettlementState::Approved)?;
    next.approver = Some(approval.actor);
    Ok(next)
}
/// Sandbox-only orchestration candidate; the caller persists before any
/// external send and uses the immutable idempotency key.
pub fn submit_settlement(
    s: &Settlement,
    expected: u64,
    processor_ref: Uuid,
    sandbox: bool,
) -> Result<Settlement, Error> {
    if !sandbox
        || s.state != SettlementState::Approved
        || processor_ref.is_nil()
        || s.approver.is_none()
    {
        return Err(Error::Denied);
    }
    let mut next = transition(s, expected, SettlementState::Submitted)?;
    next.processor_ref = Some(processor_ref);
    Ok(next)
}
pub fn settlement_unknown(s: &Settlement, expected: u64) -> Result<Settlement, Error> {
    if s.state != SettlementState::Submitted {
        return Err(Error::State);
    }
    transition(s, expected, SettlementState::Unknown)
}
#[derive(Clone, Debug)]
pub struct ProcessorEvidence {
    pub settlement: Uuid,
    pub processor_ref: Uuid,
    pub idempotency: Uuid,
    pub currency: Currency,
    pub amount_minor: u64,
    pub succeeded: bool,
    pub independently_verified: bool,
    pub digest: [u8; 32],
}
pub fn reconcile_settlement(
    s: &Settlement,
    expected: u64,
    e: &ProcessorEvidence,
) -> Result<Settlement, Error> {
    if !matches!(
        s.state,
        SettlementState::Submitted | SettlementState::Unknown
    ) || !e.independently_verified
        || e.digest == [0; 32]
        || e.settlement != s.id
        || Some(e.processor_ref) != s.processor_ref
        || e.idempotency != s.idempotency
        || e.currency != s.currency
        || e.amount_minor != s.amount_minor
    {
        return Err(Error::Unknown);
    }
    transition(
        s,
        expected,
        if e.succeeded {
            SettlementState::Confirmed
        } else {
            SettlementState::Failed
        },
    )
}
