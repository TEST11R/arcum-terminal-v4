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
/// Provisioned by the accounting authority, never decoded from a receipt.
#[derive(Clone, Copy, Debug)]
pub struct SandboxKeys {
    pub processor: [u8; 32],
    pub reviewer: [u8; 32],
    pub processor_epoch: u64,
    pub reviewer_epoch: u64,
    pub valid_from: u64,
    pub expires: u64,
}

#[derive(Clone, Debug)]
pub struct ProcessorEvidence {
    pub succeeded: bool,
    pub digest: [u8; 32],
    pub issued: u64,
    pub expires: u64,
    pub processor_signature: [u8; 64],
    pub reviewer_signature: [u8; 64],
}

/// Both signers must independently check the immutable terms and source
/// evidence. An Unknown transition does not change those terms.
pub fn sandbox_receipt_bytes(
    s: &Settlement,
    e: &ProcessorEvidence,
    keys: &SandboxKeys,
    accounting: Uuid,
    policy_revision: u64,
) -> Result<Vec<u8>, Error> {
    let ids = [
        accounting,
        s.id,
        s.provider_ship,
        s.ledger_transaction,
        s.idempotency,
        s.processor_ref.ok_or(Error::State)?,
        s.requester,
        s.approver.ok_or(Error::State)?,
    ];
    if !nonnil(&ids)
        || s.amount_minor == 0
        || s.approver == Some(s.requester)
        || s.approver == Some(s.provider_ship)
        || s.requester == s.provider_ship
        || policy_revision == 0
        || keys.processor_epoch == 0
        || keys.reviewer_epoch == 0
        || e.digest == [0; 32]
        || e.issued == 0
        || e.issued < keys.valid_from
        || e.expires > keys.expires
        || e.expires <= e.issued
    {
        return Err(Error::Invalid);
    }
    let mut bytes = b"arcum/sandbox-settlement/v1\0".to_vec();
    for id in ids {
        bytes.extend(id.as_bytes());
    }
    for number in [
        policy_revision,
        s.amount_minor,
        keys.processor_epoch,
        keys.reviewer_epoch,
        e.issued,
        e.expires,
    ] {
        bytes.extend(number.to_be_bytes());
    }
    bytes.extend(s.currency.code());
    bytes.push(u8::from(e.succeeded));
    bytes.extend(e.digest);
    Ok(bytes)
}

pub fn sandbox_review_bytes(receipt: &[u8], signature: &[u8; 64]) -> Vec<u8> {
    let mut bytes = b"arcum/sandbox-settlement-review/v1\0".to_vec();
    bytes.extend(receipt);
    bytes.extend(signature);
    bytes
}

pub fn reconcile_settlement(
    s: &Settlement,
    expected: u64,
    e: &ProcessorEvidence,
    keys: &SandboxKeys,
    accounting: Uuid,
    policy_revision: u64,
    now: u64,
) -> Result<Settlement, Error> {
    use ed25519_dalek::{Signature, VerifyingKey};
    if !matches!(
        s.state,
        SettlementState::Submitted | SettlementState::Unknown
    ) || now < e.issued
        || now >= e.expires
    {
        return Err(Error::Unknown);
    }
    let receipt = sandbox_receipt_bytes(s, e, keys, accounting, policy_revision)?;
    let processor = VerifyingKey::from_bytes(&keys.processor).map_err(|_| Error::Denied)?;
    let reviewer = VerifyingKey::from_bytes(&keys.reviewer).map_err(|_| Error::Denied)?;
    if processor == reviewer || processor.is_weak() || reviewer.is_weak() {
        return Err(Error::Denied);
    }
    processor
        .verify_strict(&receipt, &Signature::from_bytes(&e.processor_signature))
        .map_err(|_| Error::Denied)?;
    reviewer
        .verify_strict(
            &sandbox_review_bytes(&receipt, &e.processor_signature),
            &Signature::from_bytes(&e.reviewer_signature),
        )
        .map_err(|_| Error::Denied)?;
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

#[cfg(test)]
mod sandbox_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    fn fixture(success: bool) -> (Settlement, ProcessorEvidence, SandboxKeys, Uuid) {
        let processor = SigningKey::from_bytes(&[3; 32]);
        let reviewer = SigningKey::from_bytes(&[5; 32]);
        let keys = SandboxKeys {
            processor: processor.verifying_key().to_bytes(),
            reviewer: reviewer.verifying_key().to_bytes(),
            processor_epoch: 3,
            reviewer_epoch: 5,
            valid_from: 1,
            expires: 100,
        };
        let id = Uuid::new_v4;
        let scope = id();
        let s = Settlement {
            id: id(),
            provider_ship: id(),
            currency: Currency::new(*b"USD").unwrap(),
            amount_minor: 123,
            ledger_transaction: id(),
            idempotency: id(),
            requester: id(),
            approver: Some(id()),
            processor_ref: Some(id()),
            state: SettlementState::Submitted,
            revision: 3,
        };
        let mut e = ProcessorEvidence {
            succeeded: success,
            digest: [7; 32],
            issued: 10,
            expires: 20,
            processor_signature: [0; 64],
            reviewer_signature: [0; 64],
        };
        let bytes = sandbox_receipt_bytes(&s, &e, &keys, scope, 2).unwrap();
        e.processor_signature = processor.sign(&bytes).to_bytes();
        e.reviewer_signature = reviewer
            .sign(&sandbox_review_bytes(&bytes, &e.processor_signature))
            .to_bytes();
        (s, e, keys, scope)
    }

    #[test]
    fn signed_results_close_unknown_once() {
        for success in [true, false] {
            let (s, e, k, scope) = fixture(success);
            let unknown = settlement_unknown(&s, 3).unwrap();
            assert_eq!(
                reconcile_settlement(&unknown, 3, &e, &k, scope, 2, 10),
                Err(Error::Stale)
            );
            let done = reconcile_settlement(&unknown, 4, &e, &k, scope, 2, 10).unwrap();
            assert_eq!(
                done.state,
                if success {
                    SettlementState::Confirmed
                } else {
                    SettlementState::Failed
                }
            );
            assert!(reconcile_settlement(&done, 5, &e, &k, scope, 2, 10).is_err());
        }
    }

    #[test]
    fn signed_receipts_bind_terms_scope_epoch_time_and_independent_review() {
        let (s, e, k, scope) = fixture(true);
        for now in [9, 20] {
            assert!(reconcile_settlement(&s, 3, &e, &k, scope, 2, now).is_err());
        }
        assert!(reconcile_settlement(&s, 3, &e, &k, Uuid::new_v4(), 2, 12).is_err());
        assert!(reconcile_settlement(&s, 3, &e, &k, scope, 3, 12).is_err());
        for bad in [
            SandboxKeys {
                reviewer: k.processor,
                ..k
            },
            SandboxKeys {
                processor_epoch: 4,
                ..k
            },
            SandboxKeys {
                reviewer_epoch: 6,
                ..k
            },
            SandboxKeys { expires: 15, ..k },
        ] {
            assert!(reconcile_settlement(&s, 3, &e, &bad, scope, 2, 12).is_err());
        }
        for bad in [
            Settlement {
                amount_minor: 124,
                ..s.clone()
            },
            Settlement {
                ledger_transaction: Uuid::new_v4(),
                ..s.clone()
            },
            Settlement {
                provider_ship: Uuid::new_v4(),
                ..s.clone()
            },
            Settlement {
                currency: Currency::new(*b"EUR").unwrap(),
                ..s.clone()
            },
        ] {
            assert!(reconcile_settlement(&bad, 3, &e, &k, scope, 2, 12).is_err());
        }
        for bad in [
            ProcessorEvidence {
                succeeded: false,
                ..e.clone()
            },
            ProcessorEvidence {
                reviewer_signature: [0; 64],
                ..e.clone()
            },
            ProcessorEvidence {
                digest: [9; 32],
                ..e.clone()
            },
            ProcessorEvidence {
                processor_signature: [0; 64],
                ..e.clone()
            },
        ] {
            assert!(reconcile_settlement(&s, 3, &bad, &k, scope, 2, 12).is_err());
        }
    }
}
