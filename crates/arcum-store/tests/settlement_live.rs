#![cfg(feature = "live")]
//! Real disposable commercial racks. No processor call or money movement.
use arcum_domain::{
    administration::{Action, Grant, Module},
    finance::*,
    marketplace::Currency,
};
use arcum_store::{
    commercial::{self, accounting::Ledger, administration::AdminAuthority},
    mapper::{Protection, Purpose, RackIdentity, RackRoute, ScopeKey, Visibility},
    route_registry::RouteRegistry,
    ENROLL_POLICY,
};
use ed25519_dalek::{Signer, SigningKey};
use libssdb::client::Endpoint;
use std::{
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use uuid::Uuid;
struct Engine(Child);
impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn rack(platform: Uuid, purpose: Purpose) -> (Engine, RackRoute, PathBuf) {
    let bin = std::env::var_os("ARCUM_SSDB_BIN").unwrap();
    let db = PathBuf::from(std::env::var_os("ARCUM_MAP_LAB").unwrap())
        .join(Uuid::new_v4().simple().to_string());
    let cmd = |op: &str| {
        let mut c = Command::new(&bin);
        c.arg(op).arg(&db).stdout(Stdio::null());
        c
    };
    assert!(cmd("init").status().unwrap().success());
    assert!(cmd("enroll")
        .args(["lab", "private"])
        .args(ENROLL_POLICY.iter().map(|(k, v)| format!("{k}={v}")))
        .status()
        .unwrap()
        .success());
    assert!(cmd("table")
        .args(["lab", "create", commercial::TABLE])
        .args(commercial::COLUMNS)
        .status()
        .unwrap()
        .success());
    let path = db.join("apps/lab/connection");
    let ep = Endpoint::read(&path).unwrap();
    let mut engine = Engine(cmd("serve").spawn().unwrap());
    let start = Instant::now();
    while !ep.socket.exists() {
        assert!(
            start.elapsed() < Duration::from_secs(10) && engine.0.try_wait().unwrap().is_none()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    (
        engine,
        RackRoute {
            scope: ScopeKey {
                tenant: platform,
                purpose,
                policy_revision: 1,
            },
            visibility: Visibility::Private,
            protection: Protection::Protected,
            identity: RackIdentity::from_endpoint(&ep),
        },
        path,
    )
}

#[test]
fn signed_sandbox_reconciliation_reopens_confirmed() {
    let id = Uuid::new_v4;
    let platform = id();
    let (_a, a, ap) = rack(platform, Purpose::Platform);
    let (_b, b, bp) = rack(platform, Purpose::PlatformAccounting);
    let registry = RouteRegistry::validate_admin_lab(vec![a, b]).unwrap();
    for (route, path) in [(a, &ap), (b, &bp)] {
        commercial::initialize_empty_lab_rack(&registry, route.scope, path, true).unwrap();
    }
    let issuer = SigningKey::from_bytes(&[9; 32]);
    let auth =
        AdminAuthority::open(&registry, a.scope, &ap, issuer.verifying_key().to_bytes()).unwrap();
    let processor = SigningKey::from_bytes(&[1; 32]);
    let review = SigningKey::from_bytes(&[2; 32]);
    let keys = SandboxKeys {
        processor: processor.verifying_key().to_bytes(),
        reviewer: review.verifying_key().to_bytes(),
        processor_epoch: 1,
        reviewer_epoch: 1,
        valid_from: 1,
        expires: 1000,
    };
    let ledger = Ledger::open_sandbox(&registry, b.scope, &bp, keys).unwrap();
    let provider = id();
    let object = id();
    let now = 50;
    let permit = |action| {
        let grant = Grant {
            id: id(),
            operator: id(),
            platform,
            module: Module::Settlement,
            action,
            subject: provider,
            object,
            revision: 1,
            policy_revision: 1,
            expires: 1000,
            active: true,
        };
        auth.install_grant(
            grant.clone(),
            issuer.sign(&grant.signing_bytes()).to_bytes(),
            now,
        )
        .unwrap();
        auth.authorize(grant.operator, grant.id, now).unwrap()
    };
    let proposer = permit(Action::Record);
    let approver = permit(Action::Approve);
    let reconciler = permit(Action::Reconcile);
    let reader = permit(Action::Read);
    let currency = Currency::new(*b"USD").unwrap();
    let accounts =
        [AccountKind::ProviderPayable, AccountKind::ProcessorClearing].map(|kind| Account {
            id: id(),
            owner_scope: provider,
            currency,
            kind,
            active: true,
        });
    let actor = id();
    let kind = PostingKind::Settlement;
    let grant = PostingGrant {
        id: id(),
        actor,
        scope: provider,
        allowed_accounts: accounts.iter().map(|a| a.id).collect(),
        kind,
        expires: 1000,
        revision: 1,
        active: true,
    };
    let tx = Transaction {
        id: id(),
        scope: provider,
        event: id(),
        idempotency: id(),
        currency,
        kind,
        policy_version: 1,
        evidence_digest: [6; 32],
        reverses: None,
        posted_at: now,
        lines: vec![
            Line {
                id: id(),
                account: accounts[0].id,
                debit_minor: 42,
                credit_minor: 0,
            },
            Line {
                id: id(),
                account: accounts[1].id,
                debit_minor: 0,
                credit_minor: 42,
            },
        ],
    };
    let s = Settlement {
        id: object,
        provider_ship: provider,
        currency,
        amount_minor: 42,
        ledger_transaction: tx.id,
        idempotency: id(),
        requester: proposer.grant().operator,
        approver: None,
        processor_ref: None,
        state: SettlementState::Proposed,
        revision: 1,
    };
    ledger.post(&grant, actor, &accounts, tx, now).unwrap();
    ledger
        .propose_settlement(&auth, &proposer, s, &accounts, true, now)
        .unwrap();
    ledger
        .approve_settlement(&auth, &approver, 1, id(), true, now)
        .unwrap();
    let submitted = ledger
        .claim_sandbox_settlement(&auth, &reconciler, 2, id(), id(), now)
        .unwrap();
    let unknown = ledger
        .reconcile_sandbox_settlement(&auth, &reconciler, 3, id(), None, now)
        .unwrap();
    assert_eq!(unknown.state, SettlementState::Unknown);
    let mut e = ProcessorEvidence {
        succeeded: true,
        digest: [7; 32],
        issued: 30,
        expires: 80,
        processor_signature: [0; 64],
        reviewer_signature: [0; 64],
    };
    let transcript = sandbox_receipt_bytes(&submitted, &e, &keys, platform, 1).unwrap();
    e.processor_signature = processor.sign(&transcript).to_bytes();
    assert!(matches!(
        ledger.reconcile_sandbox_settlement(&auth, &reconciler, 4, id(), Some(&e), now),
        Err(arcum_store::StoreError::Denied)
    ));
    e.reviewer_signature = review
        .sign(&sandbox_review_bytes(&transcript, &e.processor_signature))
        .to_bytes();
    let unconfigured = Ledger::open(&registry, b.scope, &bp).unwrap();
    assert!(matches!(
        unconfigured.reconcile_sandbox_settlement(&auth, &reconciler, 4, id(), Some(&e), now),
        Err(arcum_store::StoreError::Denied)
    ));
    let done = ledger
        .reconcile_sandbox_settlement(&auth, &reconciler, 4, id(), Some(&e), now)
        .unwrap();
    assert_eq!(done.state, SettlementState::Confirmed);
    drop(ledger);
    let reopened = Ledger::open(&registry, b.scope, &bp).unwrap();
    let view = reopened.admin_settlement(&auth, &reader, now).unwrap();
    assert_eq!(view.state, SettlementState::Confirmed);
    assert_eq!(view.revision, 5);
}
