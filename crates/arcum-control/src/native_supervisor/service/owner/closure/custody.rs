//! Pure review model only. It authorizes nothing and has no IO or persistence.

use super::{
    message_from_receipt, valid_key, ClosureEvidence, ClosureMechanism, DeliveryError,
    MAX_AGE_SECONDS,
};
use arcum_domain::{
    execution_authority::{operation_digest, Actor, Capability},
    read_wire::{Receipt, ResultState, SignedReply},
    typed_read::{ReadDispatch, ReadRequest, MAX_FILE_READ},
    verify_execution_outcome,
};
use serde::Deserialize;
use uuid::Uuid;

const FIXTURE: &str = "arcum-v2-pilot.bin";

pub(super) struct Pins {
    pub ship: Uuid,
    pub resource: Uuid,
    pub resource_revision: u64,
    pub policy_revision: u64,
    pub connector: Uuid,
    pub generation: u64,
    pub worker: [u8; 32],
    pub issuer: [u8; 32],
    pub dispatcher: [u8; 32],
    pub approver: [u8; 32],
    pub observer: [u8; 32],
}

/// These expectations must come from independent protected/native records,
/// not from the candidate proof. `checked_at` is the authoritative original
/// observation-check time, not a value declared by the archival record.
pub(super) struct Expected<'a> {
    pub dispatch: &'a ReadDispatch,
    pub terminal_job_revision: u64,
    pub checked_at: u64,
}

#[derive(Clone, Copy)]
pub(super) struct ReplayId {
    pub job: Uuid,
    pub request: Uuid,
    pub lease: Uuid,
}

impl ReplayId {
    fn from_dispatch(d: &ReadDispatch) -> Self {
        Self {
            job: d.lease.binding.job,
            request: d.request,
            lease: d.lease.nonce,
        }
    }

    fn collides(&self, prior: &Self) -> bool {
        self.job == prior.job || self.request == prior.request || self.lease == prior.lease
    }
}

pub(super) struct Input<'a> {
    pub dispatch: &'a ReadDispatch,
    pub reply: &'a SignedReply,
    pub closure: &'a ClosureEvidence,
}

/// Non-secret lineage captured at verification. Neither archival input
/// nor subsequent readback can select a different historical check time.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Lineage {
    dispatch_digest: [u8; 32],
    terminal_job_revision: u64,
    checked_at: u64,
    observer: [u8; 32],
    worker: [u8; 32],
}

impl Lineage {
    fn bind(pin: &Pins, expected: &Expected<'_>) -> Result<Self, DeliveryError> {
        let dispatch = expected.dispatch.signing_bytes().map_err(|_| absent())?;
        Ok(Self {
            dispatch_digest: operation_digest(&dispatch),
            terminal_job_revision: expected.terminal_job_revision,
            checked_at: expected.checked_at,
            observer: pin.observer,
            worker: pin.worker,
        })
    }
}

pub(super) use verified::Retained;

mod companion_codec;

fn absent() -> DeliveryError {
    DeliveryError::Unconfirmed
}

impl Pins {
    fn matches(&self, d: &ReadDispatch) -> bool {
        let b = &d.lease.binding;
        b.capability == Capability::FilesRead
            && b.actor_kind == Actor::Member
            && !self.ship.is_nil()
            && !self.resource.is_nil()
            && !self.connector.is_nil()
            && self.resource_revision != 0
            && self.policy_revision != 0
            && self.generation != 0
            && self.ship == b.ship
            && self.resource == b.resource
            && self.resource_revision == b.resource_revision
            && self.policy_revision == b.policy_revision
            && self.connector == b.connector
            && self.generation == b.connector_generation
            && !d.lease.nonce.is_nil()
            && !b.job.is_nil()
    }

    fn independent(&self) -> bool {
        let keys = [
            self.worker,
            self.issuer,
            self.dispatcher,
            self.approver,
            self.observer,
        ];
        keys.iter()
            .enumerate()
            .all(|(index, key)| valid_key(key, &keys[..index]))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatResult {
    identity: [u8; 32],
    size_bytes: u64,
    #[serde(rename = "mode")]
    _mode: u32,
    #[serde(rename = "modified_unix_seconds")]
    _modified_unix_seconds: i64,
}

fn check_pair(
    expected: &[Expected<'_>; 2],
    seen: &[ReplayId],
) -> Result<([u8; 32], u32), DeliveryError> {
    let (a, b) = (expected[0].dispatch, expected[1].dispatch);
    let (aa, bb) = (&a.lease.binding, &b.lease.binding);
    let (
        ReadRequest::FileStat { path: first },
        ReadRequest::FileRead {
            path: second,
            offset: 0,
            length,
            expected_identity: Some(identity),
        },
    ) = (&a.operation, &b.operation)
    else {
        return Err(absent());
    };
    let (first_id, second_id) = (ReplayId::from_dispatch(a), ReplayId::from_dispatch(b));
    if first != FIXTURE
        || second != first
        || *identity == [0; 32]
        || !(1..=MAX_FILE_READ).contains(length)
        || first_id.collides(&second_id)
        || seen
            .iter()
            .any(|old| first_id.collides(old) || second_id.collides(old))
        || aa.actor != bb.actor
        || aa.membership_or_delegation != bb.membership_or_delegation
        || aa.authority_revision != bb.authority_revision
        || aa.tool == bb.tool
        || expected[0].checked_at > b.claimed_at
    {
        return Err(absent());
    }
    Ok((*identity, *length))
}

fn receipt_matches(
    expected: &Expected<'_>,
    pin: &Pins,
    receipt: &Receipt,
    closure: &ClosureEvidence,
) -> bool {
    let d = expected.dispatch;
    let b = &d.lease.binding;
    let Ok(dispatch) = d.signing_bytes() else {
        return false;
    };
    let Ok(operation) = d.operation.canonical_bytes() else {
        return false;
    };
    let output_ok = match &d.operation {
        ReadRequest::FileStat { path } if path == FIXTURE => {
            (1..=1_024).contains(&receipt.output_len)
        }
        ReadRequest::FileRead {
            path,
            offset: 0,
            length,
            expected_identity: Some(identity),
        } if path == FIXTURE && identity != &[0; 32] => {
            (1..=MAX_FILE_READ).contains(length) && receipt.output_len == *length
        }
        _ => false,
    };
    pin.matches(d)
        && output_ok
        && b.operation_digest == operation_digest(&operation)
        && receipt.state == ResultState::Succeeded
        && receipt.ship == b.ship
        && receipt.job == b.job
        && receipt.nonce == d.lease.nonce
        && receipt.connector == b.connector
        && receipt.generation == b.connector_generation
        && receipt.request == d.request
        && receipt.job_revision == d.job_revision
        && receipt.job_revision.checked_add(1) == Some(expected.terminal_job_revision)
        && receipt.operation_digest == b.operation_digest
        && receipt.dispatch_digest == operation_digest(&dispatch)
        && receipt.observed_at >= d.claimed_at
        && receipt.observed_at <= closure.observed_at
        && closure.mechanism == ClosureMechanism::RetiredCgroup
        && closure.observed_at <= expected.checked_at
        && expected.checked_at - closure.observed_at <= MAX_AGE_SECONDS
        && expected.checked_at < d.lease.expires_at
}

// The fields and only construction path stay behind the same verification
// boundary. No decoder, arbitrary From, or constructor from a verified bool.
mod verified {
    use super::*;

    /// Opaque verified closure material. Not a signed envelope, durable replay
    /// entry, or grant. Never holds output bytes or secrets.
    pub(in super::super) struct Retained {
        lineage: Lineage,
        receipt: Receipt,
        receipt_signature: [u8; 64],
        outcome_signature: [u8; 64],
        closure: ClosureEvidence,
    }

    /// Constructible only inside the verified custody module. Decoded
    /// archive bytes cannot be promoted to this prospective writer input.
    pub(in super::super) struct PreparedCompanion(Vec<u8>);

    impl PreparedCompanion {
        pub(in super::super) fn as_body(&self) -> &[u8] {
            &self.0
        }
    }

    impl Retained {
        /// Prepare private companion metadata only; never call a writer here.
        pub(in super::super) fn prepare_companion(
            &self,
            pin: &Pins,
            expected: &Expected<'_>,
        ) -> Result<PreparedCompanion, DeliveryError> {
            if !self.verify_metadata(pin, expected) {
                return Err(absent());
            }
            companion_codec::prepare(
                &self.lineage,
                expected,
                self.closure.observed_at,
                &self.closure.signature,
            )
            .map(PreparedCompanion)
        }

        /// Detached metadata signature verification. This cannot prove that file
        /// bytes were retained or establish current authority, and the original
        /// check time must come from independently protected evidence.
        pub(in super::super) fn verify_metadata(
            &self,
            pin: &Pins,
            expected: &Expected<'_>,
        ) -> bool {
            if Lineage::bind(pin, expected).ok().as_ref() != Some(&self.lineage)
                || !pin.independent()
                || !receipt_matches(expected, pin, &self.receipt, &self.closure)
            {
                return false;
            }
            let Ok(message) = message_from_receipt(
                expected.dispatch,
                &self.receipt,
                &self.receipt_signature,
                &self.outcome_signature,
                self.closure.observed_at,
                self.closure.mechanism,
            ) else {
                return false;
            };
            let Ok(observer_signature) = self.closure.signature.as_slice().try_into() else {
                return false;
            };
            verify_execution_outcome(
                &pin.worker,
                &self.receipt.signing_bytes(),
                &self.receipt_signature,
            )
            .is_ok()
                && verify_execution_outcome(
                    &pin.worker,
                    &self.receipt.outcome_signing_bytes(),
                    &self.outcome_signature,
                )
                .is_ok()
                && verify_execution_outcome(&pin.observer, &message, observer_signature).is_ok()
        }
    }
    pub(super) fn capture(
        input: &Input<'_>,
        expected: &Expected<'_>,
        pin: &Pins,
    ) -> Result<Retained, DeliveryError> {
        if input.dispatch != expected.dispatch
            || !pin.independent()
            || !receipt_matches(expected, pin, &input.reply.receipt, input.closure)
            || !input.closure.verifies_persistent(
                &pin.observer,
                &pin.worker,
                input.dispatch,
                input.reply,
                expected.checked_at,
            )
        {
            return Err(absent());
        }
        let retained = Retained {
            lineage: Lineage::bind(pin, expected)?,
            receipt: input.reply.receipt.clone(),
            receipt_signature: input
                .reply
                .receipt_signature
                .as_slice()
                .try_into()
                .map_err(|_| absent())?,
            outcome_signature: input
                .reply
                .outcome_signature
                .as_slice()
                .try_into()
                .map_err(|_| absent())?,
            closure: input.closure.clone(),
        };
        if !retained.verify_metadata(pin, expected) {
            return Err(absent());
        }
        Ok(retained)
    }
}

/// Only returns when both inputs freshly verified, in order. `seen` must be
/// the custodian's independently protected previous replay projection; this
/// pure function cannot manufacture or transactionally advance it.
pub(super) fn capture_pair(
    inputs: [Input<'_>; 2],
    expected: [Expected<'_>; 2],
    pin: &Pins,
    seen: &[ReplayId],
) -> Result<[Retained; 2], DeliveryError> {
    let (identity, size) = check_pair(&expected, seen)?;
    let stat = verified::capture(&inputs[0], &expected[0], pin)?;
    let metadata: StatResult =
        serde_json::from_slice(&inputs[0].reply.output).map_err(|_| absent())?;
    if metadata.identity != identity || metadata.size_bytes != u64::from(size) {
        return Err(absent());
    }
    let read = verified::capture(&inputs[1], &expected[1], pin)?;
    Ok([stat, read])
}

#[cfg(test)]
mod tests {
    use super::*;
    use arcum_domain::execution_authority::{Binding, Lease};

    fn id(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    // No keys or signatures are generated, even for the negative test vector.
    pub(super) fn pair() -> (ReadDispatch, ReadDispatch, Pins) {
        let stat = ReadRequest::FileStat {
            path: FIXTURE.into(),
        };
        let read = ReadRequest::FileRead {
            path: FIXTURE.into(),
            offset: 0,
            length: 4,
            expected_identity: Some([7; 32]),
        };
        let make = |i: u128, operation: ReadRequest| ReadDispatch {
            lease: Lease {
                binding: Binding {
                    ship: id(1),
                    actor_kind: Actor::Member,
                    actor: id(2),
                    membership_or_delegation: id(3),
                    authority_revision: 1,
                    grant: id(4),
                    grant_revision: 2,
                    policy_revision: 3,
                    resource: id(5),
                    resource_revision: 4,
                    connector: id(6),
                    connector_generation: 5,
                    issuer: id(7),
                    issuer_generation: 6,
                    tool: id(10 + i),
                    tool_version: 7,
                    adapter: id(11),
                    adapter_version: 8,
                    capability: Capability::FilesRead,
                    operation_digest: operation_digest(&operation.canonical_bytes().unwrap()),
                    job: id(20 + i),
                },
                nonce: id(30 + i),
                issued_at: 1,
                expires_at: 60,
            },
            operation,
            request: id(40 + i),
            job_revision: 2,
            claimed_at: 10 + i as u64 * 10,
        };
        let pins = Pins {
            ship: id(1),
            resource: id(5),
            resource_revision: 4,
            policy_revision: 3,
            connector: id(6),
            generation: 5,
            worker: [0; 32],
            issuer: [0; 32],
            dispatcher: [0; 32],
            approver: [0; 32],
            observer: [0; 32],
        };
        (make(0, stat), make(1, read), pins)
    }

    pub(super) fn expected<'a>(
        stat: &'a ReadDispatch,
        read: &'a ReadDispatch,
    ) -> [Expected<'a>; 2] {
        [
            Expected {
                dispatch: stat,
                terminal_job_revision: 3,
                checked_at: 15,
            },
            Expected {
                dispatch: read,
                terminal_job_revision: 3,
                checked_at: 25,
            },
        ]
    }

    #[test]
    fn custody_pair_rejects_order_swaps_and_each_replayed_identifier() {
        let (a, b, _) = pair();
        let exact = expected(&a, &b);
        assert_eq!(check_pair(&exact, &[]).unwrap(), ([7; 32], 4));
        assert!(check_pair(&expected(&b, &a), &[]).is_err());
        for mut prior in [
            ReplayId {
                job: a.lease.binding.job,
                request: id(91),
                lease: id(92),
            },
            ReplayId {
                job: id(93),
                request: b.request,
                lease: id(94),
            },
            ReplayId {
                job: id(95),
                request: id(96),
                lease: b.lease.nonce,
            },
        ] {
            assert!(check_pair(&exact, &[prior]).is_err());
            prior = ReplayId {
                job: id(97),
                request: id(98),
                lease: id(99),
            };
            assert!(check_pair(&exact, &[prior]).is_ok());
        }
        let mut other = b;
        other.request = a.request;
        assert!(check_pair(&expected(&a, &other), &[]).is_err());
    }

    #[test]
    fn custody_rejects_unsigned_succeeded_receipt_stale_closure_and_changed_revisions() {
        let (a, b, mut pin) = pair();
        let [_, mut e] = expected(&a, &b);
        let receipt = Receipt::new(&b, ResultState::Succeeded, b"test", 22).unwrap();
        let mut proof = ClosureEvidence {
            mechanism: ClosureMechanism::RetiredCgroup,
            observed_at: 23,
            signature: Vec::new(),
        };
        assert!(receipt_matches(&e, &pin, &receipt, &proof));
        let unsigned = SignedReply {
            receipt: receipt.clone(),
            output: b"test".to_vec(),
            receipt_signature: Vec::new(),
            outcome_signature: Vec::new(),
        };
        let input = Input {
            dispatch: &b,
            reply: &unsigned,
            closure: &proof,
        };
        assert!(verified::capture(&input, &e, &pin).is_err());
        proof.mechanism = ClosureMechanism::ChildExit;
        assert!(!receipt_matches(&e, &pin, &receipt, &proof));
        proof.mechanism = ClosureMechanism::RetiredCgroup;
        e.checked_at = 29;
        assert!(!receipt_matches(&e, &pin, &receipt, &proof));
        e.checked_at = 25;
        e.terminal_job_revision = 4;
        assert!(!receipt_matches(&e, &pin, &receipt, &proof));
        e.terminal_job_revision = 3;
        pin.generation += 1;
        assert!(!receipt_matches(&e, &pin, &receipt, &proof));
    }

    #[test]
    fn custody_lineage_refuses_rebound_check_time_pins_and_dispatch() {
        let (a, b, mut pin) = pair();
        let [_, mut e] = expected(&a, &b);
        let lineage = Lineage::bind(&pin, &e).unwrap();
        assert!(lineage == Lineage::bind(&pin, &e).unwrap());
        e.checked_at += 1; // still fresh, but not the original check
        assert!(lineage != Lineage::bind(&pin, &e).unwrap());
        e.checked_at -= 1;
        pin.observer = [2; 32]; // marker bytes only, not a key or signature
        assert!(lineage != Lineage::bind(&pin, &e).unwrap());
        pin.observer = [0; 32];
        pin.worker = [3; 32];
        assert!(lineage != Lineage::bind(&pin, &e).unwrap());
        pin.worker = [0; 32];
        e.terminal_job_revision += 1;
        assert!(lineage != Lineage::bind(&pin, &e).unwrap());
        e.terminal_job_revision -= 1;
        e.dispatch = &a;
        assert!(lineage != Lineage::bind(&pin, &e).unwrap());
    }

    #[test]
    fn custody_detached_transcript_matches_existing_domains_and_frame_order() {
        let (_, read, _) = pair();
        let receipt = Receipt::new(&read, ResultState::Succeeded, b"test", 22).unwrap();
        let reply = SignedReply {
            receipt,
            output: b"test".to_vec(),
            // These are only inert bytes. No signing operation or key creation.
            receipt_signature: vec![13; 64],
            outcome_signature: vec![17; 64],
        };
        let time = 23u64;
        for (mode, domain) in [
            (
                ClosureMechanism::ChildExit,
                b"arcum-v4/independent-file-closure/v1\0".as_slice(),
            ),
            (
                ClosureMechanism::RetiredCgroup,
                b"arcum-v4/independent-file-closure/retired-scope/v1\0".as_slice(),
            ),
        ] {
            let mut transcript = domain.to_vec();
            transcript.extend_from_slice(&operation_digest(&read.signing_bytes().unwrap()));
            transcript.extend_from_slice(&operation_digest(&reply.receipt.signing_bytes()));
            transcript.extend_from_slice(&operation_digest(&reply.receipt_signature));
            transcript.extend_from_slice(&operation_digest(&reply.outcome_signature));
            transcript.extend_from_slice(&time.to_be_bytes());
            assert_eq!(
                super::super::message(&read, &reply, time, mode).unwrap(),
                transcript
            );
            assert_eq!(
                message_from_receipt(
                    &read,
                    &reply.receipt,
                    &reply.receipt_signature,
                    &reply.outcome_signature,
                    time,
                    mode,
                )
                .unwrap(),
                transcript
            );
        }
    }
}
