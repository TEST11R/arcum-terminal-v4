//! Inert review only; no I/O, signing, operational receipt, or exported path.
use super::*;
use libssdb::client::encode_request;

const KIND: &str = "READY_APPROVAL_V1";
const STATE: &str = "COMMITTED";
const MAX_BODY: usize = 2_048;

mod checked {
    use super::*;

    /// Not Deserialize or constructible from raw row values or a bool.
    pub(super) struct Envelope {
        approval: Approval,
        digest: [u8; 32],
        pin: [u8; 32],
    }

    impl Envelope {
        pub(super) fn authenticate(
            signed: &SignedApproval,
            provisioned_pin: [u8; 32],
            now: u64,
        ) -> Result<Self, StoreError> {
            signed.authenticate(&provisioned_pin, now)?;
            let canonical = signed.approval.signing_bytes();
            let mut bytes = b"arcum-v4/disposable-lab-policy/envelope-digest/v1\0".to_vec();
            let len = u32::try_from(canonical.len()).map_err(|_| StoreError::Limit)?;
            bytes.extend_from_slice(&len.to_be_bytes());
            bytes.extend_from_slice(&canonical);
            bytes.extend_from_slice(&signed.signature); // fixed length after authenticate
            bytes.extend_from_slice(&provisioned_pin);
            Ok(Self {
                approval: signed.approval.clone(),
                digest: arcum_domain::token_hash(&bytes), // existing SHA-256 function
                pin: provisioned_pin,
            })
        }

        pub(super) fn input(&self) -> (&Approval, [u8; 32], [u8; 32]) {
            (&self.approval, self.digest, self.pin)
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    approval: Approval,
    digest: [u8; 32],
    pin: [u8; 32],
    checked_pre_fence: u64,
    changed_at: u64,
}

struct WriteEvidence {
    rack: RackIdentity,
    scope: ScopeKey,
    master: ShipContext,
    oauth_pin: [u8; 32],
    checked_pre_fence: u64,
    policy: OperatingPolicy,
    bootstrap: super::super::super::bootstrap::BootstrapIntent,
    changed_at: u64,
    confirmed_request: Uuid,
    bootstrap_row: u64,
    bootstrap_revision: u64,
    bootstrap_state: &'static str,
}

impl Body {
    fn matches_current(&self, w: &WriteEvidence) -> bool {
        let a = &self.approval;
        self.digest != [0; 32]
            && self.pin != [0; 32]
            && self.checked_pre_fence == w.checked_pre_fence
            && self.checked_pre_fence == a.expected_fence
            && self.changed_at == w.changed_at
            && a.valid_at(self.changed_at)
            && w.scope.purpose == Purpose::TenantAuthority
            && w.master.role() == arcum_domain::ship::ShipRole::Master
            && a.matches_current(&w.master, w.rack, w.scope, w.oauth_pin, w.confirmed_request)
            && a.matches_seed(
                &w.policy,
                w.bootstrap_row,
                w.bootstrap_revision,
                w.bootstrap_state,
                &w.bootstrap,
            )
    }

    fn typed(admission: Admission<'_>, w: &WriteEvidence) -> Result<Self, StoreError> {
        let e = match admission {
            Admission::Verified(e) => e,
            Admission::Legacy {
                explicit_policy_grant,
            } => {
                let _ = explicit_policy_grant;
                return Err(StoreError::Denied);
            }
        };
        let (approval, digest, pin) = e.input();
        let body = Self {
            approval: approval.clone(),
            digest,
            pin,
            checked_pre_fence: w.checked_pre_fence,
            changed_at: w.changed_at,
        };
        if !body.matches_current(w) {
            return Err(StoreError::Denied);
        }
        Ok(body)
    }

    fn revision(&self) -> Result<i64, StoreError> {
        revision(
            self.approval
                .policy_revision
                .checked_add(1)
                .ok_or(StoreError::Limit)?,
        )
    }

    fn to_row(&self) -> Result<[Scalar; 6], StoreError> {
        let body = serde_json::to_string(self).map_err(|_| StoreError::Decode)?;
        if body.len() > MAX_BODY {
            return Err(StoreError::Limit);
        }
        Ok([
            Scalar::Text(format!("@mode-intent-v2/{}", self.approval.request)),
            Scalar::Text(format!("@mode-intent-v2/{}", self.approval.ship)),
            Scalar::Text(body),
            Scalar::Text(KIND.into()),
            Scalar::Text(STATE.into()),
            Scalar::Integer(self.revision()?),
        ])
    }

    fn from_row(values: &[Scalar]) -> Result<Self, StoreError> {
        let [Scalar::Text(_), Scalar::Text(_), Scalar::Text(body), Scalar::Text(_), Scalar::Text(_), Scalar::Integer(_)] =
            values
        else {
            return Err(StoreError::Decode);
        };
        if body.len() > MAX_BODY {
            return Err(StoreError::Limit);
        }
        let b: Self = serde_json::from_str(body).map_err(|_| StoreError::Decode)?;
        if b.to_row()? != values {
            return Err(StoreError::Decode); // same canonical fields and spelling
        }
        Ok(b)
    }
}

enum Admission<'a> {
    Verified(&'a checked::Envelope),
    Legacy { explicit_policy_grant: bool },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResultClass {
    BoundModel,
    CompatibleLegacyOnly,
    OldLockedAbsent,
    Conflict,
    Unknown,
}

struct Observed<'a> {
    rack: RackIdentity,
    scope: ScopeKey,
    policy: &'a OperatingPolicy,
    raw_revision: u64,
    master: ShipContext,
    policy_version: u64,
    /// Neither field is guessed as pre-fence + 1; from protected native metadata.
    post_fence: u64,
    rechecked: (u64, u64),
    next_row: u64,
    checked_at: u64,
    legacy: Option<(u64, u64, ModeReceipt)>,
    companion: Option<(u64, u64, &'a [Scalar])>,
}

fn assess(expected: &Body, old: &WriteEvidence, p: Option<Observed<'_>>) -> ResultClass {
    use ResultClass::*;
    let Some(p) = p else {
        return Unknown;
    };
    if p.rechecked != (p.post_fence, p.next_row) || p.post_fence == 0 || p.next_row == 0 {
        return Unknown;
    }
    let a = &expected.approval;
    if !expected.matches_current(old)
        || p.rack != a.rack
        || p.scope.purpose != old.scope.purpose
        || p.scope.tenant != a.ship
        || p.master.role() != arcum_domain::ship::ShipRole::Master
        || p.master.ship_id() != a.ship
        || p.master.user_id() != a.original_master
        || p.master.membership_id() != a.membership
        || p.master.membership_revision() != a.membership_revision
        || p.master.policy_revision() != p.scope.policy_revision
        || p.policy.ship != a.ship
        || p.policy.changed_at > p.checked_at
        || p.policy.changed_by != a.original_master
        || p.policy.revision != p.scope.policy_revision
        || p.raw_revision != p.scope.policy_revision
    {
        return Conflict;
    }
    if p.post_fence == expected.checked_pre_fence {
        return if p.scope == old.scope
            && p.policy.mode == Mode::Locked
            && p.policy.reason == a.bootstrap_reason
            && p.policy.changed_at == a.bootstrap_created_at
            && p.policy_version <= p.post_fence
            && p.policy_version != 0
            && p.legacy.is_none()
            && p.companion.is_none()
        {
            OldLockedAbsent // observation, never retry permission
        } else {
            Conflict
        };
    }
    if p.post_fence < expected.checked_pre_fence
        || Some(p.scope.policy_revision) != a.policy_revision.checked_add(1)
        || p.policy.mode != Mode::Ready
        || p.policy.reason != a.reason
        || p.policy.changed_at != expected.changed_at
        || p.policy_version != p.post_fence
    {
        return Conflict;
    }
    let Some((legacy_address, legacy_version, legacy)) = p.legacy else {
        return if p.companion.is_none() {
            Unknown
        } else {
            Conflict
        };
    };
    if legacy_version != p.post_fence
        || validate_intent_row(legacy_address, p.next_row).is_err()
        || legacy
            != (ModeReceipt {
                request: a.request,
                actor: a.original_master,
                mode: Mode::Ready,
                reason: a.reason,
                changed_at: expected.changed_at,
                scope: p.scope,
            })
    {
        return Conflict;
    }
    let Some((address, version, values)) = p.companion else {
        return if legacy_address.checked_add(1) == Some(p.next_row) {
            CompatibleLegacyOnly
        } else {
            Conflict
        };
    };
    if version != p.post_fence
        || legacy_address.checked_add(1) != Some(address)
        || address.checked_add(1) != Some(p.next_row)
        || validate_intent_row(address, p.next_row).is_err()
        || Body::from_row(values).ok().as_ref() != Some(expected)
    {
        return Conflict;
    }
    BoundModel
}

fn values(row: &[Scalar; 6]) -> [ScalarRef<'_>; 6] {
    row.each_ref().map(|value| match value {
        Scalar::Text(s) => ScalarRef::Text(s),
        Scalar::Integer(n) => ScalarRef::Integer(*n),
        _ => unreachable!("test fixture only models text/integer columns"),
    })
}

/// Same frozen SSDB client Commit encoding as the real writer. No Session,
/// I/O, engine or transaction execution. The resulting bytes are inert.
fn one_frame(body: &Body, w: &WriteEvidence, first: u64) -> Result<Vec<u8>, StoreError> {
    if !body.matches_current(w) || first <= 5 {
        return Err(StoreError::Denied);
    }
    let second = first.checked_add(1).ok_or(StoreError::Limit)?;
    if second > u64::from(crate::schema::RECORD_BUDGET) {
        return Err(StoreError::Limit);
    }
    let next = second.checked_add(1).ok_or(StoreError::Limit)?;
    let a = &body.approval;
    let ship = a.ship.to_string();
    let rev = body.revision()?;
    let fence = [
        Scalar::Text(FENCE_ID.into()),
        Scalar::Text(ship.clone()),
        Scalar::Text(next.to_string()),
        Scalar::Text("FENCE".into()),
        Scalar::Text("ACTIVE".into()),
        Scalar::Integer(rev),
    ];
    let legacy = [
        Scalar::Text(format!("@mode-intent/{}", a.request)),
        Scalar::Text(format!("@mode-intent/{ship}")),
        Scalar::Text(a.original_master.to_string()),
        Scalar::Text("READY".into()),
        Scalar::Text(format!("{}:{}", a.reason, body.changed_at)),
        Scalar::Integer(rev),
    ];
    let mut policy = legacy.clone();
    policy[0] = Scalar::Text(POLICY_ID.into());
    policy[1] = Scalar::Text(format!("@policy/{ship}"));
    // Exercise the unchanged stock decoder against its original policy row.
    let current_scope = ScopeKey {
        policy_revision: u64::try_from(rev).map_err(|_| StoreError::Limit)?,
        ..w.scope
    };
    if decode_policy(&policy, current_scope)?.mode != Mode::Ready {
        return Err(StoreError::Decode);
    }
    let fence = values(&fence);
    let policy = values(&policy);
    let original = values(&legacy);
    let companion = body.to_row()?;
    let companion_values = values(&companion);
    let changes = [
        Change::Update {
            row: FENCE_ROW,
            version: w.checked_pre_fence,
            values: &fence,
        },
        Change::Update {
            row: 3,
            version: 1,
            values: &policy,
        },
        Change::Insert {
            row: first,
            values: &original,
        },
        Change::Insert {
            row: second,
            values: &companion_values,
        },
    ];
    let endpoint = Endpoint {
        socket: "/inert/not-opened.sock".into(),
        uid: 65534,
        gid: 65534,
        key: "/inert/not-read.key".into(),
        reception: [1; 16],
        principal: a.rack.principal,
        read_delegation: [5; 16],
        write_delegation: [6; 16],
        building: a.rack.building,
        floor: [7; 16],
        flat: a.rack.flat,
        epoch: a.rack.epoch,
        policy_epoch: a.rack.policy_epoch,
        table: 1,
        request_bytes: crate::schema::REQUEST_BYTES,
        output_bytes: crate::schema::OUTPUT_BYTES,
        records: crate::schema::RECORD_BUDGET,
        profile: Profile::Private,
        tables: vec![],
    };
    let frame = encode_request(&endpoint, [1; 16], &Operation::Commit { changes: &changes })
        .map_err(|_| StoreError::Contract)?;
    if frame.len() > crate::schema::REQUEST_BYTES as usize {
        return Err(StoreError::Limit);
    }
    Ok(frame)
}

fn master_context(ship: Uuid, actor: Uuid, membership: Uuid, policy: u64) -> ShipContext {
    use arcum_domain::ship::{ShipMembership, ShipMemberships, ShipRole};
    ShipMemberships::validate(
        ship,
        policy,
        vec![ShipMembership {
            id: membership,
            user_id: actor,
            ship_id: ship,
            role: ShipRole::Master,
            active: true,
            revision: 1,
        }],
    )
    .unwrap()
    .select(actor)
    .unwrap()
}

fn fixture() -> (Body, WriteEvidence, OperatingPolicy) {
    let ship = Uuid::from_u128(1);
    let actor = Uuid::from_u128(2);
    let membership = Uuid::from_u128(3);
    let bootstrap_reason = Uuid::from_u128(4);
    let request = Uuid::from_u128(5);
    let reason = Uuid::from_u128(6);
    let rack = RackIdentity {
        building: [1; 16],
        flat: [2; 16],
        principal: [3; 16],
        epoch: 1,
        policy_epoch: 2,
    };
    let scope = ScopeKey {
        tenant: ship,
        purpose: Purpose::TenantAuthority,
        policy_revision: 1,
    };
    let master = master_context(ship, actor, membership, 1);
    let old_policy = OperatingPolicy {
        ship,
        mode: Mode::Locked,
        revision: 1,
        changed_by: actor,
        changed_at: 50,
        reason: bootstrap_reason,
    };
    let ready = OperatingPolicy {
        ship,
        mode: Mode::Ready,
        revision: 2,
        changed_by: actor,
        changed_at: 125,
        reason,
    };
    let approval = Approval {
        action: Action::InitialLockedToReady,
        purpose: Reason::TerminalV2DisposablePilot,
        ship,
        rack,
        original_master: actor,
        membership,
        membership_revision: 1,
        policy_revision: 1,
        expected_fence: 7,
        bootstrap_reason,
        bootstrap_created_at: 50,
        request,
        reason,
        oauth_client_pin: [4; 32],
        issued_at: 100,
        expires_at: 200,
    };
    let w = WriteEvidence {
        rack,
        scope,
        master,
        oauth_pin: approval.oauth_client_pin,
        checked_pre_fence: 7,
        policy: old_policy,
        bootstrap: super::super::super::bootstrap::BootstrapIntent {
            ship,
            master: actor,
            membership,
            reason: bootstrap_reason,
            created_at: 50,
            visibility_grant: Uuid::from_u128(7),
        },
        changed_at: 125,
        confirmed_request: request,
        bootstrap_row: 5,
        bootstrap_revision: 1,
        bootstrap_state: STATE,
    };
    // Simulated protected storage facts only: no Verified Envelope or signature.
    let expected = Body {
        approval,
        digest: [8; 32],
        pin: [9; 32],
        checked_pre_fence: 7,
        changed_at: 125,
    };
    (expected, w, ready)
}

fn post<'a>(
    body: &Body,
    w: &WriteEvidence,
    policy: &'a OperatingPolicy,
    row: Option<&'a [Scalar]>,
) -> Observed<'a> {
    let a = &body.approval;
    let scope = ScopeKey {
        policy_revision: 2,
        ..w.scope
    };
    let next_row = if row.is_some() { 8 } else { 7 };
    let post_fence = 42; // actual publication can skip generations
    Observed {
        rack: w.rack,
        scope,
        policy,
        raw_revision: 2,
        master: master_context(a.ship, a.original_master, a.membership, 2),
        policy_version: post_fence,
        post_fence,
        rechecked: (post_fence, next_row),
        next_row,
        checked_at: 130,
        legacy: Some((
            6,
            post_fence,
            ModeReceipt {
                request: a.request,
                actor: a.original_master,
                mode: Mode::Ready,
                reason: a.reason,
                changed_at: body.changed_at,
                scope,
            },
        )),
        companion: row.map(|values| (7, post_fence, values)),
    }
}

#[test]
fn ready_companion_model_serializes_one_frozen_commit_with_legacy_shape_intact() {
    let (b, w, ready) = fixture();
    let row = b.to_row().unwrap();
    assert!(row[1] != Scalar::Text(w.scope.tenant.to_string())); // stock member match excludes it
    assert_eq!(Body::from_row(&row).unwrap(), b);
    let frame = one_frame(&b, &w, 6).unwrap();
    let old_id = format!("@mode-intent/{}", b.approval.request);
    let new_id = format!("@mode-intent-v2/{}", b.approval.request);
    assert_eq!(&frame[..6], b"NSOE\x01\x07");
    assert_eq!(&frame[78..79], &[4]); // pinned codec: BE64 table ID, 4 changes
    for id in [FENCE_ID, POLICY_ID, &old_id, &new_id] {
        assert!(frame.windows(id.len()).any(|bytes| bytes == id.as_bytes()));
    }
    assert!(one_frame(&b, &w, u64::from(crate::schema::RECORD_BUDGET)).is_err());
    assert_eq!(
        assess(&b, &w, Some(post(&b, &w, &ready, Some(&row)))),
        ResultClass::BoundModel
    );
    assert_eq!(
        assess(&b, &w, Some(post(&b, &w, &ready, None))),
        ResultClass::CompatibleLegacyOnly
    );
}

#[test]
fn ready_companion_model_refuses_partial_absent_stale_or_mixed_commit() {
    let (b, w, ready) = fixture();
    let row = b.to_row().unwrap();
    let mut p = post(&b, &w, &ready, Some(&row));
    p.legacy = None;
    assert_eq!(assess(&b, &w, Some(p)), ResultClass::Conflict);
    let mut p = post(&b, &w, &ready, Some(&row));
    p.companion = None; // saved fence claims companion slot was allocated
    assert_eq!(assess(&b, &w, Some(p)), ResultClass::Conflict);
    let mut p = post(&b, &w, &ready, Some(&row));
    p.companion = Some((7, 41, &row));
    assert_eq!(assess(&b, &w, Some(p)), ResultClass::Conflict);
    let mut p = post(&b, &w, &ready, Some(&row));
    p.rechecked.0 += 1;
    assert_eq!(assess(&b, &w, Some(p)), ResultClass::Unknown);
    let mut p = post(&b, &w, &ready, Some(&row));
    p.raw_revision -= 1;
    assert_eq!(assess(&b, &w, Some(p)), ResultClass::Conflict);
    assert_eq!(assess(&b, &w, None), ResultClass::Unknown);
    let absent = Observed {
        rack: w.rack,
        scope: w.scope,
        policy: &w.policy,
        raw_revision: 1,
        master: master_context(
            b.approval.ship,
            b.approval.original_master,
            b.approval.membership,
            1,
        ),
        policy_version: 1,
        post_fence: 7,
        rechecked: (7, 6),
        next_row: 6,
        checked_at: 130,
        legacy: None,
        companion: None,
    };
    assert_eq!(assess(&b, &w, Some(absent)), ResultClass::OldLockedAbsent);
}

#[test]
fn ready_companion_model_refuses_canonical_rebinding_and_malformed_payload() {
    let (b, w, ready) = fixture();
    for altered in [
        Body {
            digest: [10; 32],
            ..b.clone()
        },
        Body {
            pin: [10; 32],
            ..b.clone()
        },
        Body {
            checked_pre_fence: 8,
            ..b.clone()
        },
        Body {
            approval: Approval {
                request: Uuid::from_u128(99),
                ..b.approval.clone()
            },
            ..b.clone()
        },
        Body {
            approval: Approval {
                oauth_client_pin: [10; 32],
                ..b.approval.clone()
            },
            ..b.clone()
        },
        Body {
            approval: Approval {
                rack: RackIdentity { epoch: 8, ..w.rack },
                ..b.approval.clone()
            },
            ..b.clone()
        },
    ] {
        let row = altered.to_row().unwrap();
        assert_eq!(
            assess(&b, &w, Some(post(&b, &w, &ready, Some(&row)))),
            ResultClass::Conflict
        );
    }
    let mut malformed = b.to_row().unwrap();
    let Scalar::Text(json) = &mut malformed[2] else {
        unreachable!()
    };
    json.push(' ');
    assert!(Body::from_row(&malformed).is_err());
}

#[test]
fn ready_companion_model_denies_boolean_or_fabricated_authority() {
    let (b, mut w, _) = fixture();
    for explicit_policy_grant in [false, true] {
        assert!(matches!(
            Body::typed(
                Admission::Legacy {
                    explicit_policy_grant
                },
                &w
            ),
            Err(StoreError::Denied)
        ));
    }
    let forged = SignedApproval {
        approval: b.approval.clone(),
        signature: vec![0; 64],
    };
    // All-zero bytes are malformed fixture data, not generated signatures.
    // map ties this test to the only typed path without constructing Envelope.
    let result = checked::Envelope::authenticate(&forged, b.pin, w.changed_at)
        .and_then(|e| Body::typed(Admission::Verified(&e), &w));
    assert!(matches!(result, Err(StoreError::Denied)));
    assert!(Body::from_row(&b.to_row().unwrap()).is_ok()); // parse never grants auth
    w.confirmed_request = Uuid::from_u128(99);
    assert!(matches!(one_frame(&b, &w, 6), Err(StoreError::Denied)));
}

mod native_wire_codec_prep;
