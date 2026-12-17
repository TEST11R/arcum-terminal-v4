//! Readback preparation inside the parent test-only module. No Session,
//! public export, production feature, write, signature or network.
use super::*;
use libssdb::client::MatchRow;

const MAX_MATCH_BYTES: usize = MAX_BODY + 1_024;
const MAX_FENCE_BYTES: usize = 512;

/// Bytes of an independently opened native row Read, not a rendered CLI receipt.
/// Its version is the physical version of the exact row requested by caller.
struct FenceRead<'a> {
    row_version: u64,
    values: &'a [u8],
}

/// Complete Match response bytes, excluding the outer flat generation.
/// That generation is explicitly not a substitute for native row versions.
struct NativeInput<'a> {
    rack: RackIdentity,
    scope: ScopeKey,
    master: ShipContext,
    first: FenceRead<'a>,
    last: FenceRead<'a>,
    policy: &'a [u8],
    legacy: &'a [u8],
    companion: &'a [u8],
    checked_at: u64,
}

#[derive(Debug, PartialEq, Eq)]
enum DecodeFailure {
    FileOrReceiptNotApproval,
    BadWire,
    KeyOrScopeMismatch,
    UnstableFence,
}

fn one_match(
    bytes: &[u8],
    exact_id: &str,
    next_row: u64,
) -> Result<Option<MatchRow>, DecodeFailure> {
    use DecodeFailure::*;
    if bytes.len() > MAX_MATCH_BYTES {
        return Err(BadWire);
    }
    let declared = bytes.get(..2).ok_or(BadWire)?;
    if declared != [0, 0] && declared != [0, 1] {
        return Err(BadWire); // no decoding/allocation for ambiguous or excessive counts
    }
    let mut rows = decode_matches(bytes).map_err(|_| BadWire)?;
    let Some(row) = rows.pop() else {
        return Ok(None); // only canonical zero-match payload
    };
    validate_intent_row(row.row, next_row).map_err(|_| KeyOrScopeMismatch)?;
    if !matches!(row.values.first(), Some(Scalar::Text(id)) if id == exact_id) {
        return Err(KeyOrScopeMismatch);
    }
    Ok(Some(row))
}

fn fence(f: FenceRead<'_>, scope: ScopeKey) -> Result<(u64, u64), DecodeFailure> {
    if f.row_version == 0 || f.values.len() > MAX_FENCE_BYTES {
        return Err(DecodeFailure::BadWire);
    }
    let values = decode_scalars(f.values).map_err(|_| DecodeFailure::BadWire)?;
    let next = super::super::super::super::decode_fence(&values, scope)
        .map_err(|_| DecodeFailure::KeyOrScopeMismatch)?;
    Ok((f.row_version, next))
}

fn legacy(
    matched: MatchRow,
    expected: &Body,
    scope: ScopeKey,
) -> Result<(u64, u64, ModeReceipt), DecodeFailure> {
    use DecodeFailure::*;
    let [_, Scalar::Text(owner), Scalar::Text(actor), Scalar::Text(mode), Scalar::Text(reason_at), Scalar::Integer(rev)] =
        matched.values.as_slice()
    else {
        return Err(BadWire);
    };
    let a = &expected.approval;
    let (reason, time) = reason_at.split_once(':').ok_or(BadWire)?;
    let changed_at = time.parse::<u64>().map_err(|_| BadWire)?;
    if *owner != format!("@mode-intent/{}", scope.tenant)
        || *rev <= 0
        || Some(scope.policy_revision) != u64::try_from(*rev).ok()
        || changed_at.to_string() != time
    {
        return Err(KeyOrScopeMismatch);
    }
    let receipt = ModeReceipt {
        request: a.request,
        actor: uuid(actor).map_err(|_| BadWire)?,
        mode: parse_mode(mode).map_err(|_| BadWire)?,
        reason: uuid(reason).map_err(|_| BadWire)?,
        changed_at,
        scope,
    };
    Ok((matched.row, matched.version, receipt))
}

fn prepare(
    admission: Admission<'_>,
    old: &WriteEvidence,
    input: NativeInput<'_>,
) -> Result<ResultClass, DecodeFailure> {
    let expected =
        Body::typed(admission, old).map_err(|_| DecodeFailure::FileOrReceiptNotApproval)?;
    classify(&expected, old, input)
}

/// Private verification seam only; positive fixtures inject synthetic model
/// material below this point but never create a Verified Envelope.
fn classify(
    expected: &Body,
    old: &WriteEvidence,
    input: NativeInput<'_>,
) -> Result<ResultClass, DecodeFailure> {
    use DecodeFailure::*;
    if input.rack != expected.approval.rack
        || input.scope.tenant != expected.approval.ship
        || input.scope.purpose != Purpose::TenantAuthority
    {
        return Err(KeyOrScopeMismatch);
    }
    let first = fence(input.first, input.scope)?;
    let last = fence(input.last, input.scope)?;
    if first != last {
        return Err(UnstableFence);
    }
    let (post_fence, next_row) = first;
    let row = one_match(input.policy, POLICY_ID, next_row)?.ok_or(BadWire)?;
    let policy = decode_policy(&row.values, input.scope).map_err(|_| KeyOrScopeMismatch)?;
    let raw_revision = match row.values.last() {
        Some(Scalar::Integer(n)) => u64::try_from(*n).map_err(|_| BadWire)?,
        _ => return Err(BadWire),
    };
    let request = expected.approval.request;
    let legacy = one_match(input.legacy, &format!("@mode-intent/{request}"), next_row)?
        .map(|matched| legacy(matched, expected, input.scope))
        .transpose()?;
    let companion = one_match(
        input.companion,
        &format!("@mode-intent-v2/{request}"),
        next_row,
    )?;
    if row.row != 3 // exact canonical BootstrapV1 policy row
        || legacy.as_ref().is_some_and(|l| l.0 == row.row)
        || companion.as_ref().is_some_and(|m| m.row == row.row)
    {
        return Err(KeyOrScopeMismatch);
    }
    Ok(assess(
        expected,
        old,
        Some(Observed {
            rack: input.rack,
            scope: input.scope,
            policy: &policy,
            raw_revision,
            master: input.master,
            policy_version: row.version,
            post_fence,
            rechecked: last,
            next_row,
            checked_at: input.checked_at,
            legacy,
            companion: companion
                .as_ref()
                .map(|m| (m.row, m.version, m.values.as_slice())),
        }),
    ))
}

fn projection(values: &[Scalar]) -> Vec<u8> {
    let mut b = vec![u8::try_from(values.len()).unwrap()];
    for value in values {
        match value {
            Scalar::Text(s) => {
                b.push(4);
                b.extend_from_slice(&u16::try_from(s.len()).unwrap().to_be_bytes());
                b.extend_from_slice(s.as_bytes());
            }
            Scalar::Integer(n) => {
                b.push(3);
                b.extend_from_slice(&n.to_be_bytes());
            }
            _ => unreachable!("only inert text/integer projections"),
        }
    }
    b
}

fn single(row: u64, version: u64, values: &[Scalar]) -> Vec<u8> {
    let p = projection(values);
    let mut b = vec![0, 1];
    b.extend_from_slice(&row.to_be_bytes());
    b.extend_from_slice(&version.to_be_bytes());
    b.extend_from_slice(&u32::try_from(p.len()).unwrap().to_be_bytes());
    b.extend_from_slice(&p);
    b
}

struct WireFixture {
    fence: Vec<u8>,
    policy: Vec<u8>,
    legacy: Vec<u8>,
    companion: Vec<u8>,
}

impl WireFixture {
    fn new(b: &Body) -> Self {
        let a = &b.approval;
        let ship = a.ship.to_string();
        let fence = projection(&[
            Scalar::Text(FENCE_ID.into()),
            Scalar::Text(ship.clone()),
            Scalar::Text("8".into()),
            Scalar::Text("FENCE".into()),
            Scalar::Text("ACTIVE".into()),
            Scalar::Integer(2),
        ]);
        let l = [
            Scalar::Text(format!("@mode-intent/{}", a.request)),
            Scalar::Text(format!("@mode-intent/{ship}")),
            Scalar::Text(a.original_master.to_string()),
            Scalar::Text("READY".into()),
            Scalar::Text(format!("{}:{}", a.reason, b.changed_at)),
            Scalar::Integer(2),
        ];
        let mut p = l.clone();
        p[0] = Scalar::Text(POLICY_ID.into());
        p[1] = Scalar::Text(format!("@policy/{ship}"));
        Self {
            fence,
            policy: single(3, 42, &p),
            legacy: single(6, 42, &l),
            companion: single(7, 42, &b.to_row().unwrap()),
        }
    }

    fn at<'a>(&'a self, b: &Body, w: &WriteEvidence) -> NativeInput<'a> {
        let a = &b.approval;
        NativeInput {
            rack: w.rack,
            scope: ScopeKey {
                policy_revision: 2,
                ..w.scope
            },
            master: master_context(a.ship, a.original_master, a.membership, 2),
            first: FenceRead {
                row_version: 42,
                values: &self.fence,
            },
            last: FenceRead {
                row_version: 42,
                values: &self.fence,
            },
            policy: &self.policy,
            legacy: &self.legacy,
            companion: &self.companion,
            checked_at: 130,
        }
    }
}

#[test]
fn ready_wire_codec_accepts_exact_native_shape_but_not_echoed_reply_version() {
    let (b, w, _) = fixture();
    let mut wire = WireFixture::new(&b);
    assert_eq!(
        classify(&b, &w, wire.at(&b, &w)),
        Ok(ResultClass::BoundModel)
    );
    // Preserve exact JSON, request, digest, and claimed fence, but alter the
    // matched row's version. The outer response does not even enter the API.
    wire.companion[10..18].copy_from_slice(&41u64.to_be_bytes());
    assert_eq!(classify(&b, &w, wire.at(&b, &w)), Ok(ResultClass::Conflict));
    let mut changed_fence = wire.at(&b, &w);
    changed_fence.last.row_version += 1;
    assert_eq!(
        classify(&b, &w, changed_fence),
        Err(DecodeFailure::UnstableFence)
    );
}

#[test]
fn ready_wire_codec_rejects_duplicate_missing_malformed_and_rebound_rows() {
    let (b, w, _) = fixture();
    let wire = WireFixture::new(&b);
    for bytes in [&[0, 2][..], &[0, 1][..], &[0, 0, 1][..]] {
        let mut input = wire.at(&b, &w);
        input.companion = bytes;
        assert_eq!(classify(&b, &w, input), Err(DecodeFailure::BadWire));
    }
    let mut input = wire.at(&b, &w);
    input.companion = &[0, 0];
    assert_eq!(classify(&b, &w, input), Ok(ResultClass::Conflict));
    let mut aliased = wire.legacy.clone();
    aliased[2..10].copy_from_slice(&3u64.to_be_bytes());
    let mut input = wire.at(&b, &w);
    input.legacy = &aliased;
    input.companion = &[0, 0];
    assert_eq!(
        classify(&b, &w, input),
        Err(DecodeFailure::KeyOrScopeMismatch)
    );
    let mut a = b.clone();
    a.pin = [10; 32];
    let wrong = single(7, 42, &a.to_row().unwrap());
    let mut input = wire.at(&b, &w);
    input.companion = &wrong;
    assert_eq!(classify(&b, &w, input), Ok(ResultClass::Conflict));
    a.approval.request = Uuid::from_u128(99);
    let wrong = single(7, 42, &a.to_row().unwrap());
    let mut input = wire.at(&b, &w);
    input.companion = &wrong;
    assert_eq!(
        classify(&b, &w, input),
        Err(DecodeFailure::KeyOrScopeMismatch)
    );
}

#[test]
fn ready_wire_codec_storage_only_cannot_supply_independent_approval() {
    let (b, w, _) = fixture();
    let wire = WireFixture::new(&b);
    assert_eq!(
        prepare(
            Admission::Legacy {
                explicit_policy_grant: true
            },
            &w,
            wire.at(&b, &w)
        ),
        Err(DecodeFailure::FileOrReceiptNotApproval)
    );
}
